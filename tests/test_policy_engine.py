from __future__ import annotations

import pytest

from app.security.policy import repository as policy_repository
from app.security.policy.evaluator import resolve_policy_decisions
from app.security.policy.exceptions import PolicyValidationError
from app.security.policy.schemas import (
    EvaluationSubject,
    PolicyAction,
    PolicyDefinition,
    PolicyRule,
    PolicyStage,
    PolicyStatus,
)
from app.security.policy.validator import validate_definition
from backend.db import get_conn, init_db


def _definition(
    policy_id: str,
    *,
    action: PolicyAction = PolicyAction.ALLOW,
    priority: int = 100,
    status: PolicyStatus = PolicyStatus.ACTIVE,
    stage: PolicyStage = PolicyStage.ALL,
    rules: list[dict] | None = None,
    tenant_id: str = "ten_test",
    version: int = 1,
) -> PolicyDefinition:
    now = "2026-01-01T00:00:00+00:00"
    return PolicyDefinition(
        id=policy_id,
        tenant_id=tenant_id,
        name=policy_id,
        description="test policy",
        priority=priority,
        action=action,
        status=status,
        stage=stage,
        version=version,
        rules=[PolicyRule.model_validate(rule) for rule in (rules or [])],
        created_at=now,
        updated_at=now,
    )


def test_rule_validation_rejects_unsafe_or_unknown_definitions():
    with pytest.raises(PolicyValidationError):
        validate_definition(
            conditions={"executable": "return True"}, rules=[]
        )
    with pytest.raises(PolicyValidationError):
        validate_definition(
            conditions={},
            rules=[{"field": "input_text", "operator": "contains", "value": "x"}],
        )
    with pytest.raises(PolicyValidationError):
        validate_definition(
            conditions={},
            rules=[{"field": "risk_score", "operator": "gte", "value": "high"}],
        )


def test_default_deny_when_no_policy_is_applicable():
    subject = EvaluationSubject(
        tenant_id="ten_test", stage=PolicyStage.INPUT, risk_score=5
    )
    result = resolve_policy_decisions(
        [], subject, decision_id="poldec_test"
    )
    assert result["action"] == PolicyAction.BLOCK
    assert result["default_applied"] is True


def test_priority_order_and_tie_break_are_deterministic():
    subject = EvaluationSubject(
        tenant_id="ten_test",
        stage=PolicyStage.INPUT,
        categories=["email"],
        risk_score=20,
    )
    policies = [
        _definition("allow_high", action=PolicyAction.ALLOW, priority=10),
        _definition("block_low", action=PolicyAction.BLOCK, priority=20),
    ]
    result = resolve_policy_decisions(policies, subject, decision_id="d1")
    assert result["action"] == PolicyAction.ALLOW
    assert result["policy"].id == "allow_high"

    tie_policies = [
        _definition("z_block", action=PolicyAction.BLOCK, priority=10),
        _definition("a_allow", action=PolicyAction.ALLOW, priority=10),
    ]
    tie = resolve_policy_decisions(tie_policies, subject, decision_id="d2")
    assert tie["action"] == PolicyAction.BLOCK
    assert tie["policy"].id == "z_block"


def test_stage_and_conditions_match_without_raw_input_evaluation():
    subject = EvaluationSubject(
        tenant_id="ten_test",
        stage=PolicyStage.TOOL,
        tool_name="create_refund_request",
        tool_risk="high",
        risk_score=10,
    )
    policies = [
        _definition(
            "tool_approval",
            action=PolicyAction.REQUIRE_APPROVAL,
            priority=10,
            stage=PolicyStage.TOOL,
            rules=[
                {
                    "field": "tool_name",
                    "operator": "in",
                    "values": ["create_refund_request"],
                }
            ],
        ),
        _definition(
            "input_only",
            action=PolicyAction.BLOCK,
            priority=1,
            stage=PolicyStage.INPUT,
        ),
        _definition("baseline_allow", priority=1000),
    ]
    result = resolve_policy_decisions(policies, subject, decision_id="d3")
    assert result["action"] == PolicyAction.REQUIRE_APPROVAL
    assert result["policy"].id == "tool_approval"
    assert result["matched_rules"][0].field == "tool_name"


def test_policy_crud_versioning_transaction_and_tenant_isolation():
    init_db()
    created = policy_repository.create_policy(
        "ten_acme",
        name="Block Emails",
        description="tenant acme dynamic policy",
        action="block",
        priority=5,
        stage="input",
        conditions={"categories": ["email"]},
        rules=[
            {"field": "risk_score", "operator": "gte", "value": 1}
        ],
        actor="analyst@acme.ai",
        actor_role="security_analyst",
    )
    assert created.version == 1
    assert created.status == PolicyStatus.DRAFT
    assert len(created.rules) == 2

    with pytest.raises(policy_repository.PolicyNotFoundError):
        policy_repository.get_policy("ten_nordic", created.id)

    active = policy_repository.set_policy_status(
        "ten_acme",
        created.id,
        "active",
        actor="admin@privacyguard.ai",
        actor_role="super_admin",
        expected_version=1,
    )
    assert active.version == 2
    assert active.status == PolicyStatus.ACTIVE

    updated = policy_repository.update_policy(
        "ten_acme",
        created.id,
        updates={"priority": 7, "description": "updated"},
        actor="analyst@acme.ai",
        actor_role="security_analyst",
        expected_version=2,
    )
    assert updated.version == 3
    assert updated.priority == 7
    assert len(updated.rules) == 2

    with pytest.raises(policy_repository.PolicyStateConflict):
        policy_repository.update_policy(
            "ten_acme",
            created.id,
            updates={"priority": 9},
            actor="analyst@acme.ai",
            expected_version=2,
        )

    versions = policy_repository.list_policy_versions("ten_acme", created.id)
    assert [version["version"] for version in versions] == [3, 2, 1]

    disabled = policy_repository.set_policy_status(
        "ten_acme",
        created.id,
        "disabled",
        actor="admin@privacyguard.ai",
    )
    assert disabled.status == PolicyStatus.DISABLED
    assert disabled.version == 4

    archived = policy_repository.archive_policy(
        "ten_acme", created.id, actor="admin@privacyguard.ai"
    )
    assert archived.status == PolicyStatus.ARCHIVED
    assert archived.version == 5

    with pytest.raises(policy_repository.PolicyStateConflict):
        policy_repository.set_policy_status(
            "ten_acme",
            created.id,
            "active",
            actor="admin@privacyguard.ai",
        )

    with get_conn() as conn:
        versions_count = conn.execute(
            "SELECT COUNT(*) AS c FROM policy_versions WHERE policy_id = ?",
            (created.id,),
        ).fetchone()["c"]
    assert versions_count == 5


def test_repository_decisions_persist_explanation_without_raw_pii():
    init_db()
    created = policy_repository.create_policy(
        "ten_acme",
        name="Block Email Risk",
        description="block email with risk",
        action="block",
        priority=1,
        stage="input",
        conditions={"categories": ["email"]},
        rules=[{"field": "risk_score", "operator": "gte", "value": 1}],
        actor="analyst@acme.ai",
    )
    policy_repository.set_policy_status(
        "ten_acme", created.id, "active", actor="admin@privacyguard.ai"
    )
    subject = EvaluationSubject(
        tenant_id="ten_acme",
        stage=PolicyStage.INPUT,
        categories=["email"],
        classification="CONFIDENTIAL",
        risk_level="HIGH",
        risk_score=80,
        detection_count=1,
    )
    decision = policy_repository.evaluate_policies(
        subject, correlation_id="corr-policy-test"
    )
    assert decision.action == PolicyAction.BLOCK
    assert decision.policy_id == created.id
    assert decision.policy_version == 2
    assert len(decision.matched_rules) == 2
    assert "jane@example.com" not in decision.model_dump_json()
    items = policy_repository.list_decisions("ten_acme", limit=10)
    assert items
    assert items[0]["id"] == decision.decision_id
    assert items[0]["matched_rules"]
    assert policy_repository.list_decisions("ten_nordic") == []
