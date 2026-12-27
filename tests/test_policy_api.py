from __future__ import annotations

import json

from fastapi.testclient import TestClient

from backend.db import get_conn, init_db
from backend.main import app


def _login(client: TestClient, email: str) -> dict[str, str]:
    res = client.post(
        "/api/auth/login",
        json={"email": email, "password": "PrivacyGuard!2026"},
    )
    assert res.status_code == 200, res.text
    return {"Authorization": f"Bearer {res.json()['access_token']}"}


def _create_active_policy(
    client: TestClient,
    headers: dict[str, str],
    payload: dict,
) -> dict:
    created = client.post("/api/policies", headers=headers, json=payload)
    assert created.status_code == 201, created.text
    policy_id = created.json()["id"]
    active = client.patch(
        f"/api/policies/{policy_id}/status",
        headers=headers,
        json={"status": "active", "expected_version": 1},
    )
    assert active.status_code == 200, active.text
    return active.json()["item"]


def test_policy_api_crud_rbac_versions_and_tenant_isolation():
    init_db()
    client = TestClient(app)
    admin = _login(client, "admin@privacyguard.ai")
    analyst = _login(client, "analyst@acme.ai")
    viewer = _login(client, "viewer@acme.ai")
    nordic = _login(client, "admin@nordicbank.example")

    denied = client.post(
        "/api/policies",
        headers=viewer,
        json={"name": "No permission", "decision": "block"},
    )
    assert denied.status_code == 403

    invalid = client.post(
        "/api/policies",
        headers=analyst,
        json={
            "name": "Unsafe policy",
            "decision": "block",
            "rules": [{"field": "raw_prompt", "operator": "contains", "value": "x"}],
        },
    )
    assert invalid.status_code == 422

    created = client.post(
        "/api/policies",
        headers=analyst,
        json={
            "name": "Block High Risk Emails",
            "description": "tenant-scoped",
            "action": "block",
            "priority": 2,
            "stage": "input",
            "conditions": {"categories": ["email"]},
            "rules": [{"field": "risk_score", "operator": "gte", "value": 1}],
        },
    )
    assert created.status_code == 201, created.text
    policy_id = created.json()["id"]
    assert created.json()["status"] == "draft"
    assert created.json()["version"] == 1

    assert client.get(f"/api/policies/{policy_id}", headers=nordic).status_code == 404
    assert (
        client.patch(
            f"/api/policies/{policy_id}/status",
            headers=nordic,
            json={"status": "active"},
        ).status_code
        == 404
    )
    assert (
        client.patch(
            f"/api/policies/{policy_id}",
            headers=nordic,
            json={"description": "cross-tenant"},
        ).status_code
        == 404
    )

    # Analyst can update but cannot activate.
    updated = client.patch(
        f"/api/policies/{policy_id}",
        headers=analyst,
        json={"description": "updated description", "expected_version": 1},
    )
    assert updated.status_code == 200, updated.text
    assert updated.json()["version"] == 2
    assert updated.json()["item"]["description"] == "updated description"

    cannot_activate = client.patch(
        f"/api/policies/{policy_id}/status",
        headers=analyst,
        json={"status": "active"},
    )
    assert cannot_activate.status_code == 403

    stale = client.patch(
        f"/api/policies/{policy_id}/status",
        headers=admin,
        json={"status": "active", "expected_version": 1},
    )
    assert stale.status_code == 409

    active = client.patch(
        f"/api/policies/{policy_id}/status",
        headers=admin,
        json={"status": "active", "expected_version": 2},
    )
    assert active.status_code == 200, active.text
    assert active.json()["version"] == 3

    versions = client.get(f"/api/policies/{policy_id}/versions", headers=admin)
    assert versions.status_code == 200
    assert [v["version"] for v in versions.json()["items"]] == [3, 2, 1]

    disabled = client.patch(
        f"/api/policies/{policy_id}/status",
        headers=admin,
        json={"status": "disabled"},
    )
    assert disabled.status_code == 200
    assert disabled.json()["status"] == "disabled"

    archived = client.delete(f"/api/policies/{policy_id}", headers=admin)
    assert archived.status_code == 200
    assert archived.json()["status"] == "archived"
    assert client.get(f"/api/policies/{policy_id}", headers=admin).json()["item"]["status"] == "archived"


def test_policy_simulation_and_gateway_enforcement_are_tenant_aware(monkeypatch):
    init_db()
    client = TestClient(app)
    acme_admin = _login(client, "admin@privacyguard.ai")
    nordic_admin = _login(client, "admin@nordicbank.example")
    operator = _login(client, "operator@acme.ai")

    simulated = client.post(
        "/api/policies/simulate",
        headers=acme_admin,
        json={"stage": "input", "categories": ["email"], "risk_score": 5},
    )
    assert simulated.status_code == 200
    assert simulated.json()["decision"]["action"] == "redact"
    assert simulated.json()["decision"]["policy_id"] == "pol_pii_redact"

    default_deny = client.post(
        "/api/policies/simulate",
        headers=acme_admin,
        json={"stage": "output", "categories": ["unknown"], "risk_score": 0},
    )
    # Baseline allow is active for all stages for seeded tenants.
    assert default_deny.json()["decision"]["action"] == "allow"

    calls: list[list[dict]] = []

    from app.llm_provider import MockLLMProvider

    class SpyProvider(MockLLMProvider):
        def complete(self, messages, tools=None):
            calls.append(messages)
            return super().complete(messages, tools)

    monkeypatch.setattr("backend.main.build_llm_provider", lambda: SpyProvider())
    dynamic = _create_active_policy(
        client,
        acme_admin,
        {
            "name": "Acme Block Emails Strict",
            "decision": "block",
            "priority": 1,
            "stage": "input",
            "conditions": {"categories": ["email"]},
        },
    )
    assert dynamic["status"] == "active"

    acme_blocked = client.post(
        "/api/gateway/evaluate",
        headers=operator,
        json={"raw_request": "Find a restaurant and email me at jane@example.com"},
    )
    assert acme_blocked.status_code == 200
    body = acme_blocked.json()
    assert body["decision"] == "blocked"
    assert body["policy_action"] == "block"
    assert body["policy_id"] == dynamic["id"]
    assert body["policy_decision_id"]
    assert len(calls) == 0
    assert "jane@example.com" not in json.dumps(body)

    # Nordic has its own strict block policy; Acme policy cannot affect or leak.
    nordic_policies = client.get("/api/policies", headers=nordic_admin).json()["items"]
    assert all(p["id"] != dynamic["id"] for p in nordic_policies)

    # Disabling the policy restores the seeded redact policy behavior.
    disabled = client.patch(
        f"/api/policies/{dynamic['id']}/status",
        headers=acme_admin,
        json={"status": "disabled"},
    )
    assert disabled.status_code == 200
    acme_redacted = client.post(
        "/api/gateway/evaluate",
        headers=operator,
        json={"raw_request": "Find a restaurant and email me at jane@example.com"},
    )
    assert acme_redacted.status_code == 200
    redacted_body = acme_redacted.json()
    assert redacted_body["ok"] is True, (
        redacted_body.get("error_code"),
        redacted_body.get("privacy_reasons"),
        redacted_body.get("policy_id"),
        redacted_body.get("policy_action"),
        redacted_body.get("security_tags"),
    )
    assert redacted_body["decision"] == "redacted"
    assert redacted_body["ok"] is True
    assert len(calls) == 1
    assert "jane@example.com" not in json.dumps(calls[0]).lower()

    decisions = client.get("/api/policy-decisions", headers=acme_admin).json()["items"]
    assert decisions
    assert any(d["policy_id"] == dynamic["id"] for d in decisions)
    assert any(d["stage"] == "provider" for d in decisions)
    assert any(d["stage"] == "output" for d in decisions)
    assert all("jane@example.com" not in json.dumps(d).lower() for d in decisions)


def test_policy_outage_fails_closed_before_provider(monkeypatch):
    init_db()
    client = TestClient(app)
    operator = _login(client, "operator@acme.ai")

    def boom(*args, **kwargs):
        raise RuntimeError("policy storage offline")

    monkeypatch.setattr(
        "app.security.policy.repository.evaluate_policies", boom
    )
    calls: list[int] = []
    monkeypatch.setattr(
        "backend.main.build_llm_provider",
        lambda: calls.append(1),
    )

    res = client.post(
        "/api/gateway/evaluate",
        headers=operator,
        json={"raw_request": "Find a quiet vegetarian restaurant in Amsterdam"},
    )
    assert res.status_code == 200
    body = res.json()
    assert body["ok"] is False
    assert body["decision"] == "blocked"
    assert body["error_code"] == "SECURITY_INSPECTION_FAILED"
    assert calls == []


def test_dynamic_tool_policy_forces_approval_and_approval_executes_safe_tool():
    init_db()
    client = TestClient(app)
    admin = _login(client, "admin@privacyguard.ai")
    analyst = _login(client, "analyst@acme.ai")
    operator = _login(client, "operator@acme.ai")
    _create_active_policy(
        client,
        admin,
        {
            "name": "Require Approval For Order Lookup",
            "decision": "require_approval",
            "priority": 1,
            "stage": "tool",
            "rules": [
                {
                    "field": "tool_name",
                    "operator": "eq",
                    "value": "lookup_order",
                }
            ],
        },
    )
    session = client.post(
        "/api/support-agent/sessions", headers=operator
    ).json()["id"]
    chat = client.post(
        f"/api/support-agent/sessions/{session}/chat",
        headers=operator,
        json={"message": "Check status of order ORD-1001"},
    )
    assert chat.status_code == 200, chat.text
    body = chat.json()
    assert body["decision"] == "require_approval"
    assert body["tool_call"]["status"] == "approval_required"
    approval_id = body["approval"]["approval_id"]

    with get_conn() as conn:
        before = conn.execute(
            "SELECT status FROM tool_calls WHERE approval_id = ?", (approval_id,)
        ).fetchone()["status"]
    assert before == "approval_required"

    approved = client.post(
        f"/api/approvals/{approval_id}/decision",
        headers=analyst,
        json={"decision": "approve"},
    )
    assert approved.status_code == 200, approved.text
    assert approved.json()["status"] == "executed"
    assert approved.json()["execution_result"]["output"]["found"] is True
    with get_conn() as conn:
        after = conn.execute(
            "SELECT status FROM tool_calls WHERE approval_id = ?", (approval_id,)
        ).fetchone()["status"]
        audit_actions = [
            row["action"]
            for row in conn.execute(
                "SELECT action FROM audit_logs WHERE resource_id = ? ORDER BY created_at",
                (approval_id,),
            ).fetchall()
        ]
    assert after == "executed"
    assert "approval.approve" in audit_actions
    assert "approval.execution.started" in audit_actions
    assert "approval.execution.succeeded" in audit_actions
