from __future__ import annotations

import hashlib
import json
import uuid
from typing import Any

from backend.db import get_conn, log_audit, new_id, utc_now_iso

from .evaluator import resolve_policy_decisions
from .exceptions import PolicyNotFoundError, PolicyStateConflict, PolicyValidationError
from .schemas import (
    EvaluationSubject,
    PolicyAction,
    PolicyDecision,
    PolicyDefinition,
    PolicyRule,
    PolicyStage,
    PolicyStatus,
    RuleMatch,
)
from .validator import validate_definition

_ALLOWED_STATUS = {item.value for item in PolicyStatus}
_ALLOWED_ACTIONS = {item.value for item in PolicyAction}


def _policy_id_for_tenant(tenant_id: str) -> str:
    digest = hashlib.sha256(tenant_id.encode("utf-8")).hexdigest()[:10]
    return f"pol_default_allow_{digest}"


def _rules_from_row(row: Any) -> list[dict[str, Any]]:
    raw = row["rules_json"] if "rules_json" in row.keys() else "[]"
    try:
        parsed = json.loads(raw or "[]")
    except (TypeError, ValueError) as exc:
        raise PolicyValidationError("Stored policy rules are malformed.") from exc
    if not isinstance(parsed, list):
        raise PolicyValidationError("Stored policy rules must be a list.")
    if parsed:
        return parsed
    conditions = json.loads(row["conditions_json"] or "{}")
    _, derived = validate_definition(conditions=conditions, rules=[])
    return derived


def row_to_policy(row: Any) -> PolicyDefinition:
    conditions = json.loads(row["conditions_json"] or "{}")
    rules = _rules_from_row(row)
    stage = row["stage"] if "stage" in row.keys() and row["stage"] else "all"
    return PolicyDefinition(
        id=row["id"],
        tenant_id=row["tenant_id"],
        name=row["name"],
        description=row["description"],
        priority=int(row["priority"]),
        action=PolicyAction(row["decision"]),
        status=PolicyStatus(row["status"]),
        stage=PolicyStage(stage),
        version=int(row["version"]),
        conditions=conditions,
        rules=[PolicyRule.model_validate(rule) for rule in rules],
        updated_by=row["updated_by"],
        created_at=row["created_at"],
        updated_at=row["updated_at"],
    )


def policy_to_api(policy: PolicyDefinition) -> dict[str, Any]:
    data = policy.model_dump(mode="json")
    data["decision"] = policy.action.value
    return data


def _snapshot(conn: Any, policy: PolicyDefinition, created_by: str) -> None:
    conn.execute(
        """INSERT OR REPLACE INTO policy_versions
        (id, policy_id, tenant_id, version, name, description, decision, priority,
         status, stage, conditions_json, rules_json, created_by, created_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
        (
            new_id("polver"),
            policy.id,
            policy.tenant_id,
            policy.version,
            policy.name,
            policy.description,
            policy.action.value,
            policy.priority,
            policy.status.value,
            policy.stage.value,
            json.dumps(policy.conditions, sort_keys=True),
            json.dumps([rule.model_dump(mode="json") for rule in policy.rules]),
            created_by,
            policy.updated_at,
        ),
    )


def ensure_default_policy(conn: Any, tenant_id: str, actor: str = "system") -> str:
    baseline_id = _policy_id_for_tenant(tenant_id)
    existing = conn.execute(
        "SELECT id FROM policies WHERE id = ? AND tenant_id = ?",
        (baseline_id, tenant_id),
    ).fetchone()
    if existing:
        return baseline_id
    now = utc_now_iso()
    conn.execute(
        """INSERT INTO policies
        (id, tenant_id, name, description, decision, priority, status, version,
         conditions_json, rules_json, stage, updated_by, created_at, updated_at)
        VALUES (?, ?, ?, ?, 'allow', 1000, 'active', 1, '{}', '[]', 'all', ?, ?, ?)""",
        (
            baseline_id,
            tenant_id,
            "Default Safe Allow",
            "Baseline deterministic policy for benign traffic; all other paths remain fail-closed.",
            actor,
            now,
            now,
        ),
    )
    policy = row_to_policy(
        conn.execute("SELECT * FROM policies WHERE id = ?", (baseline_id,)).fetchone()
    )
    _snapshot(conn, policy, actor)
    return baseline_id


def _create_with_conn(
    conn: Any,
    tenant_id: str,
    *,
    name: str,
    description: str,
    action: str,
    priority: int,
    stage: str,
    conditions: dict[str, Any],
    rules: list[PolicyRule | dict[str, Any]],
    actor: str,
) -> PolicyDefinition:
    if action not in _ALLOWED_ACTIONS:
        raise PolicyValidationError(f"Unsupported policy action: {action!r}")
    if stage not in {item.value for item in PolicyStage}:
        raise PolicyValidationError(f"Unsupported policy stage: {stage!r}")
    normalized_conditions, normalized_rules = validate_definition(
        conditions=conditions, rules=rules
    )
    policy_id = new_id("pol")
    now = utc_now_iso()
    conn.execute(
        """INSERT INTO policies
        (id, tenant_id, name, description, decision, priority, status, version,
         conditions_json, rules_json, stage, updated_by, created_at, updated_at)
        VALUES (?, ?, ?, ?, ?, ?, 'draft', 1, ?, ?, ?, ?, ?, ?)""",
        (
            policy_id,
            tenant_id,
            name,
            description,
            action,
            priority,
            json.dumps(normalized_conditions, sort_keys=True),
            json.dumps(normalized_rules),
            stage,
            actor,
            now,
            now,
        ),
    )
    policy = row_to_policy(
        conn.execute("SELECT * FROM policies WHERE id = ?", (policy_id,)).fetchone()
    )
    _snapshot(conn, policy, actor)
    return policy


def list_policies(tenant_id: str) -> list[PolicyDefinition]:
    with get_conn(tenant_id=tenant_id) as conn:
        rows = conn.execute(
            """SELECT * FROM policies WHERE tenant_id = ?
               ORDER BY priority ASC, created_at DESC, id ASC""",
            (tenant_id,),
        ).fetchall()
    return [row_to_policy(row) for row in rows]


def get_policy(tenant_id: str, policy_id: str) -> PolicyDefinition:
    with get_conn(tenant_id=tenant_id) as conn:
        row = conn.execute(
            "SELECT * FROM policies WHERE id = ? AND tenant_id = ?",
            (policy_id, tenant_id),
        ).fetchone()
    if not row:
        raise PolicyNotFoundError("Policy not found")
    return row_to_policy(row)


def create_policy(
    tenant_id: str,
    *,
    name: str,
    description: str,
    action: str,
    priority: int,
    stage: str,
    conditions: dict[str, Any],
    rules: list[PolicyRule | dict[str, Any]],
    actor: str,
    actor_role: str = "",
) -> PolicyDefinition:
    with get_conn(tenant_id=tenant_id) as conn:
        policy = _create_with_conn(
            conn,
            tenant_id,
            name=name,
            description=description,
            action=action,
            priority=priority,
            stage=stage,
            conditions=conditions,
            rules=rules,
            actor=actor,
        )
        log_audit(
            conn,
            tenant_id,
            actor,
            actor_role or "system",
            "policy.create",
            "policy",
            policy.id,
            "success",
            {
                "version": policy.version,
                "action": policy.action.value,
                "priority": policy.priority,
                "stage": policy.stage.value,
            },
        )
    return policy


def update_policy(
    tenant_id: str,
    policy_id: str,
    *,
    updates: dict[str, Any],
    actor: str,
    actor_role: str = "",
    expected_version: int | None = None,
) -> PolicyDefinition:
    with get_conn(tenant_id=tenant_id) as conn:
        conn.execute("BEGIN IMMEDIATE")
        row = conn.execute(
            "SELECT * FROM policies WHERE id = ? AND tenant_id = ?",
            (policy_id, tenant_id),
        ).fetchone()
        if not row:
            raise PolicyNotFoundError("Policy not found")
        current = row_to_policy(row)
        if expected_version is not None and expected_version != current.version:
            raise PolicyStateConflict("Policy version conflict")

        next_name = updates.get("name", current.name)
        next_description = updates.get("description", current.description)
        next_action = updates.get("action", current.action.value)
        next_priority = int(updates.get("priority", current.priority))
        next_stage = updates.get("stage", current.stage.value)
        next_conditions = updates.get("conditions", current.conditions)
        if "conditions" not in updates and "rules" not in updates:
            normalized_conditions = next_conditions
            normalized_rules = [rule.model_dump() for rule in current.rules]
        elif "rules" not in updates:
            normalized_conditions, normalized_rules = validate_definition(
                conditions=next_conditions, rules=[]
            )
        else:
            normalized_conditions, normalized_rules = validate_definition(
                conditions=next_conditions, rules=updates.get("rules") or []
            )
        if next_action not in _ALLOWED_ACTIONS:
            raise PolicyValidationError("Unsupported policy action.")
        if next_stage not in {item.value for item in PolicyStage}:
            raise PolicyValidationError("Unsupported policy stage.")
        next_version = current.version + 1
        now = utc_now_iso()
        cur = conn.execute(
            """UPDATE policies
               SET name = ?, description = ?, decision = ?, priority = ?, stage = ?,
                   conditions_json = ?, rules_json = ?, version = ?, updated_by = ?, updated_at = ?
               WHERE id = ? AND tenant_id = ? AND version = ?""",
            (
                next_name,
                next_description,
                next_action,
                next_priority,
                next_stage,
                json.dumps(normalized_conditions, sort_keys=True),
                json.dumps(normalized_rules),
                next_version,
                actor,
                now,
                policy_id,
                tenant_id,
                current.version,
            ),
        )
        if cur.rowcount != 1:
            raise PolicyStateConflict("Policy update conflicted with another writer")
        updated = row_to_policy(
            conn.execute(
                "SELECT * FROM policies WHERE id = ? AND tenant_id = ?",
                (policy_id, tenant_id),
            ).fetchone()
        )
        _snapshot(conn, updated, actor)
        log_audit(
            conn,
            tenant_id,
            actor,
            actor_role or "system",
            "policy.update",
            "policy",
            policy_id,
            "success",
            {
                "previous_version": current.version,
                "version": updated.version,
                "action": updated.action.value,
                "priority": updated.priority,
                "stage": updated.stage.value,
            },
        )
    return updated


_TRANSITIONS: dict[str, set[str]] = {
    "draft": {"active", "disabled", "archived"},
    "active": {"draft", "disabled", "archived"},
    "disabled": {"draft", "active", "archived"},
    "archived": {"draft"},
}


def set_policy_status(
    tenant_id: str,
    policy_id: str,
    status: str,
    *,
    actor: str,
    actor_role: str = "",
    expected_version: int | None = None,
) -> PolicyDefinition:
    if status not in _ALLOWED_STATUS:
        raise PolicyValidationError("Unsupported policy status.")
    with get_conn(tenant_id=tenant_id) as conn:
        conn.execute("BEGIN IMMEDIATE")
        row = conn.execute(
            "SELECT * FROM policies WHERE id = ? AND tenant_id = ?",
            (policy_id, tenant_id),
        ).fetchone()
        if not row:
            raise PolicyNotFoundError("Policy not found")
        current = row_to_policy(row)
        if expected_version is not None and expected_version != current.version:
            raise PolicyStateConflict("Policy version conflict")
        if current.status.value == status:
            return current
        if status not in _TRANSITIONS.get(current.status.value, set()):
            raise PolicyStateConflict(
                f"Invalid policy status transition: {current.status.value} -> {status}"
            )
        next_version = current.version + 1
        now = utc_now_iso()
        cur = conn.execute(
            """UPDATE policies
               SET status = ?, version = ?, updated_by = ?, updated_at = ?
               WHERE id = ? AND tenant_id = ? AND version = ?""",
            (
                status,
                next_version,
                actor,
                now,
                policy_id,
                tenant_id,
                current.version,
            ),
        )
        if cur.rowcount != 1:
            raise PolicyStateConflict("Policy status update conflicted with another writer")
        updated = row_to_policy(
            conn.execute(
                "SELECT * FROM policies WHERE id = ? AND tenant_id = ?",
                (policy_id, tenant_id),
            ).fetchone()
        )
        _snapshot(conn, updated, actor)
        log_audit(
            conn,
            tenant_id,
            actor,
            actor_role or "system",
            f"policy.{status}",
            "policy",
            policy_id,
            "success",
            {
                "previous_status": current.status.value,
                "status": status,
                "version": updated.version,
            },
        )
    return updated


def archive_policy(
    tenant_id: str,
    policy_id: str,
    *,
    actor: str,
    actor_role: str = "",
    expected_version: int | None = None,
) -> PolicyDefinition:
    current = get_policy(tenant_id, policy_id)
    if current.status.value == "archived":
        return current
    return set_policy_status(
        tenant_id,
        policy_id,
        "archived",
        actor=actor,
        actor_role=actor_role,
        expected_version=expected_version,
    )


def list_policy_versions(tenant_id: str, policy_id: str) -> list[dict[str, Any]]:
    with get_conn(tenant_id=tenant_id) as conn:
        exists = conn.execute(
            "SELECT id FROM policies WHERE id = ? AND tenant_id = ?",
            (policy_id, tenant_id),
        ).fetchone()
        if not exists:
            raise PolicyNotFoundError("Policy not found")
        rows = conn.execute(
            """SELECT * FROM policy_versions
               WHERE tenant_id = ? AND policy_id = ?
               ORDER BY version DESC""",
            (tenant_id, policy_id),
        ).fetchall()
    items: list[dict[str, Any]] = []
    for row in rows:
        data = dict(row)
        data["conditions"] = json.loads(data.pop("conditions_json") or "{}")
        data["rules"] = json.loads(data.pop("rules_json") or "[]")
        items.append(data)
    return items


def _store_decision(decision: PolicyDecision) -> None:
    with get_conn(tenant_id=decision.tenant_id) as conn:
        conn.execute(
            """INSERT INTO policy_decisions
            (id, tenant_id, stage, action, policy_id, policy_version, risk_level,
             risk_score, matched_rules_json, categories_json, default_applied,
             reason, correlation_id, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            (
                decision.decision_id,
                decision.tenant_id,
                decision.stage.value,
                decision.action.value,
                decision.policy_id,
                decision.policy_version,
                decision.risk_level,
                decision.risk_score,
                json.dumps(
                    [match.model_dump(mode="json") for match in decision.matched_rules]
                ),
                json.dumps(decision.categories),
                1 if decision.default_applied else 0,
                decision.reason,
                decision.correlation_id,
                decision.created_at,
            ),
        )


def evaluate_policies(
    subject: EvaluationSubject,
    *,
    decision_id: str | None = None,
    correlation_id: str = "",
    persist: bool = True,
) -> PolicyDecision:
    policies = list_policies(subject.tenant_id)
    decision_key = decision_id or f"poldec_{uuid.uuid4().hex}"
    resolution = resolve_policy_decisions(
        policies,
        subject,
        decision_id=decision_key,
        correlation_id=correlation_id,
    )
    policy: PolicyDefinition | None = resolution["policy"]
    decision = PolicyDecision(
        decision_id=decision_key,
        tenant_id=subject.tenant_id,
        stage=subject.stage,
        action=resolution["action"],
        policy_id=policy.id if policy else None,
        policy_version=policy.version if policy else None,
        policy_name=policy.name if policy else None,
        matched_rules=resolution["matched_rules"],
        evaluated_policy_count=resolution["evaluated_policy_count"],
        applicable_policy_count=resolution["applicable_policy_count"],
        default_applied=resolution["default_applied"],
        risk_level=subject.risk_level,
        risk_score=subject.risk_score,
        categories=sorted(subject.normalized_categories()),
        reason=resolution["reason"],
        correlation_id=correlation_id,
    )
    if persist:
        _store_decision(decision)
    return decision


def list_decisions(
    tenant_id: str,
    *,
    limit: int = 100,
    stage: str | None = None,
) -> list[dict[str, Any]]:
    with get_conn(tenant_id=tenant_id) as conn:
        if stage:
            rows = conn.execute(
                """SELECT * FROM policy_decisions
                   WHERE tenant_id = ? AND stage = ?
                   ORDER BY created_at DESC LIMIT ?""",
                (tenant_id, stage, limit),
            ).fetchall()
        else:
            rows = conn.execute(
                """SELECT * FROM policy_decisions
                   WHERE tenant_id = ? ORDER BY created_at DESC LIMIT ?""",
                (tenant_id, limit),
            ).fetchall()
    items: list[dict[str, Any]] = []
    for row in rows:
        data = dict(row)
        data["matched_rules"] = json.loads(data.pop("matched_rules_json") or "[]")
        data["categories"] = json.loads(data.pop("categories_json") or "[]")
        data["default_applied"] = bool(data["default_applied"])
        items.append(data)
    return items
