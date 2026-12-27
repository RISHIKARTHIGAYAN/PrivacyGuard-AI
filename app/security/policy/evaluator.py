from __future__ import annotations

from typing import Any

from .schemas import EvaluationSubject, PolicyAction, PolicyDefinition, RuleMatch


def _equal(field: str, left: Any, right: Any) -> bool:
    if field == "risk_score":
        try:
            return float(left) == float(right)
        except (TypeError, ValueError):
            return False
    text_left = str(left).strip().lower()
    text_right = str(right).strip().lower()
    return text_left == text_right


def _field_values(field: str, subject: EvaluationSubject) -> list[Any]:
    if field == "category":
        return sorted(subject.normalized_categories())
    if field == "classification":
        return [subject.classification]
    if field == "tool_name":
        return [subject.tool_name] if subject.tool_name else []
    if field == "tool_risk":
        return [subject.tool_risk] if subject.tool_risk else []
    if field == "risk_level":
        return [subject.risk_level]
    if field == "risk_score":
        return [subject.risk_score]
    if field == "source_app":
        return [subject.source_app] if subject.source_app else []
    if field == "stage":
        return [subject.stage.value]
    return []


def rule_matches(rule: dict[str, Any], subject: EvaluationSubject) -> bool:
    field = str(rule["field"])
    operator = str(rule["operator"])
    expected = list(rule.get("values") or [])
    actual = _field_values(field, subject)

    if operator == "exists":
        want = bool(expected[0]) if expected else True
        return bool(actual) is want
    if not actual:
        return False

    def values_match(wanted: list[Any]) -> bool:
        if field == "category":
            actual_values = {str(v).lower() for v in actual}
            return any(str(w).strip().lower() in actual_values for w in wanted)
        return any(_equal(field, a, w) for a in actual for w in wanted)

    if operator in ("eq", "equals"):
        return values_match(expected)
    if operator == "in":
        return values_match(expected)
    if operator == "neq":
        return not values_match(expected)
    if operator == "not_in":
        return not values_match(expected)
    if operator in ("gte", "lte"):
        if field != "risk_score":
            return False
        try:
            actual_value = float(actual[0])
            threshold = float(expected[0])
        except (TypeError, ValueError):
            return False
        return actual_value >= threshold if operator == "gte" else actual_value <= threshold
    return False


def evaluate_policy_definition(
    policy: PolicyDefinition,
    subject: EvaluationSubject,
) -> tuple[bool, list[RuleMatch]]:
    if policy.status.value != "active":
        return False, []
    if policy.stage.value != "all" and policy.stage.value != subject.stage.value:
        return False, []
    rules = [rule.model_dump() for rule in policy.rules]
    matches: list[RuleMatch] = []
    for index, rule in enumerate(rules):
        matched = rule_matches(rule, subject)
        if not matched:
            return False, []
        matches.append(
            RuleMatch(
                policy_id=policy.id,
                policy_version=policy.version,
                rule_index=index,
                field=rule["field"],
                operator=rule["operator"],
                values=list(rule.get("values") or []),
                explanation=(
                    f"{rule['field']} {rule['operator']} "
                    f"{rule.get('values')} matched"
                ),
            )
        )
    return True, matches


ACTION_PRIORITY = {
    PolicyAction.BLOCK: 4,
    PolicyAction.REQUIRE_APPROVAL: 3,
    PolicyAction.REDACT: 2,
    PolicyAction.ALLOW: 1,
}


def resolve_policy_decisions(
    policies: list[PolicyDefinition],
    subject: EvaluationSubject,
    *,
    decision_id: str,
    correlation_id: str = "",
) -> dict[str, Any]:
    active = [p for p in policies if p.status.value == "active"]
    applicable: list[tuple[PolicyDefinition, list[RuleMatch]]] = []
    for policy in active:
        matched, matches = evaluate_policy_definition(policy, subject)
        if matched:
            applicable.append((policy, matches))

    if not applicable:
        return {
            "action": PolicyAction.BLOCK,
            "policy": None,
            "matched_rules": [],
            "evaluated_policy_count": len(policies),
            "applicable_policy_count": 0,
            "default_applied": True,
            "reason": "No applicable active policy; denied fail-closed by default.",
        }

    applicable.sort(key=lambda pair: (pair[0].priority, pair[0].id, -pair[0].version))
    highest_priority = applicable[0][0].priority
    top = [pair for pair in applicable if pair[0].priority == highest_priority]
    winner, winner_matches = sorted(
        top,
        key=lambda pair: (
            -ACTION_PRIORITY[pair[0].action],
            pair[0].id,
            -pair[0].version,
        ),
    )[0]

    conflicts = [pair[0].action.value for pair in top if pair[0].id != winner.id]
    reason = (
        f"Policy '{winner.name}' v{winner.version} at priority {winner.priority} "
        f"selected action '{winner.action.value}'."
    )
    if conflicts:
        reason += (
            " Same-priority conflict resolved by security-dominant ordering "
            f"(competing actions: {sorted(set(conflicts))})."
        )
    return {
        "action": winner.action,
        "policy": winner,
        "matched_rules": winner_matches,
        "evaluated_policy_count": len(policies),
        "applicable_policy_count": len(applicable),
        "default_applied": False,
        "reason": reason,
    }
