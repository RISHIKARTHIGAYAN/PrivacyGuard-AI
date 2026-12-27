from __future__ import annotations

from typing import Any

from .exceptions import PolicyValidationError
from .schemas import PolicyRule

ALLOWED_RULE_FIELDS = {
    "category",
    "classification",
    "tool_name",
    "tool_risk",
    "risk_level",
    "risk_score",
    "source_app",
    "stage",
}
ALLOWED_OPERATORS = {
    "eq",
    "equals",
    "in",
    "not_in",
    "neq",
    "gte",
    "lte",
    "exists",
}
ALLOWED_CONDITION_KEYS = {
    "categories",
    "tools",
    "risk_levels",
    "classifications",
    "min_risk_score",
    "max_risk_score",
    "tool_risk",
    "source_apps",
    "fail_closed",
    "stage",
    "prompt_injection",
}
MAX_RULES = 50
MAX_VALUES = 100


def _normalize_operator(operator: str) -> str:
    op = str(operator or "").strip().lower()
    if op == "equals":
        op = "eq"
    if op not in ALLOWED_OPERATORS:
        raise PolicyValidationError(f"Unsupported policy rule operator: {operator!r}")
    return op


def _normalize_field(field: str) -> str:
    name = str(field or "").strip().lower()
    if name == "categories":
        name = "category"
    if name == "tools":
        name = "tool_name"
    if name not in ALLOWED_RULE_FIELDS:
        raise PolicyValidationError(f"Unsupported policy rule field: {field!r}")
    return name


def _is_scalar(value: Any) -> bool:
    return isinstance(value, (str, int, float, bool)) or value is None


def normalize_rule(rule: PolicyRule | dict[str, Any]) -> dict[str, Any]:
    if isinstance(rule, PolicyRule):
        raw = rule.model_dump()
    elif isinstance(rule, dict):
        extra = set(rule) - {"field", "operator", "values", "value"}
        if extra:
            raise PolicyValidationError(
                f"Unsupported policy rule keys: {sorted(extra)}"
            )
        raw = dict(rule)
    else:
        raise PolicyValidationError("Policy rules must be objects.")

    field = _normalize_field(raw.get("field", ""))
    operator = _normalize_operator(raw.get("operator", "in"))
    values = raw.get("values")
    if values is None:
        value = raw.get("value")
        values = [] if value is None else [value]
    if not isinstance(values, list):
        values = [values]
    if len(values) > MAX_VALUES:
        raise PolicyValidationError("Policy rule has too many values.")
    for value in values:
        if isinstance(value, (dict, list, tuple, set)):
            raise PolicyValidationError("Policy rule values must be scalar.")
        if not _is_scalar(value):
            raise PolicyValidationError("Policy rule values must be scalar.")

    if operator == "exists":
        if values and not all(isinstance(v, bool) for v in values):
            raise PolicyValidationError("'exists' operator values must be booleans.")
    elif not values:
        raise PolicyValidationError("Policy rule requires at least one value.")

    if field == "risk_score":
        if operator not in ("eq", "neq", "in", "not_in", "gte", "lte"):
            raise PolicyValidationError("Unsupported operator for risk_score.")
        for value in values:
            if isinstance(value, bool) or not isinstance(value, (int, float)):
                raise PolicyValidationError("risk_score values must be numeric.")
            if value < 0 or value > 100:
                raise PolicyValidationError("risk_score values must be 0..100.")
    if field in ("risk_level", "classification", "tool_risk", "stage"):
        for value in values:
            if not isinstance(value, str) or not value.strip():
                raise PolicyValidationError(f"{field} values must be non-empty strings.")

    return {
        "field": field,
        "operator": operator,
        "values": values,
    }


def _list_condition(conditions: dict[str, Any], key: str) -> list[Any]:
    value = conditions.get(key)
    if value is None:
        return []
    if not isinstance(value, list):
        value = [value]
    for item in value:
        if isinstance(item, (dict, list, tuple, set)):
            raise PolicyValidationError(f"conditions.{key} must contain scalars.")
    return value


def conditions_to_rules(conditions: dict[str, Any] | None) -> list[dict[str, Any]]:
    if conditions is None:
        return []
    if not isinstance(conditions, dict):
        raise PolicyValidationError("Policy conditions must be an object.")
    unknown = set(conditions) - ALLOWED_CONDITION_KEYS
    if unknown:
        raise PolicyValidationError(
            f"Unsupported legacy policy conditions: {sorted(unknown)}"
        )

    rules: list[dict[str, Any]] = []

    categories = _list_condition(conditions, "categories")
    if conditions.get("prompt_injection"):
        categories = [*categories, "prompt_injection"]
    if categories:
        rules.append(
            normalize_rule(
                {"field": "category", "operator": "in", "values": categories}
            )
        )

    tools = _list_condition(conditions, "tools")
    if tools:
        rules.append(
            normalize_rule(
                {"field": "tool_name", "operator": "in", "values": tools}
            )
        )

    risk_levels = _list_condition(conditions, "risk_levels")
    if risk_levels:
        rules.append(
            normalize_rule(
                {"field": "risk_level", "operator": "in", "values": risk_levels}
            )
        )

    classifications = _list_condition(conditions, "classifications")
    if classifications:
        rules.append(
            normalize_rule(
                {
                    "field": "classification",
                    "operator": "in",
                    "values": classifications,
                }
            )
        )

    tool_risk = _list_condition(conditions, "tool_risk")
    if tool_risk:
        rules.append(
            normalize_rule(
                {"field": "tool_risk", "operator": "in", "values": tool_risk}
            )
        )

    source_apps = _list_condition(conditions, "source_apps")
    if source_apps:
        rules.append(
            normalize_rule(
                {"field": "source_app", "operator": "in", "values": source_apps}
            )
        )

    if "min_risk_score" in conditions:
        rules.append(
            normalize_rule(
                {
                    "field": "risk_score",
                    "operator": "gte",
                    "values": [conditions["min_risk_score"]],
                }
            )
        )
    if "max_risk_score" in conditions:
        rules.append(
            normalize_rule(
                {
                    "field": "risk_score",
                    "operator": "lte",
                    "values": [conditions["max_risk_score"]],
                }
            )
        )

    if "fail_closed" in conditions and not isinstance(
        conditions["fail_closed"], bool
    ):
        raise PolicyValidationError("conditions.fail_closed must be boolean.")
    if "stage" in conditions and not isinstance(conditions["stage"], str):
        raise PolicyValidationError("conditions.stage must be a string.")

    return rules


def validate_definition(
    *,
    conditions: dict[str, Any] | None,
    rules: list[PolicyRule | dict[str, Any]] | None,
) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    normalized_conditions = dict(conditions or {})
    derived = conditions_to_rules(normalized_conditions)
    explicit: list[dict[str, Any]] = []
    if rules:
        if len(rules) > MAX_RULES:
            raise PolicyValidationError("Too many policy rules.")
        explicit = [normalize_rule(rule) for rule in rules]
    return normalized_conditions, [*derived, *explicit]
