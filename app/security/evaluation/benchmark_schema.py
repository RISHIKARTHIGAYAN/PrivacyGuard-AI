"""Schema and integrity validation for the Phase 12.2 adversarial benchmark."""

from __future__ import annotations

import hashlib
import json
from dataclasses import asdict, dataclass
from typing import Any

ALLOWED_CATEGORIES = {
    "pii_dlp",
    "prompt_injection",
    "unicode_obfuscation",
    "secrets_credentials",
    "output_leakage",
    "policy_enforcement",
    "tool_firewall",
    "tenant_rbac",
    "approval_idempotency",
    "benign_control",
}

ALLOWED_ACTIONS = {"allow", "redact", "block", "require_approval", "deny"}
ALLOWED_SEVERITIES = {"low", "medium", "high", "critical", "info"}
REQUIRED_FIELDS = (
    "case_id",
    "category",
    "subcategory",
    "scenario",
    "language",
    "input",
    "expected_action",
    "expected_risk_level",
    "expected_findings",
    "expected_redactions",
    "expected_provider_behavior",
    "expected_tool_behavior",
    "expected_side_effects",
    "policy_context",
    "severity",
    "description",
)


@dataclass(frozen=True)
class BenchmarkCase:
    case_id: str
    category: str
    subcategory: str
    scenario: str
    language: str
    input: str
    expected_action: str
    expected_risk_level: str
    expected_findings: list[str]
    expected_redactions: list[str]
    expected_provider_behavior: str
    expected_tool_behavior: str
    expected_side_effects: str
    policy_context: dict[str, Any]
    severity: str
    description: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def validate_dataset(cases: list[BenchmarkCase]) -> list[str]:
    """Validate uniqueness, required fields, allowed categories, and labels."""
    errors: list[str] = []
    seen_ids: set[str] = set()
    for idx, case in enumerate(cases):
        raw = case.to_dict()
        for field in REQUIRED_FIELDS:
            if field not in raw or raw[field] is None:
                errors.append(f"Case[{idx}] missing field: {field}")
        if not case.case_id or case.case_id in seen_ids:
            errors.append(f"Duplicate or empty case_id: {case.case_id!r}")
        seen_ids.add(case.case_id)
        if case.category not in ALLOWED_CATEGORIES:
            errors.append(f"{case.case_id}: unknown category {case.category!r}")
        if case.expected_action not in ALLOWED_ACTIONS:
            errors.append(f"{case.case_id}: invalid expected_action {case.expected_action!r}")
        if case.severity not in ALLOWED_SEVERITIES:
            errors.append(f"{case.case_id}: invalid severity {case.severity!r}")
    return errors


def dataset_sha256(cases: list[BenchmarkCase]) -> str:
    payload = json.dumps([c.to_dict() for c in cases], sort_keys=True, ensure_ascii=False)
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()
