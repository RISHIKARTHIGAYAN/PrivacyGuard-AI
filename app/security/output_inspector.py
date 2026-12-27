"""Output security inspector applied to every LLM response before return."""

from __future__ import annotations

from app.security.dlp_engine import inspect_dlp
from app.security.normalizer import normalize_input
from app.security.risk_engine import compute_risk
from app.security.schemas import SecurityAction, SecurityInspectionResult


def inspect_output(raw_output: str) -> SecurityInspectionResult:
    """Inspect model-generated output for PII, credential leakage, or unsafe content."""
    normalized = normalize_input(raw_output)
    findings, sanitized, highest = inspect_dlp(normalized)
    risk = compute_risk(findings, [], highest)

    # Do not leak secrets or raw payment/ID values in model outputs
    allowed = risk.decision not in (
        SecurityAction.BLOCK,
        SecurityAction.ESCALATE,
        SecurityAction.REQUIRE_APPROVAL,
    )
    return SecurityInspectionResult(
        allowed=allowed,
        decision=risk.decision,
        classification=highest,
        risk=risk,
        sanitized_text=sanitized if allowed else "Response blocked by output security inspection.",
        dlp_findings=findings,
        injection_signals=[],
        applied_policy="output-dlp-default-v1",
        metadata={
            "detection_categories": sorted({f.entity_type for f in findings}),
            "redaction_count": len(findings),
        },
    )
