"""Unified Phase 10 security inspection pipeline."""

from __future__ import annotations

import time

from app.security.dlp_engine import inspect_dlp
from app.security.injection_detector import detect_injections
from app.security.normalizer import normalize_input
from app.security.risk_engine import compute_risk
from app.security.schemas import SecurityAction, SecurityInspectionResult


def inspect_input(
    text: str,
    *,
    tool_risk: str | None = None,
    policy_name: str = "default-enterprise-v1",
) -> SecurityInspectionResult:
    """Run input normalization, DLP inspection, injection detection, and risk scoring."""
    started = time.perf_counter()
    normalized = normalize_input(text)
    dlp_findings, sanitized, classification = inspect_dlp(normalized)
    injection_signals = detect_injections(normalized)
    risk = compute_risk(dlp_findings, injection_signals, classification, tool_risk=tool_risk)
    latency_ms = max(0, int((time.perf_counter() - started) * 1000))

    allowed = risk.decision in (
        SecurityAction.ALLOW,
        SecurityAction.REDACT,
        SecurityAction.ALLOW_WITH_REDACTION,
    )
    return SecurityInspectionResult(
        allowed=allowed,
        decision=risk.decision,
        classification=classification,
        risk=risk,
        sanitized_text=sanitized,
        dlp_findings=dlp_findings,
        injection_signals=injection_signals,
        applied_policy=policy_name,
        latency_ms=latency_ms,
        metadata={
            "normalized_length": len(normalized),
            "detection_categories": sorted(
                {f.entity_type for f in dlp_findings}
                | {s.category for s in injection_signals}
            ),
            "redaction_count": len(dlp_findings),
        },
    )
