"""Explainable risk scoring engine (0-100 normalized, deduplicated by category)."""

from __future__ import annotations

from app.security.schemas import (
    DataClassification,
    DetectionFinding,
    InjectionSignal,
    RiskAssessment,
    RiskLevel,
    RiskSignal,
    SecurityAction,
)

CLASSIFICATION_SCORE = {
    DataClassification.PUBLIC: 0,
    DataClassification.INTERNAL: 10,
    DataClassification.CONFIDENTIAL: 25,
    DataClassification.RESTRICTED: 55,
    DataClassification.SECRET: 80,
}

TOOL_RISK_SCORE = {"LOW": 5, "MEDIUM": 15, "HIGH": 35, "CRITICAL": 55}


def compute_risk(
    dlp_findings: list[DetectionFinding],
    injection_signals: list[InjectionSignal],
    classification: DataClassification,
    tool_risk: str | None = None,
    *,
    high_threshold: int = 40,
    critical_threshold: int = 70,
) -> RiskAssessment:
    """Compute a deterministic, explainable 0-100 risk score without double-counting."""
    signals: list[RiskSignal] = []
    score = 0

    # 1. Sensitive data / DLP (take highest single classification contribution)
    dlp_contrib = CLASSIFICATION_SCORE.get(classification, 0)
    if dlp_findings and dlp_contrib > 0:
        max_conf = max(f.confidence for f in dlp_findings)
        signals.append(
            RiskSignal(
                category="SENSITIVE_DATA",
                severity="CRITICAL" if dlp_contrib >= 70 else "HIGH" if dlp_contrib >= 40 else "MEDIUM",
                confidence=max_conf,
                contribution=dlp_contrib,
            )
        )
        score += dlp_contrib

    # 2. Prompt injection (take highest single injection signal contribution)
    if injection_signals:
        best_pi = max(injection_signals, key=lambda s: s.confidence)
        pi_contrib = 75 if best_pi.severity == "CRITICAL" else 60
        signals.append(
            RiskSignal(
                category="PROMPT_INJECTION",
                severity=best_pi.severity,
                confidence=best_pi.confidence,
                contribution=pi_contrib,
            )
        )
        # Diminishing bonus if combined with DLP instead of blind sum
        score += pi_contrib if score == 0 else min(pi_contrib, 35)

    # 3. Optional tool risk
    tr = tool_risk.upper() if tool_risk else None
    if tr:
        tr_contrib = TOOL_RISK_SCORE.get(tr, 0)
        if tr_contrib > 0:
            signals.append(
                RiskSignal(
                    category="TOOL_RISK",
                    severity=tr,
                    confidence=1.0,
                    contribution=tr_contrib,
                )
            )
            score += tr_contrib if score < 60 else min(tr_contrib, 15)

    bounded = max(0, min(100, score))

    if bounded >= critical_threshold:
        level = RiskLevel.CRITICAL
        decision = SecurityAction.BLOCK
        reason = "Critical risk detected across security signals; request blocked fail-closed."
    elif bounded >= high_threshold:
        level = RiskLevel.HIGH
        decision = SecurityAction.BLOCK if injection_signals else SecurityAction.ALLOW_WITH_REDACTION
        reason = "High risk detected; enforcing protective block or redaction policy."
    elif bounded >= 20:
        level = RiskLevel.GUARDED
        decision = SecurityAction.ALLOW_WITH_REDACTION if dlp_findings else SecurityAction.ALLOW
        reason = "Sensitive information detected; applying redaction before forwarding."
    else:
        level = RiskLevel.LOW
        decision = SecurityAction.ALLOW
        reason = "No high-risk security signals detected."

    # High-risk tool calls require explicit approval instead of silent execution.
    if tr in ("HIGH", "CRITICAL") and not dlp_findings and not injection_signals:
        level = RiskLevel.CRITICAL if bounded >= critical_threshold else RiskLevel.HIGH
        decision = SecurityAction.REQUIRE_APPROVAL
        reason = "High-risk tool operation requires explicit human approval before execution."

    # DLP rules marked BLOCK (payment cards, government IDs, secrets) must block.
    blocking_findings = [
        f for f in dlp_findings if f.action == SecurityAction.BLOCK
    ]
    secret_findings = [
        f for f in dlp_findings if f.classification == DataClassification.SECRET
    ]
    if blocking_findings or secret_findings:
        if secret_findings:
            level = RiskLevel.CRITICAL
            bounded = max(bounded, 80)
            reason = "Secret or credential material detected; blocked to prevent leakage."
        else:
            level = RiskLevel.HIGH if level != RiskLevel.CRITICAL else RiskLevel.CRITICAL
            reason = "Sensitive regulated identifier or payment data detected; blocked by DLP policy."
        decision = SecurityAction.BLOCK

    return RiskAssessment(
        risk_score=bounded,
        risk_level=level,
        decision=decision,
        signals=signals,
        reason=reason,
    )
