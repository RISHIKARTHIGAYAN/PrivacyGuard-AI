"""Security decision engine for PrivacyGuard AI."""

from __future__ import annotations

import uuid
from dataclasses import dataclass
from typing import Optional

from app.security.schemas import (
    DataClassification,
    DetectionFinding,
    InjectionSignal,
    RiskAssessment,
    RiskLevel,
    SecurityAction,
    SecurityDecision,
)


@dataclass
class DecisionEngine:
    """Evaluates risk and produces an explicit, explainable security decision."""

    policy_id: str = "default-enterprise-v1"
    high_risk_threshold: int = 40
    critical_threshold: int = 70

    def evaluate(
        self,
        risk: RiskAssessment,
        *,
        dlp_findings: Optional[list[DetectionFinding]] = None,
        injection_signals: Optional[list[InjectionSignal]] = None,
    ) -> SecurityDecision:
        """Map a RiskAssessment and detections to an explicit policy decision."""
        findings = list(dlp_findings or [])
        signals = list(injection_signals or [])
        action = risk.decision
        level = risk.risk_level
        reason = risk.reason

        secret = any(
            f.classification == DataClassification.SECRET for f in findings
        )
        blocking = any(f.action == SecurityAction.BLOCK for f in findings)

        if secret:
            action = SecurityAction.BLOCK
            level = RiskLevel.CRITICAL
            reason = "Secret or credential material detected; blocked to prevent leakage."
        elif blocking:
            action = SecurityAction.BLOCK
            if level not in (RiskLevel.HIGH, RiskLevel.CRITICAL):
                level = RiskLevel.HIGH
            reason = "Regulated identifier or payment data detected; blocked by DLP policy."
        elif level == RiskLevel.CRITICAL:
            action = SecurityAction.BLOCK
        elif level == RiskLevel.HIGH:
            if signals:
                action = SecurityAction.BLOCK
                reason = "Prompt injection or unsafe control attempt detected; request blocked."
            elif action not in (SecurityAction.REQUIRE_APPROVAL,):
                action = SecurityAction.ALLOW_WITH_REDACTION
        elif level == RiskLevel.GUARDED:
            action = (
                SecurityAction.ALLOW_WITH_REDACTION if findings else SecurityAction.ALLOW
            )
        else:
            action = SecurityAction.ALLOW

        return SecurityDecision(
            decision_id=str(uuid.uuid4()),
            action=action,
            risk_score=risk.risk_score,
            risk_level=level,
            findings=findings,
            policy_id=self.policy_id,
            reason=reason,
            correlation_id="",
        )
