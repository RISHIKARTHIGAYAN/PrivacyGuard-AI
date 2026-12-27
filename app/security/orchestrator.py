"""Centralized Security Orchestration Layer for PrivacyGuard AI.

Responsibilities:
1. Accept a structured security request.
2. Establish security context.
3. Normalize incoming content.
4. Inspect for PII and sensitive information.
5. Detect prompt injection and suspicious instructions.
6. Calculate explainable risk.
7. Apply applicable security policy.
8. Produce an explicit security decision.
9. Return sanitized content and audit metadata without raw secrets.

Supported decisions: ALLOW, ALLOW_WITH_REDACTION, REQUIRE_APPROVAL, BLOCK
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

from app.security.context import SecurityContext
from app.security.decision_engine import DecisionEngine
from app.security.pipeline import inspect_input
from app.security.policy import repository as policy_repository
from app.security.policy.schemas import (
    EvaluationSubject,
    PolicyAction,
    PolicyDecision,
    PolicyStage,
)
from app.security.schemas import (
    DataClassification,
    DetectionFinding,
    InjectionSignal,
    RiskAssessment,
    SecurityAction,
    SecurityDecision,
    SecurityInspectionResult,
)

ALLOWED_ACTIONS = (
    SecurityAction.ALLOW,
    SecurityAction.REDACT,
    SecurityAction.ALLOW_WITH_REDACTION,
)
BLOCKING_ACTIONS = (
    SecurityAction.BLOCK,
    SecurityAction.ESCALATE,
    SecurityAction.REQUIRE_APPROVAL,
)


@dataclass
class OrchestrateResult:
    """Structured result returned by the security orchestrator boundary."""

    allowed: bool
    decision: SecurityDecision
    inspection: SecurityInspectionResult
    sanitized_text: str
    dlp_findings: List[DetectionFinding] = field(default_factory=list)
    injection_signals: List[InjectionSignal] = field(default_factory=list)
    risk_assessment: Optional[RiskAssessment] = None
    correlation_id: str = ""
    audit_metadata: Dict[str, Any] = field(default_factory=dict)
    policy_decision: Optional[PolicyDecision] = None

    @property
    def action(self) -> SecurityAction:
        return self.decision.action

    @property
    def detection_categories(self) -> list[str]:
        return sorted(
            {f.entity_type for f in self.dlp_findings}
            | {s.category for s in self.injection_signals}
        )

    @property
    def redaction_count(self) -> int:
        return len(self.dlp_findings)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "allowed": self.allowed,
            "decision": self.decision.to_dict(),
            "inspection": self.inspection.model_dump(mode="json"),
            "sanitized_text": self.sanitized_text,
            "dlp_findings": [f.model_dump(mode="json") for f in self.dlp_findings],
            "injection_signals": [s.model_dump(mode="json") for s in self.injection_signals],
            "risk_assessment": (
                self.risk_assessment.model_dump(mode="json")
                if self.risk_assessment is not None
                else None
            ),
            "correlation_id": self.correlation_id,
            "audit_metadata": self.audit_metadata,
            "policy_decision": (
                self.policy_decision.to_dict()
                if self.policy_decision is not None
                else None
            ),
        }


_CLASSIFICATION_ORDER = {
    DataClassification.PUBLIC: 0,
    DataClassification.INTERNAL: 1,
    DataClassification.CONFIDENTIAL: 2,
    DataClassification.RESTRICTED: 3,
    DataClassification.SECRET: 4,
}
_ACTION_SEVERITY = {
    SecurityAction.ALLOW: 0,
    SecurityAction.REDACT: 1,
    SecurityAction.ALLOW_WITH_REDACTION: 1,
    SecurityAction.REQUIRE_APPROVAL: 2,
    SecurityAction.ESCALATE: 3,
    SecurityAction.BLOCK: 4,
}


def _highest_classification(findings: list[DetectionFinding]) -> DataClassification:
    if not findings:
        return DataClassification.PUBLIC
    return max(findings, key=lambda f: _CLASSIFICATION_ORDER[f.classification]).classification


def _policy_security_action(action: PolicyAction) -> SecurityAction:
    if action == PolicyAction.ALLOW:
        return SecurityAction.ALLOW
    if action == PolicyAction.REDACT:
        return SecurityAction.ALLOW_WITH_REDACTION
    if action == PolicyAction.REQUIRE_APPROVAL:
        return SecurityAction.REQUIRE_APPROVAL
    return SecurityAction.BLOCK


def _combine_security_actions(
    base_action: SecurityAction, policy_action: PolicyAction
) -> SecurityAction:
    if policy_action == PolicyAction.ALLOW:
        return base_action
    mapped = _policy_security_action(policy_action)
    if _ACTION_SEVERITY[mapped] > _ACTION_SEVERITY[base_action]:
        return mapped
    return base_action


def evaluate_policy_stage(
    context: Optional[SecurityContext],
    *,
    stage: PolicyStage,
    categories: list[str] | tuple[str, ...] = (),
    classification: DataClassification = DataClassification.PUBLIC,
    risk_level: str = "LOW",
    risk_score: int = 0,
    tool_name: str | None = None,
    tool_risk: str | None = None,
    source_app: str | None = None,
    approval_requested: bool = False,
    detection_count: int = 0,
    injection_count: int = 0,
    persist: bool = True,
) -> Optional[PolicyDecision]:
    if context is None or not context.tenant_id:
        return None
    subject = EvaluationSubject(
        tenant_id=context.tenant_id,
        stage=stage,
        categories=list(categories),
        classification=(
            classification.value
            if isinstance(classification, DataClassification)
            else str(classification)
        ),
        risk_level=risk_level,
        risk_score=risk_score,
        tool_name=tool_name,
        tool_risk=tool_risk,
        source_app=source_app or context.source_app,
        approval_requested=approval_requested,
        detection_count=detection_count,
        injection_count=injection_count,
    )
    return policy_repository.evaluate_policies(
        subject,
        correlation_id=context.correlation_id,
        persist=persist,
    )


def check_provider_policy(
    context: Optional[SecurityContext],
    *,
    categories: list[str] | tuple[str, ...] = (),
    classification: DataClassification = DataClassification.PUBLIC,
    risk_level: str = "LOW",
    risk_score: int = 0,
    detection_count: int = 0,
    injection_count: int = 0,
) -> tuple[bool, Optional[PolicyDecision]]:
    decision = evaluate_policy_stage(
        context,
        stage=PolicyStage.PROVIDER,
        categories=categories,
        classification=classification,
        risk_level=risk_level,
        risk_score=risk_score,
        detection_count=detection_count,
        injection_count=injection_count,
    )
    if decision is None:
        return True, None
    return decision.action in (PolicyAction.ALLOW, PolicyAction.REDACT), decision


def enforce_output_policy(
    output_security: SecurityInspectionResult,
    context: Optional[SecurityContext],
) -> tuple[SecurityInspectionResult, Optional[PolicyDecision]]:
    decision = evaluate_policy_stage(
        context,
        stage=PolicyStage.OUTPUT,
        categories=[f.entity_type for f in output_security.dlp_findings],
        classification=output_security.classification,
        risk_level=output_security.risk.risk_level.value,
        risk_score=output_security.risk.risk_score,
        detection_count=len(output_security.dlp_findings),
    )
    if decision is None:
        return output_security, None

    updated = output_security.model_copy(deep=True)
    if decision.action == PolicyAction.BLOCK or decision.action == PolicyAction.REQUIRE_APPROVAL:
        updated.allowed = False
        updated.decision = SecurityAction.BLOCK
        updated.sanitized_text = "Response blocked by output security policy."
    elif decision.action == PolicyAction.REDACT:
        updated.decision = SecurityAction.ALLOW_WITH_REDACTION
        updated.sanitized_text = output_security.sanitized_text
    updated.metadata = {
        **updated.metadata,
        "policy_decision_id": decision.decision_id,
        "policy_id": decision.policy_id,
        "policy_version": decision.policy_version,
    }
    return updated, decision


def inspect(
    text: str,
    *,
    context: Optional[SecurityContext] = None,
    tool_risk: str | None = None,
    policy_name: str = "default-enterprise-v1",
    stage: PolicyStage = PolicyStage.INPUT,
    tool_name: str | None = None,
    approval_requested: bool = False,
) -> OrchestrateResult:
    """Execute the centralized security inspection boundary.

    Any inspection failure is allowed to propagate so callers can fail closed
    before invoking an LLM provider or executing a tool.
    """
    ctx = context or SecurityContext()
    inspection = inspect_input(text, tool_risk=tool_risk, policy_name=policy_name)
    engine = DecisionEngine(policy_id=policy_name)
    decision = engine.evaluate(
        inspection.risk,
        dlp_findings=inspection.dlp_findings,
        injection_signals=inspection.injection_signals,
    )
    decision.correlation_id = ctx.correlation_id

    categories = sorted(
        {f.entity_type for f in inspection.dlp_findings}
        | {s.category for s in inspection.injection_signals}
    )
    policy_decision = evaluate_policy_stage(
        ctx,
        stage=stage,
        categories=categories,
        classification=inspection.classification,
        risk_level=inspection.risk.risk_level.value,
        risk_score=inspection.risk.risk_score,
        tool_name=tool_name,
        tool_risk=tool_risk,
        approval_requested=approval_requested,
        detection_count=len(inspection.dlp_findings),
        injection_count=len(inspection.injection_signals),
    )
    if policy_decision is not None:
        combined = _combine_security_actions(decision.action, policy_decision.action)
        decision.action = combined
        decision.policy_id = policy_decision.policy_id or "default-deny"
        decision.decision_id = policy_decision.decision_id
        if policy_decision.action != PolicyAction.ALLOW:
            decision.reason = f"{decision.reason} {policy_decision.reason}".strip()

    allowed = decision.action in ALLOWED_ACTIONS
    metadata = {
        "correlation_id": ctx.correlation_id,
        "tenant_id": ctx.tenant_id,
        "user_role": ctx.user_role,
        "user_id": ctx.user_id,
        "source_app": ctx.source_app,
        "policy_id": policy_name,
        "decision": decision.action.value,
        "risk_level": decision.risk_level.value,
        "risk_score": decision.risk_score,
        "detection_categories": categories,
        "redaction_count": len(inspection.dlp_findings),
        "enforcement_outcome": (
            "allowed"
            if decision.action == SecurityAction.ALLOW
            else "allowed_with_redaction"
            if decision.action in (SecurityAction.ALLOW_WITH_REDACTION, SecurityAction.REDACT)
            else "require_approval"
            if decision.action == SecurityAction.REQUIRE_APPROVAL
            else "blocked"
        ),
    }
    if policy_decision is not None:
        metadata.update(
            {
                "policy_decision_id": policy_decision.decision_id,
                "policy_id": policy_decision.policy_id,
                "policy_version": policy_decision.policy_version,
                "default_policy_applied": policy_decision.default_applied,
                "matched_rule_count": len(policy_decision.matched_rules),
                "policy_reason": policy_decision.reason,
            }
        )
    return OrchestrateResult(
        allowed=allowed,
        decision=decision,
        inspection=inspection,
        sanitized_text=inspection.sanitized_text,
        dlp_findings=list(inspection.dlp_findings),
        injection_signals=list(inspection.injection_signals),
        risk_assessment=inspection.risk,
        correlation_id=ctx.correlation_id,
        audit_metadata=metadata,
        policy_decision=policy_decision,
    )


def safe_reasons(result: OrchestrateResult) -> list[str]:
    """Return human-readable reasons that never include raw sensitive values."""
    reasons: list[str] = []
    for finding in result.dlp_findings:
        reasons.append(
            f"Detected {finding.classification.value} {finding.entity_type} "
            f"with action {finding.action.value}."
        )
    for signal in result.injection_signals:
        reasons.append(f"Injection signal {signal.category}: {signal.explanation}")
    if not reasons and not result.allowed:
        reasons.append(result.decision.reason)
    return reasons
