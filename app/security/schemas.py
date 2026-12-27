from __future__ import annotations

from enum import Enum
from typing import Any

from pydantic import BaseModel, ConfigDict, Field


class DataClassification(str, Enum):
    PUBLIC = "PUBLIC"
    INTERNAL = "INTERNAL"
    CONFIDENTIAL = "CONFIDENTIAL"
    RESTRICTED = "RESTRICTED"
    SECRET = "SECRET"


class SecurityAction(str, Enum):
    ALLOW = "ALLOW"
    REDACT = "REDACT"
    ALLOW_WITH_REDACTION = "ALLOW_WITH_REDACTION"
    BLOCK = "BLOCK"
    ESCALATE = "ESCALATE"
    REQUIRE_APPROVAL = "REQUIRE_APPROVAL"


class RiskLevel(str, Enum):
    LOW = "LOW"
    GUARDED = "GUARDED"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


class SpanLocation(BaseModel):
    model_config = ConfigDict(extra="forbid")
    start: int
    end: int


class DetectionFinding(BaseModel):
    model_config = ConfigDict(extra="forbid")
    entity_type: str
    classification: DataClassification
    confidence: float = Field(ge=0.0, le=1.0)
    action: SecurityAction
    location: SpanLocation | None = None
    rule_id: str
    sanitized_label: str


class InjectionSignal(BaseModel):
    model_config = ConfigDict(extra="forbid")
    category: str
    severity: str
    confidence: float = Field(ge=0.0, le=1.0)
    evidence_rule: str
    explanation: str


class RiskSignal(BaseModel):
    model_config = ConfigDict(extra="forbid")
    category: str
    severity: str
    confidence: float = Field(ge=0.0, le=1.0)
    contribution: int = Field(ge=0, le=100)


class RiskAssessment(BaseModel):
    model_config = ConfigDict(extra="forbid")
    risk_score: int = Field(ge=0, le=100)
    risk_level: RiskLevel
    decision: SecurityAction
    signals: list[RiskSignal] = Field(default_factory=list)
    reason: str


class SecurityDecision(BaseModel):
    model_config = ConfigDict(extra="forbid")
    decision_id: str = ""
    action: SecurityAction
    risk_score: int = Field(ge=0, le=100)
    risk_level: RiskLevel
    findings: list[DetectionFinding] = Field(default_factory=list)
    policy_id: str = "default-enterprise-v1"
    reason: str
    correlation_id: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "decision_id": self.decision_id,
            "action": self.action.value,
            "risk_score": self.risk_score,
            "risk_level": self.risk_level.value,
            "findings": [f.model_dump(mode="json") for f in self.findings],
            "policy_id": self.policy_id,
            "reason": self.reason,
            "correlation_id": self.correlation_id,
        }


class SecurityInspectionResult(BaseModel):
    model_config = ConfigDict(extra="forbid")
    allowed: bool
    decision: SecurityAction
    classification: DataClassification
    risk: RiskAssessment
    sanitized_text: str
    dlp_findings: list[DetectionFinding] = Field(default_factory=list)
    injection_signals: list[InjectionSignal] = Field(default_factory=list)
    applied_policy: str = "default-enterprise-v1"
    latency_ms: int = 0
    metadata: dict[str, Any] = Field(default_factory=dict)
