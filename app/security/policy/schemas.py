from __future__ import annotations

from datetime import datetime, timezone
from enum import Enum
from typing import Any

from pydantic import BaseModel, ConfigDict, Field


class PolicyAction(str, Enum):
    ALLOW = "allow"
    REDACT = "redact"
    REQUIRE_APPROVAL = "require_approval"
    BLOCK = "block"


class PolicyStage(str, Enum):
    ALL = "all"
    INPUT = "input"
    OUTPUT = "output"
    TOOL = "tool"
    PROVIDER = "provider"
    APPROVAL = "approval"


class PolicyStatus(str, Enum):
    DRAFT = "draft"
    ACTIVE = "active"
    DISABLED = "disabled"
    ARCHIVED = "archived"


class PolicyRule(BaseModel):
    model_config = ConfigDict(extra="forbid")

    field: str = Field(min_length=1, max_length=40)
    operator: str = Field(default="in", min_length=1, max_length=20)
    values: list[Any] | None = None
    value: Any | None = None

    def normalized_values(self) -> list[Any]:
        raw = self.values if self.values is not None else (
            [self.value] if self.value is not None else []
        )
        if not isinstance(raw, list):
            raw = [raw]
        return raw


class PolicyDefinition(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: str
    tenant_id: str
    name: str = Field(min_length=2, max_length=120)
    description: str = Field(default="", max_length=1000)
    priority: int = Field(default=50, ge=1, le=9999)
    action: PolicyAction = PolicyAction.BLOCK
    status: PolicyStatus = PolicyStatus.DRAFT
    stage: PolicyStage = PolicyStage.ALL
    version: int = Field(ge=1)
    conditions: dict[str, Any] = Field(default_factory=dict)
    rules: list[PolicyRule] = Field(default_factory=list)
    updated_by: str | None = None
    created_at: str
    updated_at: str


class PolicyCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str = Field(min_length=2, max_length=120)
    description: str = Field(default="", max_length=1000)
    action: PolicyAction = PolicyAction.BLOCK
    priority: int = Field(default=50, ge=1, le=9999)
    stage: PolicyStage = PolicyStage.ALL
    conditions: dict[str, Any] = Field(default_factory=dict)
    rules: list[PolicyRule] = Field(default_factory=list)


class PolicyUpdate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str | None = Field(default=None, min_length=2, max_length=120)
    description: str | None = Field(default=None, max_length=1000)
    action: PolicyAction | None = None
    priority: int | None = Field(default=None, ge=1, le=9999)
    stage: PolicyStage | None = None
    conditions: dict[str, Any] | None = None
    rules: list[PolicyRule] | None = None
    expected_version: int | None = Field(default=None, ge=1)


class EvaluationSubject(BaseModel):
    model_config = ConfigDict(extra="forbid")

    tenant_id: str = Field(min_length=1)
    stage: PolicyStage = PolicyStage.INPUT
    categories: list[str] = Field(default_factory=list)
    classification: str = "PUBLIC"
    risk_level: str = "LOW"
    risk_score: int = Field(default=0, ge=0, le=100)
    tool_name: str | None = None
    tool_risk: str | None = None
    source_app: str | None = None
    approval_requested: bool = False
    detection_count: int = 0
    injection_count: int = 0

    def normalized_categories(self) -> set[str]:
        values = {str(c).strip().lower() for c in self.categories if str(c).strip()}
        if self.injection_count > 0:
            values.add("prompt_injection")
        return values


class RuleMatch(BaseModel):
    model_config = ConfigDict(extra="forbid")

    policy_id: str
    policy_version: int
    rule_index: int
    field: str
    operator: str
    values: list[Any]
    explanation: str


class PolicyDecision(BaseModel):
    model_config = ConfigDict(extra="forbid")

    decision_id: str
    tenant_id: str
    stage: PolicyStage
    action: PolicyAction
    policy_id: str | None = None
    policy_version: int | None = None
    policy_name: str | None = None
    matched_rules: list[RuleMatch] = Field(default_factory=list)
    evaluated_policy_count: int = 0
    applicable_policy_count: int = 0
    default_applied: bool = False
    risk_level: str = "LOW"
    risk_score: int = 0
    categories: list[str] = Field(default_factory=list)
    reason: str = ""
    correlation_id: str = ""
    created_at: str = Field(
        default_factory=lambda: datetime.now(timezone.utc).isoformat()
    )

    def to_dict(self) -> dict[str, Any]:
        return self.model_dump(mode="json")
