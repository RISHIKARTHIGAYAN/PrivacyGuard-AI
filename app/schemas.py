from pydantic import BaseModel, ConfigDict, Field


class UserLocation(BaseModel):
    model_config = ConfigDict(extra="forbid")

    city: str | None = None
    exact_address: str | None = None
    latitude: float | None = None
    longitude: float | None = None


class UserPreferences(BaseModel):
    model_config = ConfigDict(extra="forbid")

    food: list[str] = Field(default_factory=list)
    atmosphere: list[str] = Field(default_factory=list)


class DeviceProfile(BaseModel):
    model_config = ConfigDict(extra="forbid")

    wheelchair_user: bool = False
    visual_assistance_enabled: bool = False


class UserContext(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str | None = None
    location: UserLocation = Field(default_factory=UserLocation)
    preferences: UserPreferences = Field(default_factory=UserPreferences)
    device_profile: DeviceProfile = Field(default_factory=DeviceProfile)


class QueryBuildResult(BaseModel):
    model_config = ConfigDict(extra="forbid")

    query: str
    included_concepts: list[str] = Field(default_factory=list)
    excluded_categories: list[str] = Field(default_factory=list)


class PrivacyValidationResult(BaseModel):
    model_config = ConfigDict(extra="forbid")

    allowed: bool
    reasons: list[str] = Field(default_factory=list)

class ControllerResult(BaseModel):
    model_config = ConfigDict(extra="forbid")

    ok: bool
    answer: str | None = None
    error_code: str | None = None
    privacy_reasons: list[str] = Field(default_factory=list)
    security_decision: str | None = None
    risk_level: str | None = None
    risk_score: int | None = None
    detection_categories: list[str] = Field(default_factory=list)
    redaction_count: int = 0
    output_decision: str | None = None
    output_redaction_count: int = 0
    minimized_query: str | None = None
    correlation_id: str | None = None
    policy_decision_id: str | None = None
    policy_id: str | None = None
    policy_version: int | None = None
    policy_action: str | None = None
