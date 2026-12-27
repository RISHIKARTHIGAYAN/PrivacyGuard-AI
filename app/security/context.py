"""Security context and correlation for PrivacyGuard AI.

Defines the SecurityContext dataclass used throughout the security
pipeline to carry tenant, user, and correlation information.
"""

from __future__ import annotations

import time
import uuid
from dataclasses import dataclass, field
from typing import Any, Dict, Optional


@dataclass
class SecurityContext:
    """Security context established from an incoming request.

    Holds authenticated tenant context and correlation ID for
    traceability across the security orchestration pipeline.
    """

    correlation_id: str = field(default_factory=lambda: str(uuid.uuid4()))
    tenant_id: Optional[str] = None
    user_role: Optional[str] = None
    user_id: Optional[str] = None
    source_app: str = "unknown"
    request_timestamp: float = field(default_factory=time.time)

    def to_dict(self) -> Dict[str, Any]:
        """Serialize context to dictionary (sanitized, no secrets)."""
        return {
            "correlation_id": self.correlation_id,
            "tenant_id": self.tenant_id,
            "user_role": self.user_role,
            "user_id": self.user_id,
            "source_app": self.source_app,
            "request_timestamp": self.request_timestamp,
        }

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> SecurityContext:
        """Deserialize context from dictionary."""
        return cls(
            correlation_id=data.get("correlation_id", str(uuid.uuid4())),
            tenant_id=data.get("tenant_id"),
            user_role=data.get("user_role"),
            user_id=data.get("user_id"),
            source_app=data.get("source_app", "unknown"),
            request_timestamp=data.get("request_timestamp", time.time()),
        )