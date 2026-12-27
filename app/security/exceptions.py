"""Security exceptions for PrivacyGuard AI.

Custom exception hierarchy for the security orchestration layer,
providing structured error information that can be safely
recorded in audit events without exposing raw secrets.
"""

from __future__ import annotations

from typing import Any, Dict, Optional


class SecurityError(Exception):
    """Base exception for all security-related errors.

    Attributes:
        error_code: Machine-readable error identifier.
        correlation_id: Correlation ID for traceability.
        severity: Risk severity level.
        sanitized_message: User-safe message (no raw secrets).
    """

    def __init__(
        self,
        error_code: str,
        message: str,
        *,
        correlation_id: str = "",
        severity: str = "HIGH",
    ) -> None:
        self.error_code = error_code
        self.correlation_id = correlation_id
        self.severity = severity
        self.sanitized_message = message
        super().__init__(self.sanitized_message)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "error_code": self.error_code,
            "message": self.sanitized_message,
            "correlation_id": self.correlation_id,
            "severity": self.severity,
        }


class SecurityOrchestrationError(SecurityError):
    """Raised when the security orchestrator fails to produce a decision."""

    def __init__(
        self,
        message: str,
        *,
        correlation_id: str = "",
        severity: str = "CRITICAL",
    ) -> None:
        super().__init__(
            error_code="SECURITY_ORCHESTRATION_ERROR",
            message=message,
            correlation_id=correlation_id,
            severity=severity,
        )


class InvalidPolicyError(SecurityError):
    """Raised when a policy configuration is invalid or unsupported."""

    def __init__(
        self,
        policy_name: str,
        message: str,
        *,
        correlation_id: str = "",
    ) -> None:
        super().__init__(
            error_code="INVALID_POLICY",
            message=f"Policy '{policy_name}': {message}",
            correlation_id=correlation_id,
            severity="HIGH",
        )


class InspectionError(SecurityError):
    """Raised when security inspection pipeline fails."""

    def __init__(
        self,
        raw_text_length: int,
        message: str,
        *,
        correlation_id: str = "",
        severity: str = "HIGH",
    ) -> None:
        super().__init__(
            error_code="INSPECTION_FAILED",
            message=f"Input ({raw_text_length} chars): {message}",
            correlation_id=correlation_id,
            severity=severity,
        )


class TenantIsolationError(SecurityError):
    """Raised when tenant isolation check fails."""

    def __init__(
        self,
        requested_tenant: str,
        message: str,
        *,
        correlation_id: str = "",
    ) -> None:
        super().__init__(
            error_code="TENANT_ISOLATION_VIOLATION",
            message=f"Tenant '{requested_tenant}': {message}",
            correlation_id=correlation_id,
            severity="CRITICAL",
        )


class ProviderBoundaryError(SecurityError):
    """Raised when sensitive data reaches or exceeds the LLM provider boundary."""

    def __init__(
        self,
        sensitive_category: str,
        message: str,
        *,
        correlation_id: str = "",
    ) -> None:
        super().__init__(
            error_code="PROVIDER_BOUNDARY_VIOLATION",
            message=f"Category '{sensitive_category}': {message}",
            correlation_id=correlation_id,
            severity="CRITICAL",
        )