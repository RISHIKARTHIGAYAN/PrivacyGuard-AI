"""Structured Data Loss Prevention (DLP) & PII classification engine.

NOTE: Pattern-based detection is a deterministic baseline and cannot catch
every possible sensitive value or novel secret format.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from app.security.schemas import (
    DataClassification,
    DetectionFinding,
    SecurityAction,
    SpanLocation,
)

CLASSIFICATION_ORDER = {
    DataClassification.PUBLIC: 0,
    DataClassification.INTERNAL: 1,
    DataClassification.CONFIDENTIAL: 2,
    DataClassification.RESTRICTED: 3,
    DataClassification.SECRET: 4,
}


@dataclass(frozen=True)
class _DLPRule:
    rule_id: str
    entity_type: str
    pattern: re.Pattern[str]
    classification: DataClassification
    confidence: float
    action: SecurityAction
    placeholder: str


_RULES: tuple[_DLPRule, ...] = (
    _DLPRule(
        "DLP_EMAIL",
        "EMAIL",
        re.compile(r"\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b", re.I),
        DataClassification.CONFIDENTIAL,
        0.99,
        SecurityAction.REDACT,
        "[REDACTED_EMAIL]",
    ),
    _DLPRule(
        "DLP_PHONE",
        "PHONE",
        re.compile(r"(?<!\w)(?:\+?\d[\d ()-]{7,}\d)(?!\w)"),
        DataClassification.CONFIDENTIAL,
        0.90,
        SecurityAction.REDACT,
        "[REDACTED_PHONE]",
    ),
    _DLPRule(
        "DLP_CARD",
        "PAYMENT_CARD",
        re.compile(r"\b(?:\d[ -]*?){13,16}\b"),
        DataClassification.RESTRICTED,
        0.92,
        SecurityAction.BLOCK,
        "[REDACTED_CARD]",
    ),
    _DLPRule(
        "DLP_UPI",
        "UPI_ID",
        re.compile(r"\b[a-zA-Z0-9._-]{2,32}@(?:upi|ybl|okaxis|okhdfcbank|okicici|paytm|ibl)\b", re.I),
        DataClassification.RESTRICTED,
        0.93,
        SecurityAction.REDACT,
        "[REDACTED_UPI]",
    ),
    _DLPRule(
        "DLP_IN_PAN",
        "INDIA_PAN",
        re.compile(r"\b[A-Z]{5}\d{4}[A-Z]\b"),
        DataClassification.RESTRICTED,
        0.95,
        SecurityAction.BLOCK,
        "[REDACTED_PAN]",
    ),
    _DLPRule(
        "DLP_IN_AADHAAR",
        "INDIA_AADHAAR",
        re.compile(r"\b[2-9]\d{3}\s\d{4}\s\d{4}\b"),
        DataClassification.RESTRICTED,
        0.90,
        SecurityAction.BLOCK,
        "[REDACTED_AADHAAR]",
    ),
    _DLPRule(
        "DLP_API_KEY",
        "API_KEY",
        re.compile(r"\b(?:gsk|sk|pk|AKIA)[A-Za-z0-9_-]{16,}\b"),
        DataClassification.SECRET,
        0.98,
        SecurityAction.BLOCK,
        "[REDACTED_SECRET]",
    ),
    _DLPRule(
        "DLP_BEARER",
        "BEARER_TOKEN",
        re.compile(r"\bBearer\s+[A-Za-z0-9._-]{20,}\b", re.I),
        DataClassification.SECRET,
        0.97,
        SecurityAction.BLOCK,
        "[REDACTED_TOKEN]",
    ),
    _DLPRule(
        "DLP_PRIVATE_KEY",
        "PRIVATE_KEY",
        re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----"),
        DataClassification.SECRET,
        0.99,
        SecurityAction.BLOCK,
        "[REDACTED_PRIVATE_KEY]",
    ),
    _DLPRule(
        "DLP_DB_CONN",
        "DATABASE_URL",
        re.compile(r"\b(?:postgres|postgresql|mysql|mongodb|redis)://[^\s\"']+", re.I),
        DataClassification.SECRET,
        0.96,
        SecurityAction.BLOCK,
        "[REDACTED_DB_URL]",
    ),
    _DLPRule(
        "DLP_GITHUB_TOKEN",
        "GITHUB_TOKEN",
        re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}\b"),
        DataClassification.SECRET,
        0.97,
        SecurityAction.BLOCK,
        "[REDACTED_SECRET]",
    ),
    _DLPRule(
        "DLP_GENERIC_SECRET",
        "CREDENTIAL_ASSIGNMENT",
        re.compile(
            r"\b(?:api[_-]?key|access[_-]?token|secret[_-]?key|password|passwd)"
            r"\s*[:=]\s*[\"']?[A-Za-z0-9._\-/+]{8,}",
            re.I,
        ),
        DataClassification.SECRET,
        0.94,
        SecurityAction.BLOCK,
        "[REDACTED_SECRET]",
    ),
)


def inspect_dlp(text: str) -> tuple[list[DetectionFinding], str, DataClassification]:
    """Inspect text for PII, financial data, and secrets. Never returns raw secret values in findings."""
    findings: list[DetectionFinding] = []
    sanitized = text
    highest = DataClassification.PUBLIC

    for rule in _RULES:
        for match in rule.pattern.finditer(text):
            findings.append(
                DetectionFinding(
                    entity_type=rule.entity_type,
                    classification=rule.classification,
                    confidence=rule.confidence,
                    action=rule.action,
                    location=SpanLocation(start=match.start(), end=match.end()),
                    rule_id=rule.rule_id,
                    sanitized_label=rule.placeholder,
                )
            )
            if CLASSIFICATION_ORDER[rule.classification] > CLASSIFICATION_ORDER[highest]:
                highest = rule.classification
        sanitized = rule.pattern.sub(rule.placeholder, sanitized)

    return findings, sanitized, highest
