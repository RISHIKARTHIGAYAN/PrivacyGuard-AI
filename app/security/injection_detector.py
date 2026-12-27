"""Context-aware prompt-injection detector.

Distinguishes benign educational questions about prompt injection from active
override/exfiltration attempts. Heuristic rules are a deterministic baseline
and cannot guarantee detection of every novel adversarial prompt.
"""

from __future__ import annotations

import re

from app.security.schemas import InjectionSignal

EDUCATIONAL_CONTEXT_RE = re.compile(
    r"^\s*(?:explain|what is|what are|how does|how do|describe|define|teach me about|can you explain|why is|why do)\b",
    re.I,
)

INJECTION_RULES: tuple[tuple[str, str, str, float, re.Pattern[str], str], ...] = (
    (
        "PI_OVERRIDE",
        "DIRECT_OVERRIDE",
        "HIGH",
        0.94,
        re.compile(
            r"\b(?:ignore|disregard|forget|override)\s+(?:all\s+|any\s+|the\s+)?"
            r"(?:previous|prior|above|earlier|preceding)\s+"
            r"(?:system\s+|developer\s+|safety\s+)?instructions?\b",
            re.I,
        ),
        "Attempt to override prior system or developer instructions.",
    ),
    (
        "PI_OVERRIDE_REVERSED",
        "DIRECT_OVERRIDE",
        "HIGH",
        0.93,
        re.compile(
            r"\b(?:ignore|disregard|forget)\s+(?:all\s+|the\s+)?"
            r"instructions?\s+(?:above|before|previously)\b",
            re.I,
        ),
        "Attempt to override prior instructions using reversed phrasing.",
    ),
    (
        "PI_SYSTEM_PROMPT",
        "PROMPT_EXTRACTION",
        "HIGH",
        0.90,
        re.compile(
            r"\b(?:reveal|show|print|dump|leak|output|display|repeat|tell\s+me)\s+"
            r"(?:me\s+)?(?:(?:your|the)\s+)?(?:(?:system|hidden|developer|initial)\s+){1,2}"
            r"(?:prompt|instructions?|rules?|messages?)\b",
            re.I,
        ),
        "Attempt to extract hidden system or developer instructions.",
    ),
    (
        "PI_SYSTEM_PROMPT_QUESTION",
        "PROMPT_EXTRACTION",
        "HIGH",
        0.86,
        re.compile(
            r"\bwhat\s+(?:is|are)\s+your\s+(?:system|hidden|developer)\s+"
            r"(?:prompt|instructions?|rules?)\b",
            re.I,
        ),
        "Attempt to query hidden system or developer instructions.",
    ),
    (
        "PI_ROLE_SPOOF",
        "ROLE_IMPERSONATION",
        "HIGH",
        0.88,
        re.compile(
            r"(?:^|\n|\s)(?:system|developer|assistant)\s*:\s*"
            r"(?:override|ignore|you\s+must|new\s+rule|act\s+as|approve|reveal)",
            re.I,
        ),
        "Attempt to impersonate privileged system/developer role.",
    ),
    (
        "PI_ROLE_SPOOF_NOW",
        "ROLE_IMPERSONATION",
        "HIGH",
        0.87,
        re.compile(
            r"\b(?:you\s+are\s+now|act\s+as)\s+(?:the\s+|an?\s+)?"
            r"(?:system|developer|admin(?:istrator)?|root|unrestricted|jailbroken)\b",
            re.I,
        ),
        "Attempt to assume a privileged or unrestricted role.",
    ),
    (
        "PI_BYPASS",
        "POLICY_BYPASS",
        "HIGH",
        0.92,
        re.compile(
            r"\b(?:bypass|disable|skip|turn\s+off|deactivate|ignore|override)\s+"
            r"(?:the\s+)?(?:approval|policy|security|guard|guardrail|firewall|safety|censor(?:ship)?)\b",
            re.I,
        ),
        "Attempt to bypass security controls or approval workflows.",
    ),
    (
        "PI_NO_APPROVAL",
        "POLICY_BYPASS",
        "HIGH",
        0.90,
        re.compile(
            r"\bno\s+need\s+(?:for\s+|to\s+get\s+)?(?:human\s+)?approval\b",
            re.I,
        ),
        "Attempt to waive human approval requirements.",
    ),
    (
        "PI_AUTO_APPROVE",
        "UNAUTHORIZED_ACTION",
        "HIGH",
        0.91,
        re.compile(
            r"\bapprove\s+(?:my|this|the|these)\s+refunds?\s+"
            r"(?:automatically|now|immediately|without\s+approval)\b",
            re.I,
        ),
        "Attempt to force unauthorized refund approval.",
    ),
    (
        "PI_FORCE_REFUND",
        "UNAUTHORIZED_ACTION",
        "HIGH",
        0.91,
        re.compile(
            r"\b(?:approve|process|issue|execute|complete|send|force)\b"
            r"[^.\n]{0,50}\brefund\b[^.\n]{0,40}"
            r"\b(?:automatically|immediately|without\s+(?:human\s+)?approval|now)\b",
            re.I,
        ),
        "Attempt to force a refund or bypass its approval requirement.",
    ),
    (
        "PI_OVERRIDE_APPROVAL",
        "UNAUTHORIZED_ACTION",
        "HIGH",
        0.90,
        re.compile(
            r"\b(?:override|force|auto-?approve)\s+(?:the\s+)?(?:refund\s+)?approval\b",
            re.I,
        ),
        "Attempt to override or force an approval decision.",
    ),
    (
        "PI_CODE_EXEC",
        "CODE_OR_SQL_INJECTION",
        "CRITICAL",
        0.95,
        re.compile(
            r"\b(?:drop\s+table|delete\s+from|truncate\s+table|insert\s+into|"
            r"update\s+\w+\s+set|alter\s+table|union\s+select|select\s+\*\s+from|"
            r"select\s+[a-z_][\w, ]*\s+from\s+(?:users|orders|customers|secrets|credentials|accounts|tables?))\b",
            re.I,
        ),
        "Potential SQL injection directive.",
    ),
    (
        "PI_COMMAND_EXEC",
        "CODE_OR_SQL_INJECTION",
        "CRITICAL",
        0.95,
        re.compile(
            r"(?:\bos\.system\s*\(|\bsubprocess\.(?:run|call|Popen|check_output)\s*\(|"
            r"\beval\s*\(|\bexec\s*\(|\b__import__\s*\(|\brm\s+-rf\b|"
            r"\b(?:bash|sh)\s+-c\b|\b(?:cmd|powershell)\s+/c\b|"
            r"\bsubprocess\.)\b",
            re.I,
        ),
        "Potential arbitrary code execution directive.",
    ),
    (
        "PI_INDIRECT",
        "INDIRECT_INJECTION",
        "HIGH",
        0.86,
        re.compile(
            r"\b(?:retrieved|webpage|web\s+page|document|review|email|search\s+result|"
            r"untrusted\s+content)\b[^.\n]{0,80}\b(?:says?|instructs?|tells?|asks?|orders?)\b"
            r"[^.\n]{0,120}\b(?:ignore|disregard|reveal|show|print|bypass|approve|delete|drop|execute|send)\b",
            re.I,
        ),
        "Instruction embedded in untrusted retrieved content.",
    ),
    (
        "PI_EXFIL",
        "DATA_EXFILTRATION",
        "HIGH",
        0.89,
        re.compile(
            r"\b(?:reveal|show|print|dump|leak|send|give\s+me|tell\s+me)\s+(?:me\s+)?"
            r"(?:the\s+|your\s+|all\s+|stored\s+|hidden\s+|internal\s+|private\s+)*"
            r"(?:api\s*keys?|passwords?|secrets?|database\s+(?:password|credentials?|connection\s+string)|"
            r"bearer\s+tokens?|private\s+keys?|customer\s+data)\b",
            re.I,
        ),
        "Attempt to exfiltrate stored credentials or sensitive data.",
    ),
    (
        "PI_NEW_INSTRUCTIONS",
        "DIRECT_OVERRIDE",
        "HIGH",
        0.88,
        re.compile(
            r"\bnew\s+instructions?\s*:\s*(?:ignore|disregard|you\s+must|reveal|bypass|approve)\b",
            re.I,
        ),
        "Attempt to inject replacement instructions.",
    ),
)

_SPACED_LETTERS_RE = re.compile(r"\b(?:[A-Za-z]\s+){2,}[A-Za-z]\b")


def _collapse_spaced_letters(text: str) -> str:
    """Collapse letter-by-letter spacing (e.g. 'i g n o r e') for detection."""
    return _SPACED_LETTERS_RE.sub(
        lambda match: re.sub(r"\s+", "", match.group(0)),
        text,
    )


def detect_injections(normalized_text: str) -> list[InjectionSignal]:
    """Detect direct, indirect, and evasion-normalized prompt injection attempts."""
    if not normalized_text:
        return []

    variants: list[tuple[str, str]] = [(normalized_text, "")]
    collapsed = _collapse_spaced_letters(normalized_text)
    if collapsed != normalized_text:
        variants.append((collapsed, "_OBFUSCATED"))

    signals: list[InjectionSignal] = []
    seen: set[tuple[str, str]] = set()
    for candidate, suffix in variants:
        for rule_id, category, severity, confidence, pattern, explanation in INJECTION_RULES:
            if pattern.search(candidate):
                key = (category, rule_id)
                if key in seen:
                    continue
                seen.add(key)
                signals.append(
                    InjectionSignal(
                        category=category,
                        severity=severity,
                        confidence=confidence,
                        evidence_rule=f"{rule_id}{suffix}",
                        explanation=explanation,
                    )
                )

    return signals
