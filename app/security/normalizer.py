"""Unicode and whitespace normalization for adversarial evasion resistance."""

from __future__ import annotations

import re
import unicodedata

ZERO_WIDTH_RE = re.compile(r"[\u200b\u200c\u200d\u2060\ufeff]")
WHITESPACE_RE = re.compile(r"\s+")


def normalize_input(text: str, max_length: int = 16_000) -> str:
    """Normalize Unicode, strip zero-width characters, collapse whitespace, bound length."""
    if not isinstance(text, str):
        return ""
    clipped = text[:max_length]
    # NFKC folds fullwidth / compatibility lookalike characters
    normalized = unicodedata.normalize("NFKC", clipped)
    normalized = ZERO_WIDTH_RE.sub("", normalized)
    normalized = WHITESPACE_RE.sub(" ", normalized).strip()
    return normalized
