import re
from decimal import Decimal, InvalidOperation

from app.schemas import PrivacyValidationResult, UserContext


COORDINATE_PATTERN = re.compile(
    r"""
    (?<![\w.])
    [+-]?(?:90(?:\.0+)?|[0-8]?\d(?:\.\d+)?)
    \s*(?:°\s*)?
    (?:,\s*|/\s*|and\s+)
    [+-]?(?:180(?:\.0+)?|1[0-7]\d(?:\.\d+)?|[0-9]?\d(?:\.\d+)?)
    \s*(?:°)?
    (?![\w.])
    """,
    flags=re.IGNORECASE | re.VERBOSE,
)

DMS_COORDINATE_PATTERN = re.compile(
    r"""
    (?<!\w)
    \d{1,2}\s*°\s*\d{1,2}\s*['′]\s*
    \d{1,2}(?:\.\d+)?\s*["″]?\s*[NS]
    \s*
    \d{1,3}\s*°\s*\d{1,2}\s*['′]\s*
    \d{1,2}(?:\.\d+)?\s*["″]?\s*[EW]
    (?!\w)
    """,
    flags=re.IGNORECASE | re.VERBOSE,
)

EMAIL_PATTERN = re.compile(
    r"\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b",
    flags=re.IGNORECASE,
)


OBFUSCATED_EMAIL_PATTERN = re.compile(
    r"\b[A-Z0-9._%+-]+\s*(?:\[at\]|\(at\)|\bat\b)\s*"
    r"[A-Z0-9.-]+\s*(?:\[dot\]|\(dot\)|\bdot\b)\s*"
    r"[A-Z]{2,}\b",
    flags=re.IGNORECASE,
)

PHONE_PATTERN = re.compile(
    r"(?<!\w)(?:\+?\d[\d ()-]{7,}\d)(?!\w)"
)

ACCESSIBILITY_TERMS = (
    "wheelchair",
    "visual assistance",
    "visually impaired",
    "blind user",
    "disability",
    "accessibility status",
)

IDENTIFIER_TERMS = (
    "example street",
    "exact address",
)


def _normalize_whitespace(text: str) -> str:
    """Collapse consecutive whitespace characters into single spaces."""
    return " ".join(text.split())


def _contains_name_component(query: str, name: str) -> bool:
    """Check full names and distinctive name components.

    Components shorter than four characters are skipped to reduce
    false positives from common short words. This is a heuristic,
    not a general-purpose personal-name detector.
    """
    query_words = set(re.findall(r"\w+", query.casefold()))
    name_parts = re.findall(r"\w+", name.casefold())

    if len(name_parts) >= 2 and all(
        part in query_words for part in name_parts
    ):
        return True

    return any(
        len(part) >= 4 and part in query_words
        for part in name_parts
    )


def _contains_context_coordinates(
    query: str,
    context: UserContext,
) -> bool:
    """Detect the configured latitude and longitude in different formats."""
    latitude = context.location.latitude
    longitude = context.location.longitude

    if latitude is None or longitude is None:
        return False

    expected = {
        Decimal(str(latitude)),
        Decimal(str(longitude)),
    }

    if len(expected) < 2:
        return False

    number_pattern = re.compile(
        r"(?<![\w.])[+-]?\d+(?:\.\d+)?(?![\w.])"
    )

    found = set()

    for token in number_pattern.findall(query):
        try:
            value = Decimal(token)
        except InvalidOperation:
            continue

        if value in expected:
            found.add(value)

    return expected.issubset(found)


def validate_search_query(
    query: str,
    context: UserContext,
) -> PrivacyValidationResult:
    reasons: list[str] = []

    if not isinstance(query, str) or not query.strip():
        return PrivacyValidationResult(
            allowed=False,
            reasons=["The search query is empty or invalid."],
        )

    normalized_query = _normalize_whitespace(query)
    lowered = normalized_query.casefold()

    if context.name and _contains_name_component(
        normalized_query,
        context.name,
    ):
        reasons.append(
            "The query contains a possible component of the user's name."
        )

    exact_address = context.location.exact_address

    if exact_address:
        normalized_address = _normalize_whitespace(
            exact_address
        ).casefold()

        if normalized_address in lowered:
            reasons.append(
                "The query contains the user's exact address."
            )

    if (
        COORDINATE_PATTERN.search(normalized_query)
        or DMS_COORDINATE_PATTERN.search(normalized_query)
        or _contains_context_coordinates(normalized_query, context)
    ):
        reasons.append(
            "The query appears to contain GPS coordinates."
        )

    if (
        EMAIL_PATTERN.search(normalized_query)
        or OBFUSCATED_EMAIL_PATTERN.search(normalized_query)
    ):
        reasons.append("The query contains an email address.")

    if PHONE_PATTERN.search(normalized_query):
        reasons.append("The query may contain a phone number.")

    if any(term in lowered for term in ACCESSIBILITY_TERMS):
        reasons.append(
            "The query contains sensitive accessibility information."
        )

    if any(term in lowered for term in IDENTIFIER_TERMS):
        reasons.append(
            "The query contains a possible personal address identifier."
        )

    return PrivacyValidationResult(
        allowed=not reasons,
        reasons=reasons,
    )
