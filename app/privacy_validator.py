import re

from app.schemas import PrivacyValidationResult, UserContext


COORDINATE_PATTERN = re.compile(
    r"(?<!\w)[+-]?\d{1,2}\.\d{3,}\s*[,/]\s*[+-]?\d{1,3}\.\d{3,}(?!\w)"
)

EMAIL_PATTERN = re.compile(
    r"\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b",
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

    lowered = query.casefold()

    if context.name and _contains_name_component(query, context.name):
        reasons.append(
            "The query contains a possible component of the user's name."
        )

    if (
        context.location.exact_address
        and context.location.exact_address.strip().casefold() in lowered
    ):
        reasons.append("The query contains the user's exact address.")

    if COORDINATE_PATTERN.search(query):
        reasons.append("The query appears to contain GPS coordinates.")

    if EMAIL_PATTERN.search(query):
        reasons.append("The query contains an email address.")

    if PHONE_PATTERN.search(query):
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
