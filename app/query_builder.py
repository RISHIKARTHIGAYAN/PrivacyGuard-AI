import re

from app.schemas import QueryBuildResult, UserContext


CATEGORY_RULES = {
    "restaurant": (
        "restaurant",
        "restaurants",
        "vegetarian restaurant",
        "vegetarian restaurants",
        "vegan restaurant",
        "vegan restaurants",
        "place to eat",
        "places to eat",
    ),
    "pharmacy": ("pharmacy", "pharmacies"),
    "shop": ("shop", "shops", "store", "stores"),
}

PREFERENCE_RULES = {
    "vegetarian": ("vegetarian",),
    "vegan": ("vegan",),
    "quiet": ("quiet", "quiet atmosphere", "not noisy"),
    "budget-friendly": ("budget-friendly", "cheap", "affordable"),
}

NEARBY_PHRASES = (
    "near me",
    "nearby",
    "close to me",
    "in my area",
)

EXCLUDED_CATEGORIES = [
    "user name and other direct identifiers",
    "exact address and GPS coordinates",
    "disability and device-profile information",
    "unrecognized free-form text",
]


def _contains_phrase(text: str, phrase: str) -> bool:
    pattern = rf"(?<!\w){re.escape(phrase)}(?!\w)"
    return re.search(pattern, text, flags=re.IGNORECASE) is not None


def _extract_category(text: str) -> str | None:
    for category, phrases in CATEGORY_RULES.items():
        if any(_contains_phrase(text, phrase) for phrase in phrases):
            return category

    return None


def _extract_preferences(text: str) -> list[str]:
    found = []

    for canonical, phrases in PREFERENCE_RULES.items():
        if any(_contains_phrase(text, phrase) for phrase in phrases):
            found.append(canonical)

    return found


def _extract_budget(text: str) -> str | None:
    patterns = [
        (
            r"\b(?:nothing over|no more than|under|below|less than|"
            r"maximum of|max)\s*(?:€\s*|EUR\s*)?"
            r"(\d+(?:\.\d{1,2})?)\s*(?:euros?|EUR)?\b",
            "€",
        ),
        (
            r"\b(?:nothing over|no more than|under|below|less than|"
            r"maximum of|max)\s*\$(\d+(?:\.\d{1,2})?)\b",
            "$",
        ),
    ]

    for pattern, currency in patterns:
        match = re.search(pattern, text, flags=re.IGNORECASE)

        if match:
            amount = float(match.group(1))

            if not 0 < amount <= 10000:
                return None

            return f"under {currency}{amount:g}"

    return None


def build_search_query(
    raw_request: str,
    context: UserContext,
) -> QueryBuildResult:
    if not raw_request or not raw_request.strip():
        raise ValueError("The request must not be empty.")

    normalized = " ".join(raw_request.split())

    concepts: list[str] = []

    category = _extract_category(normalized)
    if category:
        concepts.append(category)

    concepts.extend(_extract_preferences(normalized))

    budget = _extract_budget(normalized)
    if budget:
        concepts.append(budget)

    asks_for_nearby = any(
        _contains_phrase(normalized, phrase)
        for phrase in NEARBY_PHRASES
    )

    city = context.location.city

    if city and (
        asks_for_nearby or _contains_phrase(normalized, city)
    ):
        concepts.append(city.strip())

    unique_concepts = list(dict.fromkeys(concepts))

    if not unique_concepts:
        raise ValueError(
            "The request contains no supported search concepts."
        )

    return QueryBuildResult(
        query=" ".join(unique_concepts),
        included_concepts=unique_concepts,
        excluded_categories=EXCLUDED_CATEGORIES.copy(),
    )
