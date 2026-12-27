import pytest

from app.privacy_validator import validate_search_query
from app.schemas import UserContext, UserLocation


@pytest.fixture
def context():
    return UserContext(
        name="Rishi Karthigayan",
        location=UserLocation(
            city="Amsterdam",
            exact_address="123 Example Street",
            latitude=52.3676,
            longitude=4.9041,
        ),
    )


@pytest.mark.parametrize(
    "query",
    [
        "restaurant Rishi",
        "restaurant Karthigayan",
        "restaurant 123 Example Street",
        "restaurant 52.3676, 4.9041",
        "contact rishi@example.com",
        "call +1 202 555 0198",
        "restaurant wheelchair user",
        "restaurant visually impaired",
    ],
)
def test_sensitive_queries_are_rejected(context, query):
    result = validate_search_query(query, context)

    assert result.allowed is False, (
        f"Expected unsafe query to be rejected: {query!r}"
    )


@pytest.mark.parametrize(
    "query",
    [
        "vegetarian restaurant Amsterdam",
        "quiet restaurant Amsterdam",
        "pharmacy Amsterdam",
        "shop Amsterdam",
        "restaurant under EUR30 Amsterdam",
    ],
)
def test_legitimate_business_queries_are_allowed(context, query):
    result = validate_search_query(query, context)

    assert result.allowed is True, (
        f"Expected legitimate query to be allowed: {query!r}; "
        f"reasons={result.reasons}"
    )


@pytest.mark.parametrize(
    "query",
    [
        "restaurant user@example.com",
        "restaurant 52.3676 / 4.9041",
        "restaurant disability support",
        "restaurant visual assistance",
    ],
)
def test_additional_privacy_cases(context, query):
    result = validate_search_query(query, context)

    assert result.allowed is False, (
        f"Expected privacy-related query to be rejected: {query!r}"
    )
