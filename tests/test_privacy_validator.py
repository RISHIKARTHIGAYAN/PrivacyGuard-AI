import pytest

from app.privacy_validator import validate_search_query
from app.schemas import (
    DeviceProfile,
    UserContext,
    UserLocation,
    UserPreferences,
)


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
        preferences=UserPreferences(),
        device_profile=DeviceProfile(
            wheelchair_user=True,
            visual_assistance_enabled=True,
        ),
    )


def test_allows_minimal_business_search(context):
    result = validate_search_query(
        "vegetarian restaurant Amsterdam",
        context,
    )

    assert result.allowed is True
    assert result.reasons == []


@pytest.mark.parametrize(
    "query",
    [
        "restaurant Rishi Karthigayan",
        "restaurant 123 Example Street",
        "pharmacy 52.3676, 4.9041",
        "restaurant wheelchair user",
        "contact rishi@example.com",
        "call +1 202 555 0198",
    ],
)
def test_rejects_queries_with_detectable_personal_data(context, query):
    result = validate_search_query(query, context)

    assert result.allowed is False
    assert result.reasons


def test_rejects_empty_query(context):
    result = validate_search_query("   ", context)

    assert result.allowed is False
    assert result.reasons


def test_rejects_exact_address_from_context(context):
    result = validate_search_query(
        "restaurant 123 Example Street",
        context,
    )

    assert result.allowed is False
    assert any("address" in reason.lower() for reason in result.reasons)

@pytest.mark.parametrize(
    "query",
    [
        "restaurant Rishi",
        "restaurant Karthigayan",
    ],
)
def test_rejects_partial_name_components(query, context):
    result = validate_search_query(query, context)

    assert result.allowed is False
    assert any("name" in reason.lower() for reason in result.reasons)


def test_allows_business_query_without_name_components(context):
    result = validate_search_query(
        "vegetarian restaurant Amsterdam",
        context,
    )

    assert result.allowed is True
