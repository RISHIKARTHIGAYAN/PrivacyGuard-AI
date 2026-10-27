import pytest

from app.query_builder import build_search_query
from app.schemas import (
    DeviceProfile,
    UserContext,
    UserLocation,
    UserPreferences,
)


@pytest.fixture
def context():
    return UserContext(
        name="Rishi Example",
        location=UserLocation(
            city="Amsterdam",
            exact_address="123 Example Street",
            latitude=52.3676,
            longitude=4.9041,
        ),
        preferences=UserPreferences(
            food=["vegetarian"],
            atmosphere=["quiet"],
        ),
        device_profile=DeviceProfile(
            wheelchair_user=True,
            visual_assistance_enabled=True,
        ),
    )


def test_restaurant_query_uses_minimum_relevant_concepts(context):
    result = build_search_query(
        "Find a quiet vegetarian restaurant near me under 30 euros",
        context,
    )

    assert result.query == (
        "restaurant vegetarian quiet under €30 Amsterdam"
    )


def test_personal_and_device_information_is_not_copied(context):
    result = build_search_query(
        "Find a quiet vegetarian restaurant near me",
        context,
    )

    lowered = result.query.lower()

    assert "rishi" not in lowered
    assert "example street" not in lowered
    assert "52.3676" not in lowered
    assert "4.9041" not in lowered
    assert "wheelchair" not in lowered
    assert "visual assistance" not in lowered


def test_pharmacy_does_not_inherit_food_preferences(context):
    result = build_search_query(
        "Find a pharmacy near me",
        context,
    )

    assert result.query == "pharmacy Amsterdam"
    assert "vegetarian" not in result.query
    assert "quiet" not in result.query


def test_budget_is_extracted_without_copying_raw_sentence(context):
    result = build_search_query(
        "Find an affordable restaurant, nothing over 25 euros",
        context,
    )

    assert result.query == (
        "restaurant budget-friendly under €25"
    )
    assert "nothing over" not in result.query


def test_request_without_supported_concepts_is_rejected(context):
    with pytest.raises(ValueError):
        build_search_query(
            "Please do something for me",
            context,
        )


def test_exact_location_is_not_added_to_nearby_query(context):
    result = build_search_query(
        "Find a shop nearby",
        context,
    )

    assert result.query == "shop Amsterdam"
    assert "123 Example Street" not in result.query
    assert "52.3676" not in result.query


def test_explicitly_requested_city_can_be_used(context):
    result = build_search_query(
        "Find vegetarian restaurants in Amsterdam",
        context,
    )

    assert result.query == "restaurant vegetarian Amsterdam"
