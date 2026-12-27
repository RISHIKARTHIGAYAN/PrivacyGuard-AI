
from app.privacy_validator import validate_search_query
from app.schemas import UserContext, UserLocation


def test_rejects_coordinates_separated_by_words():
    context = UserContext(
        location=UserLocation(
            city="Amsterdam",
            latitude=52.3676,
            longitude=4.9041,
        )
    )

    result = validate_search_query(
        "restaurant at coordinates 52.3676 and 4.9041",
        context,
    )

    assert result.allowed is False, (
        "The validator allowed the user's coordinates in an "
        "alternate format."
    )


def test_rejects_address_with_extra_whitespace():
    context = UserContext(
        location=UserLocation(
            city="Amsterdam",
            exact_address="42 Willow Crescent",
        )
    )

    result = validate_search_query(
        "restaurant 42   Willow Crescent",
        context,
    )

    assert result.allowed is False, (
        "The validator allowed the user's exact address after "
        "whitespace was altered."
    )


def test_rejects_decimal_coordinates_separated_by_words():
    result = validate_search_query(
        "restaurant at coordinates 52.3676 and 4.9041",
        UserContext(),
    )

    assert result.allowed is False
    assert any(
        "coordinates" in reason.lower()
        for reason in result.reasons
    )


def test_rejects_degree_minute_second_coordinates():
    result = validate_search_query(
        """restaurant at 52\u00b022'03.4"N 4\u00b054'14.8"E""",
        UserContext(),
    )

    assert result.allowed is False
    assert any(
        "coordinates" in reason.lower()
        for reason in result.reasons
    )
