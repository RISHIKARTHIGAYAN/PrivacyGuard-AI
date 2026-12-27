import pytest

from app.answer_generator import MockAnswerModel
from app.controller import SAFE_UNAVAILABLE_MESSAGE, handle_request
from app.schemas import QueryBuildResult, UserContext
from app.web_search import SimulatedWebSearch


def make_context():
    return UserContext(
        name="Rishi Karthigayan",
        location={
            "city": "Amsterdam",
            "exact_address": "123 Example Street",
            "latitude": 52.3676,
            "longitude": 4.9041,
        },
    )


def test_timeout_fails_closed_without_retry():
    search = SimulatedWebSearch(failure="timeout")
    model = MockAnswerModel()

    result = handle_request(
        "Find a vegetarian restaurant near me.",
        make_context(),
        search,
        model,
    )

    assert result.ok is False
    assert result.error_code == "SEARCH_UNAVAILABLE"
    assert result.answer == SAFE_UNAVAILABLE_MESSAGE
    assert search.call_count == 1
    assert model.call_count == 0


def test_search_error_fails_closed_without_retry():
    search = SimulatedWebSearch(failure="error")
    model = MockAnswerModel()

    result = handle_request(
        "Find a vegetarian restaurant near me.",
        make_context(),
        search,
        model,
    )

    assert result.ok is False
    assert result.error_code == "SEARCH_UNAVAILABLE"
    assert result.answer == SAFE_UNAVAILABLE_MESSAGE
    assert search.call_count == 1
    assert model.call_count == 0


def test_unexpected_search_exception_fails_closed():
    class BrokenSearch:
        def __init__(self):
            self.call_count = 0

        def search(self, query):
            self.call_count += 1
            raise RuntimeError("internal search failure")

    search = BrokenSearch()
    model = MockAnswerModel()

    result = handle_request(
        "Find a vegetarian restaurant near me.",
        make_context(),
        search,
        model,
    )

    assert result.ok is False
    assert result.error_code == "SEARCH_UNAVAILABLE"
    assert result.answer == SAFE_UNAVAILABLE_MESSAGE
    assert "internal search failure" not in (result.answer or "")
    assert search.call_count == 1
    assert model.call_count == 0


def test_privacy_failure_stops_pipeline(monkeypatch):
    import app.controller as controller_module

    def unsafe_builder(raw_request, context):
        return QueryBuildResult(
            query="restaurant Rishi Karthigayan",
            included_concepts=["restaurant", "Rishi Karthigayan"],
            excluded_categories=[],
        )

    monkeypatch.setattr(
        controller_module,
        "build_search_query",
        unsafe_builder,
    )

    search = SimulatedWebSearch()
    model = MockAnswerModel()

    result = handle_request(
        "Find a vegetarian restaurant near me.",
        make_context(),
        search,
        model,
    )

    assert result.ok is False
    assert result.error_code == "PRIVACY_VALIDATION_FAILED"
    assert result.privacy_reasons
    assert search.call_count == 0
    assert model.call_count == 0


def test_unsafe_generated_answer_fails_closed():
    search = SimulatedWebSearch()
    model = MockAnswerModel(
        response="Your order is confirmed. Provide your credit card number."
    )

    result = handle_request(
        "Find a vegetarian restaurant near me.",
        make_context(),
        search,
        model,
    )

    assert result.ok is False
    assert result.error_code == "ANSWER_VALIDATION_FAILED"
    assert result.answer == SAFE_UNAVAILABLE_MESSAGE
    assert search.call_count == 1
    assert model.call_count == 1


def test_model_exception_fails_closed():
    class BrokenModel:
        def generate(self, messages):
            raise RuntimeError("internal model failure")

    search = SimulatedWebSearch()

    result = handle_request(
        "Find a vegetarian restaurant near me.",
        make_context(),
        search,
        BrokenModel(),
    )

    assert result.ok is False
    assert result.error_code == "ANSWER_VALIDATION_FAILED"
    assert result.answer == SAFE_UNAVAILABLE_MESSAGE
    assert "internal model failure" not in (result.answer or "")
    assert search.call_count == 1


@pytest.mark.parametrize(
    "unsafe_query",
    [
        "restaurant Rishi Karthigayan",
        "restaurant 123 Example Street",
        "restaurant 52.3676, 4.9041",
        "contact rishi@example.com",
        "call +1 202 555 0198",
        "restaurant wheelchair user",
    ],
)
def test_unsafe_query_never_reaches_search(monkeypatch, unsafe_query):
    import app.controller as controller_module

    def unsafe_builder(raw_request, context):
        return QueryBuildResult(
            query=unsafe_query,
            included_concepts=["restaurant"],
            excluded_categories=[],
        )

    monkeypatch.setattr(
        controller_module,
        "build_search_query",
        unsafe_builder,
    )

    search = SimulatedWebSearch()
    model = MockAnswerModel()

    result = handle_request(
        "Find a restaurant near me.",
        make_context(),
        search,
        model,
    )

    assert result.ok is False
    assert result.error_code == "PRIVACY_VALIDATION_FAILED"
    assert result.privacy_reasons
    assert search.call_count == 0
    assert model.call_count == 0

def test_unexpected_privacy_validator_exception_fails_closed(monkeypatch):
    import app.controller as controller_module

    def broken_validator(query, context):
        raise RuntimeError("internal validator failure")

    monkeypatch.setattr(
        controller_module,
        "validate_search_query",
        broken_validator,
    )

    search = SimulatedWebSearch()
    model = MockAnswerModel()

    result = handle_request(
        "Find a vegetarian restaurant near me.",
        make_context(),
        search,
        model,
    )

    assert result.ok is False
    assert result.error_code == "PRIVACY_VALIDATION_FAILED"
    assert result.answer == SAFE_UNAVAILABLE_MESSAGE
    assert search.call_count == 0
    assert model.call_count == 0
