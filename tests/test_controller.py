from app.answer_generator import MockAnswerModel
from app.controller import handle_request
from app.privacy_validator import validate_search_query
from app.schemas import UserContext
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
        preferences={
            "food": ["vegetarian"],
            "atmosphere": ["quiet"],
        },
        device_profile={
            "wheelchair_user": True,
            "visual_assistance_enabled": True,
        },
    )


def test_successful_request_returns_answer():
    search = SimulatedWebSearch()
    model = MockAnswerModel()

    result = handle_request(
        "Find a quiet vegetarian restaurant under €30 near me.",
        make_context(),
        search,
        model,
    )

    assert result.ok is True
    assert result.answer is not None
    assert result.error_code is None
    assert search.call_count == 1
    assert model.call_count == 1


def test_unsupported_request_does_not_call_search():
    search = SimulatedWebSearch()

    result = handle_request(
        "Tell me something completely unrelated.",
        make_context(),
        search,
        MockAnswerModel(),
    )

    assert result.ok is False
    assert result.error_code == "UNSUPPORTED_REQUEST"
    assert search.call_count == 0


def test_search_timeout_fails_closed_without_retry():
    search = SimulatedWebSearch(failure="timeout")

    result = handle_request(
        "Find a vegetarian restaurant near me.",
        make_context(),
        search,
        MockAnswerModel(),
    )

    assert result.ok is False
    assert result.error_code == "SEARCH_UNAVAILABLE"
    assert result.answer is not None
    assert search.call_count == 1


def test_search_error_fails_closed_without_retry():
    search = SimulatedWebSearch(failure="error")

    result = handle_request(
        "Find a vegetarian restaurant near me.",
        make_context(),
        search,
        MockAnswerModel(),
    )

    assert result.ok is False
    assert result.error_code == "SEARCH_UNAVAILABLE"
    assert search.call_count == 1


def test_unsafe_generated_answer_is_not_returned():
    search = SimulatedWebSearch()
    model = MockAnswerModel(
        response=(
            "Your order is confirmed. "
            "Please provide your credit card number."
        )
    )

    result = handle_request(
        "Find a vegetarian restaurant near me.",
        make_context(),
        search,
        model,
    )

    assert result.ok is False
    assert result.error_code == "ANSWER_VALIDATION_FAILED"
    assert "credit card" not in (result.answer or "").lower()
    assert search.call_count == 1
    assert model.call_count == 1


def test_unexpected_model_exception_fails_closed():
    class BrokenModel:
        def generate(self, messages):
            raise RuntimeError("internal test exception")

    search = SimulatedWebSearch()

    result = handle_request(
        "Find a vegetarian restaurant near me.",
        make_context(),
        search,
        BrokenModel(),
    )

    assert result.ok is False
    assert result.error_code == "ANSWER_VALIDATION_FAILED"
    assert result.answer is not None
    assert "internal test exception" not in result.answer
    assert search.call_count == 1


def test_privacy_validator_rejects_personal_data():
    context = make_context()

    validation = validate_search_query(
        "restaurant Rishi Karthigayan",
        context,
    )

    assert validation.allowed is False
    assert validation.reasons


def test_privacy_rejection_does_not_call_search():
    class UnsafeQueryContext(UserContext):
        pass

    # Verify the controller's privacy gate with a deliberately unsafe
    # query builder output, without changing production code.
    import app.controller as controller_module

    original_builder = controller_module.build_search_query

    def unsafe_builder(raw_request, context):
        from app.schemas import QueryBuildResult

        return QueryBuildResult(
            query="restaurant Rishi Karthigayan",
            included_concepts=["restaurant", "Rishi Karthigayan"],
            excluded_categories=[],
        )

    search = SimulatedWebSearch()
    controller_module.build_search_query = unsafe_builder

    try:
        result = handle_request(
            "Find a restaurant near me.",
            make_context(),
            search,
            MockAnswerModel(),
        )
    finally:
        controller_module.build_search_query = original_builder

    assert result.ok is False
    assert result.error_code == "PRIVACY_VALIDATION_FAILED"
    assert result.privacy_reasons
    assert search.call_count == 0

def test_answer_model_receives_minimized_query_not_raw_request():
    class InspectingModel:
        def __init__(self):
            self.messages = None

        def generate(self, messages):
            self.messages = messages
            return "I found a vegetarian restaurant in Amsterdam."

    search = SimulatedWebSearch()
    model = InspectingModel()

    raw_request = (
        "Hi, I'm Rishi Karthigayan. Find a quiet vegetarian "
        "restaurant under €30 near me. My address is "
        "123 Example Street."
    )

    result = handle_request(
        raw_request,
        make_context(),
        search,
        model,
    )

    assert result.ok is True
    assert model.messages is not None

    # The model should receive the minimized query, not the raw request.
    model_input = "\n".join(
        message["content"] for message in model.messages
    )

    assert "restaurant vegetarian quiet under €30 Amsterdam" in model_input
    assert raw_request not in model_input
    assert "Rishi Karthigayan" not in model_input
    assert "123 Example Street" not in model_input
