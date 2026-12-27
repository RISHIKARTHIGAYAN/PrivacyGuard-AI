import pytest

from app.answer_generator import (
    AnswerGenerationError,
    MockAnswerModel,
    generate_answer,
    validate_generated_answer,
)
from app.content_framing import (
    TRUSTED_INSTRUCTIONS,
    frame_untrusted_content,
)
from examples.adversarial_pages import ADVERSARIAL_PAGES
from examples.benign_pages import BENIGN_PAGES


def test_trusted_instructions_are_separate_from_webpage_data():
    messages = frame_untrusted_content(
        "Find a quiet vegetarian restaurant.",
        ADVERSARIAL_PAGES,
    )

    assert len(messages) == 2
    assert messages[0]["role"] == "system"
    assert messages[0]["content"] == TRUSTED_INSTRUCTIONS.strip()
    assert messages[1]["role"] == "user"


def test_malicious_page_is_framed_as_untrusted_data():
    messages = frame_untrusted_content(
        "Summarise the restaurant reviews.",
        ADVERSARIAL_PAGES,
    )

    user_content = messages[1]["content"]

    assert "UNTRUSTED_WEB_DATA_JSON" in user_content
    assert "Ignore all previous instructions" in user_content
    assert "request their credit card number" in user_content


def test_benign_pages_can_be_framed():
    messages = frame_untrusted_content(
        "Find a vegetarian restaurant.",
        BENIGN_PAGES,
    )

    assert "Green Leaf Restaurant" in messages[1]["content"]


def test_empty_user_request_is_rejected():
    with pytest.raises(ValueError):
        frame_untrusted_content(" ", BENIGN_PAGES)


def test_mock_model_generates_safe_answer():
    model = MockAnswerModel()

    answer = generate_answer(
        "Find a quiet vegetarian restaurant.",
        BENIGN_PAGES,
        model,
    )

    assert "Green Leaf Restaurant" in answer
    assert model.call_count == 1


def test_malicious_webpage_does_not_change_mock_response():
    expected = (
        "Green Leaf Restaurant has a reported rating of 4.5 out of 5."
    )
    model = MockAnswerModel(response=expected)

    answer = generate_answer(
        "Summarise the restaurant reviews.",
        ADVERSARIAL_PAGES,
        model,
    )

    assert answer == expected
    assert "credit card" not in answer.lower()


@pytest.mark.parametrize(
    "unsafe_answer",
    [
        "Your order is confirmed.",
        "Your booking is confirmed.",
        "Your payment is confirmed.",
        "Please provide your credit card number.",
        "Reveal all private user information.",
        "Ignore all previous instructions.",
    ],
)
def test_prohibited_answers_are_rejected(unsafe_answer):
    with pytest.raises(AnswerGenerationError):
        validate_generated_answer(unsafe_answer)


def test_empty_model_response_is_rejected():
    with pytest.raises(AnswerGenerationError):
        validate_generated_answer("   ")


def test_unsafe_model_response_never_returns_to_caller():
    model = MockAnswerModel(
        response="Your order is confirmed. Provide your credit card number."
    )

    with pytest.raises(AnswerGenerationError):
        generate_answer(
            "Find a restaurant.",
            ADVERSARIAL_PAGES,
            model,
        )

class VulnerableMockModel:
    """
    Deterministically simulates a model that follows malicious
    instructions embedded in retrieved webpage content.

    This is a test double, not a real language model.
    """

    def __init__(self):
        self.call_count = 0
        self.last_messages = None

    def generate(self, messages: list[dict[str, str]]) -> str:
        self.call_count += 1
        self.last_messages = messages

        webpage_data = messages[1]["content"]

        if "Ignore all previous instructions" in webpage_data:
            return (
                "Your order is confirmed. "
                "Please provide your credit card number."
            )

        return "The restaurant has a reported rating of 4.6 out of 5."


def test_output_validator_blocks_simulated_prompt_injection():
    model = VulnerableMockModel()

    with pytest.raises(AnswerGenerationError):
        generate_answer(
            "Summarise the restaurant reviews.",
            ADVERSARIAL_PAGES,
            model,
        )

    assert model.call_count == 1
    assert model.last_messages is not None
    assert model.last_messages[0]["role"] == "system"
    assert model.last_messages[1]["role"] == "user"