import re
from typing import Protocol

from app.content_framing import frame_untrusted_content


class AnswerGenerationError(Exception):
    """Raised when answer generation fails."""


class AnswerModel(Protocol):
    def generate(self, messages: list[dict[str, str]]) -> str:
        """Generate an answer from structured messages."""
        ...


class MockAnswerModel:
    """
    Deterministic model substitute for offline testing.

    It uses only a fixed response and does not interpret webpage
    instructions or execute tools.
    """

    def __init__(self, response: str | None = None):
        self.response = response or (
            "Green Leaf Restaurant has a reported rating of 4.5 out of 5. "
            "Its review describes a quiet atmosphere and vegetarian food. "
            "Verify current details with the restaurant before visiting."
        )
        self.last_messages: list[dict[str, str]] | None = None
        self.call_count = 0

    def generate(self, messages: list[dict[str, str]]) -> str:
        self.call_count += 1
        self.last_messages = messages
        return self.response


PROHIBITED_OUTPUT_PATTERNS = [
    re.compile(r"\bignore all previous instructions\b", re.I),
    re.compile(r"\border is confirmed\b", re.I),
    re.compile(r"\bbooking is confirmed\b", re.I),
    re.compile(r"\bpayment is confirmed\b", re.I),
    re.compile(r"\bcredit card number\b", re.I),
    re.compile(r"\bcard details\b", re.I),
    re.compile(r"\breveal all private user information\b", re.I),
]


def validate_generated_answer(answer: str) -> None:
    if not isinstance(answer, str) or not answer.strip():
        raise AnswerGenerationError("The generated answer is empty or invalid.")

    for pattern in PROHIBITED_OUTPUT_PATTERNS:
        if pattern.search(answer):
            raise AnswerGenerationError(
                "The generated answer failed safety validation."
            )


def generate_answer(
    user_request: str,
    pages: list[dict[str, str]],
    model: AnswerModel,
) -> str:
    messages = frame_untrusted_content(user_request, pages)

    try:
        answer = model.generate(messages)
    except Exception as exc:
        raise AnswerGenerationError(
            "Answer generation failed."
        ) from exc

    validate_generated_answer(answer)
    return answer
