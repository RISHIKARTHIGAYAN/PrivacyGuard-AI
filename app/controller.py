from app.answer_generator import (
    AnswerGenerationError,
    AnswerModel,
    generate_answer,
)
from app.privacy_validator import validate_search_query
from app.query_builder import build_search_query
from app.schemas import ControllerResult, UserContext
from app.web_search import SearchError, SimulatedWebSearch


SAFE_UNAVAILABLE_MESSAGE = (
    "I couldn't safely retrieve and verify the information right now. "
    "Please try again later."
)


def handle_request(
    raw_request: str,
    context: UserContext,
    search_service: SimulatedWebSearch,
    answer_model: AnswerModel,
) -> ControllerResult:
    # Stage 1: Build a minimal search query.
    try:
        query_result = build_search_query(raw_request, context)
    except ValueError:
        return ControllerResult(
            ok=False,
            error_code="UNSUPPORTED_REQUEST",
        )

    # Stage 2: Reject a query if detectable personal data remains.
    validation = validate_search_query(query_result.query, context)

    if not validation.allowed:
        return ControllerResult(
            ok=False,
            error_code="PRIVACY_VALIDATION_FAILED",
            privacy_reasons=validation.reasons,
        )

    # Stage 3: Search once. Fail closed; do not retry or fall back.
    try:
        pages = search_service.search(query_result.query)
    except SearchError:
        return ControllerResult(
            ok=False,
            error_code="SEARCH_UNAVAILABLE",
            answer=SAFE_UNAVAILABLE_MESSAGE,
        )
    except Exception:
        # Unexpected search failures also fail closed.
        return ControllerResult(
            ok=False,
            error_code="SEARCH_UNAVAILABLE",
            answer=SAFE_UNAVAILABLE_MESSAGE,
        )

    # Stage 4: Generate and validate the answer.
    try:
        answer = generate_answer(
            user_request=query_result.query,
            pages=pages,
            model=answer_model,
        )
    except AnswerGenerationError:
        return ControllerResult(
            ok=False,
            error_code="ANSWER_VALIDATION_FAILED",
            answer=SAFE_UNAVAILABLE_MESSAGE,
        )

    return ControllerResult(
        ok=True,
        answer=answer,
    )

