from __future__ import annotations

from app.answer_generator import (
    AnswerGenerationError,
    generate_answer,
)
from app.privacy_validator import validate_search_query
from app.query_builder import build_search_query
from app.schemas import ControllerResult, UserContext
from app.security import orchestrator as security_orchestrator
from app.security.context import SecurityContext
from app.security.output_inspector import inspect_output
from app.security.policy.schemas import PolicyDecision
from app.security.schemas import DataClassification, SecurityAction
from app.web_search import SearchError, SearchTimeout

SAFE_UNAVAILABLE_MESSAGE = (
    "I couldn't safely complete your request. "
    "Please simplify the request and try again."
)

ALLOWED_SECURITY_ACTIONS = (
    SecurityAction.ALLOW,
    SecurityAction.REDACT,
    SecurityAction.ALLOW_WITH_REDACTION,
)


def _security_error_code(security) -> str:
    action = security.decision.action
    if any(
        finding.classification == DataClassification.SECRET
        for finding in security.dlp_findings
    ):
        return "SECRET_LEAKAGE_BLOCKED"
    if security.injection_signals:
        return "PROMPT_INJECTION_BLOCKED"
    if action == SecurityAction.REQUIRE_APPROVAL:
        return "APPROVAL_REQUIRED"
    return "SECURITY_POLICY_BLOCKED"


def _policy_fields(decision: PolicyDecision | None) -> dict:
    if decision is None:
        return {}
    return {
        "policy_decision_id": decision.decision_id,
        "policy_id": decision.policy_id,
        "policy_version": decision.policy_version,
        "policy_action": decision.action.value,
    }


def _blocked_security_result(
    security,
    *,
    error_code: str | None = None,
    reasons: list[str] | None = None,
) -> ControllerResult:
    return ControllerResult(
        ok=False,
        error_code=error_code or _security_error_code(security),
        answer=SAFE_UNAVAILABLE_MESSAGE,
        privacy_reasons=(
            reasons
            if reasons is not None
            else security_orchestrator.safe_reasons(security)
        ),
        security_decision=security.decision.action.value,
        risk_level=security.decision.risk_level.value,
        risk_score=security.decision.risk_score,
        detection_categories=security.detection_categories,
        redaction_count=security.redaction_count,
        correlation_id=security.correlation_id,
        **_policy_fields(getattr(security, "policy_decision", None)),
    )


def handle_request(
    raw_request: str,
    context: UserContext,
    search_client,
    answer_model,
    *,
    security_context: SecurityContext | None = None,
    precomputed_security=None,
) -> ControllerResult:
    """Run the secured, privacy-aware pipeline with fail-closed behavior."""

    # Stage 0: Centralized security inspection must complete before anything else.
    if precomputed_security is not None:
        security = precomputed_security
    else:
        try:
            security = security_orchestrator.inspect(
                raw_request,
                context=security_context,
            )
        except Exception:
            return ControllerResult(
                ok=False,
                error_code="SECURITY_INSPECTION_FAILED",
                answer=SAFE_UNAVAILABLE_MESSAGE,
                privacy_reasons=[
                    "Security inspection failed; request blocked fail-closed."
                ],
                security_decision=SecurityAction.BLOCK.value,
                risk_level="CRITICAL",
                risk_score=100,
                detection_categories=["SECURITY_INSPECTION_FAILURE"],
                correlation_id=(
                    security_context.correlation_id
                    if security_context is not None
                    else None
                ),
            )

    if security.decision.action not in ALLOWED_SECURITY_ACTIONS:
        return _blocked_security_result(security)

    input_policy_decision = getattr(security, "policy_decision", None)
    try:
        provider_allowed, provider_policy_decision = (
            security_orchestrator.check_provider_policy(
                security_context,
                categories=security.detection_categories,
                classification=security.inspection.classification,
                risk_level=security.decision.risk_level.value,
                risk_score=security.decision.risk_score,
                detection_count=len(security.dlp_findings),
                injection_count=len(security.injection_signals),
            )
        )
    except Exception:
        return ControllerResult(
            ok=False,
            error_code="SECURITY_POLICY_FAILED",
            answer=SAFE_UNAVAILABLE_MESSAGE,
            privacy_reasons=["Provider policy evaluation failed; request blocked fail-closed."],
            security_decision=SecurityAction.BLOCK.value,
            risk_level="CRITICAL",
            risk_score=100,
            detection_categories=security.detection_categories,
            redaction_count=security.redaction_count,
            correlation_id=security.correlation_id,
        )
    if not provider_allowed:
        return _blocked_security_result(
            security,
            error_code="PROVIDER_POLICY_BLOCKED",
            reasons=[
                "Provider invocation blocked by active tenant security policy."
            ],
        )

    # Use the actual sanitized content returned by the security pipeline.
    sanitized_request = security.sanitized_text or ""

    # Stage 1: Build a minimized search query.
    try:
        query_result = build_search_query(sanitized_request, context)
    except ValueError:
        return ControllerResult(
            ok=False,
            error_code="UNSUPPORTED_REQUEST",
            answer=SAFE_UNAVAILABLE_MESSAGE,
            security_decision=security.decision.action.value,
            risk_level=security.decision.risk_level.value,
            risk_score=security.decision.risk_score,
            detection_categories=security.detection_categories,
            redaction_count=security.redaction_count,
            correlation_id=security.correlation_id,
        )
    except Exception:
        return ControllerResult(
            ok=False,
            error_code="QUERY_BUILD_FAILED",
            answer=SAFE_UNAVAILABLE_MESSAGE,
            security_decision=security.decision.action.value,
            risk_level=security.decision.risk_level.value,
            risk_score=security.decision.risk_score,
            detection_categories=security.detection_categories,
            redaction_count=security.redaction_count,
            correlation_id=security.correlation_id,
        )

    # Stage 2: Validate the minimized query before any external search.
    try:
        validation = validate_search_query(
            query_result.query,
            context,
        )
    except Exception:
        return ControllerResult(
            ok=False,
            error_code="PRIVACY_VALIDATION_FAILED",
            answer=SAFE_UNAVAILABLE_MESSAGE,
            security_decision=security.decision.action.value,
            risk_level=security.decision.risk_level.value,
            risk_score=security.decision.risk_score,
            detection_categories=security.detection_categories,
            redaction_count=security.redaction_count,
            minimized_query=query_result.query,
            correlation_id=security.correlation_id,
        )

    if not validation.allowed:
        return ControllerResult(
            ok=False,
            error_code="PRIVACY_VALIDATION_FAILED",
            answer=SAFE_UNAVAILABLE_MESSAGE,
            privacy_reasons=validation.reasons,
            security_decision=security.decision.action.value,
            risk_level=security.decision.risk_level.value,
            risk_score=security.decision.risk_score,
            detection_categories=security.detection_categories,
            redaction_count=security.redaction_count,
            minimized_query=query_result.query,
            correlation_id=security.correlation_id,
        )

    # Stage 3: Search only after security and privacy validation succeed.
    try:
        search_results = search_client.search(query_result.query)
    except (SearchTimeout, SearchError):
        return ControllerResult(
            ok=False,
            error_code="SEARCH_UNAVAILABLE",
            answer=SAFE_UNAVAILABLE_MESSAGE,
            security_decision=security.decision.action.value,
            risk_level=security.decision.risk_level.value,
            risk_score=security.decision.risk_score,
            detection_categories=security.detection_categories,
            redaction_count=security.redaction_count,
            minimized_query=query_result.query,
            correlation_id=security.correlation_id,
        )
    except Exception:
        return ControllerResult(
            ok=False,
            error_code="SEARCH_UNAVAILABLE",
            answer=SAFE_UNAVAILABLE_MESSAGE,
            security_decision=security.decision.action.value,
            risk_level=security.decision.risk_level.value,
            risk_score=security.decision.risk_score,
            detection_categories=security.detection_categories,
            redaction_count=security.redaction_count,
            minimized_query=query_result.query,
            correlation_id=security.correlation_id,
        )

    # Stage 4: Generate an answer using framed, untrusted webpage data.
    try:
        answer = generate_answer(
            user_request=query_result.query,
            pages=search_results,
            model=answer_model,
        )
    except AnswerGenerationError:
        return ControllerResult(
            ok=False,
            error_code="ANSWER_VALIDATION_FAILED",
            answer=SAFE_UNAVAILABLE_MESSAGE,
            security_decision=security.decision.action.value,
            risk_level=security.decision.risk_level.value,
            risk_score=security.decision.risk_score,
            detection_categories=security.detection_categories,
            redaction_count=security.redaction_count,
            minimized_query=query_result.query,
            correlation_id=security.correlation_id,
        )
    except Exception:
        return ControllerResult(
            ok=False,
            error_code="ANSWER_VALIDATION_FAILED",
            answer=SAFE_UNAVAILABLE_MESSAGE,
            security_decision=security.decision.action.value,
            risk_level=security.decision.risk_level.value,
            risk_score=security.decision.risk_score,
            detection_categories=security.detection_categories,
            redaction_count=security.redaction_count,
            minimized_query=query_result.query,
            correlation_id=security.correlation_id,
        )

    # Stage 5: Inspect model output before returning it to the caller.
    try:
        output_security = inspect_output(answer)
        output_security, output_policy_decision = (
            security_orchestrator.enforce_output_policy(
                output_security, security_context
            )
        )
    except Exception:
        return ControllerResult(
            ok=False,
            error_code="OUTPUT_SECURITY_BLOCKED",
            answer=SAFE_UNAVAILABLE_MESSAGE,
            privacy_reasons=[
                "Output security inspection failed; response blocked fail-closed."
            ],
            security_decision=security.decision.action.value,
            risk_level=security.decision.risk_level.value,
            risk_score=security.decision.risk_score,
            detection_categories=security.detection_categories,
            redaction_count=security.redaction_count,
            output_decision=SecurityAction.BLOCK.value,
            minimized_query=query_result.query,
            correlation_id=security.correlation_id,
            **_policy_fields(input_policy_decision),
        )

    if not output_security.allowed:
        output_categories = sorted(
            {finding.entity_type for finding in output_security.dlp_findings}
        )
        return ControllerResult(
            ok=False,
            error_code="OUTPUT_SECURITY_BLOCKED",
            answer=SAFE_UNAVAILABLE_MESSAGE,
            privacy_reasons=[
                "Model output contained sensitive data and was blocked by output inspection."
            ],
            security_decision=security.decision.action.value,
            risk_level=security.decision.risk_level.value,
            risk_score=security.decision.risk_score,
            detection_categories=security.detection_categories,
            redaction_count=security.redaction_count,
            output_decision=output_security.decision.value,
            output_redaction_count=len(output_security.dlp_findings),
            minimized_query=query_result.query,
            correlation_id=security.correlation_id,
            **_policy_fields(output_policy_decision or input_policy_decision),
        )

    if output_security.decision in (
        SecurityAction.ALLOW_WITH_REDACTION,
        SecurityAction.REDACT,
    ):
        safe_answer = output_security.sanitized_text
    else:
        safe_answer = answer

    return ControllerResult(
        ok=True,
        answer=safe_answer,
        security_decision=security.decision.action.value,
        risk_level=security.decision.risk_level.value,
        risk_score=security.decision.risk_score,
        detection_categories=security.detection_categories,
        redaction_count=security.redaction_count,
        output_decision=output_security.decision.value,
        output_redaction_count=len(output_security.dlp_findings),
        minimized_query=query_result.query,
        correlation_id=security.correlation_id,
        **_policy_fields(output_policy_decision or input_policy_decision),
    )
