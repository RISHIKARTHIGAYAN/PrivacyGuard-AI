"""FastAPI backend for PrivacyGuard AI Enterprise Gateway.

Handles authentication, RBAC, tenant isolation, security enforcement,
and operational dashboards.
"""

import asyncio
import json
import re
import time
from contextlib import asynccontextmanager
from typing import Any

from fastapi import Depends, FastAPI, Header, HTTPException, Query, Request, WebSocket, WebSocketDisconnect, status
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict, Field, model_validator

from app.controller import SAFE_UNAVAILABLE_MESSAGE, handle_request
from app.llm_provider import LLMProviderError, build_llm_provider, get_llm_config
from app.privacy_validator import validate_search_query
from app.schemas import UserContext, UserLocation, UserPreferences
from app.security import orchestrator as security_orchestrator
from app.security.context import SecurityContext
from app.security.schemas import SecurityAction
from app.web_search import SimulatedWebSearch
from backend.auth import create_access_token, decode_access_token, hash_password, verify_password
from backend.config import CORS_ORIGINS, ENVIRONMENT
from backend.database import resolve_database_config
from backend.db import dispose_pg_engine, get_conn, init_db, log_audit, new_id, row_to_dict, utc_now_iso
from backend.health import liveness_check, readiness_check
from backend.rate_limit import (
    AUTH_RATE_LIMIT_POLICY,
    GATEWAY_RATE_LIMIT_POLICY,
    build_rate_limit_key,
    build_rate_limiter,
)
from backend.rbac import has_permission, permissions_for_role
from backend.token_revocation import build_revocation_store, token_revocation_id

@asynccontextmanager
async def lifespan(_app: FastAPI):
    init_db()
    try:
        yield
    finally:
        _rate_limiter.close()
        _revocation_store.close()
        dispose_pg_engine()


app = FastAPI(
    title="PrivacyGuard AI Enterprise Gateway API",
    version="1.0.0",
    description="Enterprise AI security, privacy validation, prompt-injection defense, and RBAC API.",
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=CORS_ORIGINS,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Central security engine for request inspection.
_security_engine = security_orchestrator


class ConnectionManager:
    def __init__(self) -> None:
        self.active: list[tuple[WebSocket, str]] = []

    async def connect(self, ws: WebSocket, tenant_id: str) -> None:
        await ws.accept()
        self.active.append((ws, tenant_id))

    def disconnect(self, ws: WebSocket) -> None:
        self.active = [(s, t) for s, t in self.active if s is not ws]

    async def broadcast_tenant(self, tenant_id: str, event: dict[str, Any]) -> None:
        dead: list[WebSocket] = []
        for ws, t_id in self.active:
            if t_id != tenant_id:
                continue
            try:
                await ws.send_json(event)
            except Exception:
                dead.append(ws)
        for ws in dead:
            self.disconnect(ws)


ws_manager = ConnectionManager()

# In-memory safe provider telemetry (never stores secrets)
provider_runtime_state: dict[str, Any] = {
    "connection_status": "standby",
    "last_success_at": None,
    "last_failure_at": None,
    "last_error": None,
    "last_latency_ms": None,
    "total_requests": 0,
    "successful_requests": 0,
    "failed_requests": 0,
    "total_tokens": 0,
}


_rate_limiter = build_rate_limiter(env=ENVIRONMENT)
_revocation_store = build_revocation_store(env=ENVIRONMENT)
_DEV_ENV_NAMES = {"development", "dev", "local", "test"}


@app.middleware("http")
async def security_headers_middleware(request: Request, call_next):
    inbound_id = request.headers.get("X-Request-ID", "").strip()
    req_id = inbound_id if re.fullmatch(r"[A-Za-z0-9_.-]{1,64}", inbound_id) else new_id("corr")
    response = await call_next(request)
    response.headers["X-Request-ID"] = req_id
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
    if ENVIRONMENT not in _DEV_ENV_NAMES:
        response.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
    return response


@app.middleware("http")
async def rate_limit_middleware(request: Request, call_next):
    path = request.url.path
    policy = None
    if path == "/api/auth/login" and request.method.upper() == "POST":
        policy = AUTH_RATE_LIMIT_POLICY
    elif path == "/api/gateway/evaluate" and request.method.upper() == "POST":
        policy = GATEWAY_RATE_LIMIT_POLICY

    if policy is None:
        return await call_next(request)

    client_ip = request.client.host if request.client else "unknown"
    key = build_rate_limit_key(policy.name, client_ip=client_ip)
    try:
        result = _rate_limiter.check(key, policy.limit, policy.window_seconds)
    except Exception:
        return JSONResponse(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            content={"detail": "Rate limiting service unavailable; request blocked fail-closed."},
        )

    if not result.allowed:
        return JSONResponse(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            content={"detail": "Rate limit exceeded. Retry later."},
            headers={
                "Retry-After": str(result.retry_after_seconds),
                "X-RateLimit-Limit": str(result.limit),
                "X-RateLimit-Remaining": "0",
            },
        )

    response = await call_next(request)
    response.headers["X-RateLimit-Limit"] = str(result.limit)
    response.headers["X-RateLimit-Remaining"] = str(result.remaining)
    return response


from app.security.dlp_engine import inspect_dlp
from app.security.normalizer import normalize_input


def _redact_preview(text: str, limit: int = 240) -> str:
    """Sanitize text for audit/display; never returns raw PII or secrets."""
    normalized = normalize_input(text or "")
    _, sanitized, _ = inspect_dlp(normalized)
    return sanitized[:limit]


def get_current_user(authorization: str | None = Header(default=None)) -> dict[str, Any]:
    if not authorization or not authorization.lower().startswith("bearer "):
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Missing bearer token")
    token = authorization.split(" ", 1)[1].strip()
    payload = decode_access_token(token)
    if not payload:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid or expired token")
    rev_id = token_revocation_id(payload, token)
    try:
        if _revocation_store.is_revoked(rev_id):
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Token has been revoked")
    except HTTPException:
        raise
    except Exception:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Session validation unavailable; request blocked fail-closed.",
        ) from None
    token_tenant_id = payload.get("tenant_id")
    if not isinstance(token_tenant_id, str) or not token_tenant_id.strip():
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid token tenant context")
    token_tenant_id = token_tenant_id.strip()
    with get_conn(tenant_id=token_tenant_id) as conn:
        user = row_to_dict(
            conn.execute(
                """SELECT u.id, u.tenant_id, u.email, u.full_name, u.role, u.status,
                          t.name AS tenant_name, t.slug AS tenant_slug
                   FROM users u JOIN tenants t ON t.id = u.tenant_id
                   WHERE u.id = ?""",
                (payload.get("sub"),),
            ).fetchone()
        )
    if not user or user["status"] != "active" or user["tenant_id"] != token_tenant_id:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="User inactive or not found")
    user["permissions"] = permissions_for_role(user["role"])
    return user


def require_permission(permission: str):
    def _checker(user: dict[str, Any] = Depends(get_current_user)) -> dict[str, Any]:
        if not has_permission(user["role"], permission):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Permission denied: requires '{permission}'",
            )
        return user
    return _checker


# ---------- Schemas ----------

class LoginRequest(BaseModel):
    email: str
    password: str


class GatewayEvaluateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    raw_request: str = Field(min_length=1, max_length=2000)
    city: str | None = "Amsterdam"
    food_preferences: list[str] = Field(default_factory=list)
    simulate_failure: str | None = None
    source_app: str = "privacyguard-console"


class PolicyCreateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    name: str = Field(min_length=2, max_length=120)
    description: str = Field(default="", max_length=1000)
    decision: str | None = Field(default=None, pattern="^(allow|redact|block|require_approval)$")
    action: str | None = Field(default=None, pattern="^(allow|redact|block|require_approval)$")
    priority: int = Field(default=50, ge=1, le=9999)
    stage: str = Field(default="all", pattern="^(all|input|output|tool|provider|approval)$")
    conditions: dict[str, Any] = Field(default_factory=dict)
    rules: list[dict[str, Any]] = Field(default_factory=list)

    @model_validator(mode="after")
    def _resolve_action(self) -> "PolicyCreateRequest":
        if self.decision and self.action and self.decision != self.action:
            raise ValueError("decision and action must match")
        resolved = self.action or self.decision or "block"
        self.decision = resolved
        self.action = resolved
        return self


class PolicyUpdateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    name: str | None = Field(default=None, min_length=2, max_length=120)
    description: str | None = Field(default=None, max_length=1000)
    decision: str | None = Field(default=None, pattern="^(allow|redact|block|require_approval)$")
    action: str | None = Field(default=None, pattern="^(allow|redact|block|require_approval)$")
    priority: int | None = Field(default=None, ge=1, le=9999)
    stage: str | None = Field(default=None, pattern="^(all|input|output|tool|provider|approval)$")
    conditions: dict[str, Any] | None = None
    rules: list[dict[str, Any]] | None = None
    expected_version: int | None = Field(default=None, ge=1)

    @model_validator(mode="after")
    def _resolve_action(self) -> "PolicyUpdateRequest":
        if self.decision and self.action and self.decision != self.action:
            raise ValueError("decision and action must match")
        if self.action is None:
            self.action = self.decision
        return self


class PolicyStatusUpdate(BaseModel):
    model_config = ConfigDict(extra="forbid")
    status: str = Field(pattern="^(draft|active|disabled|archived)$")
    expected_version: int | None = Field(default=None, ge=1)


class PolicySimulationRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    stage: str = Field(default="input", pattern="^(all|input|output|tool|provider|approval)$")
    categories: list[str] = Field(default_factory=list, max_length=50)
    classification: str = Field(default="PUBLIC", pattern="^(PUBLIC|INTERNAL|CONFIDENTIAL|RESTRICTED|SECRET)$")
    risk_level: str = Field(default="LOW", pattern="^(LOW|GUARDED|HIGH|CRITICAL)$")
    risk_score: int = Field(default=0, ge=0, le=100)
    tool_name: str | None = Field(default=None, max_length=80)
    tool_risk: str | None = Field(default=None, max_length=20)
    source_app: str | None = Field(default=None, max_length=80)
    approval_requested: bool = False
    detection_count: int = Field(default=0, ge=0, le=1000)
    injection_count: int = Field(default=0, ge=0, le=1000)


class ThreatUpdate(BaseModel):
    status: str = Field(pattern="^(open|investigating|resolved|dismissed)$")
    assigned_to: str | None = None


class AgentCreateRequest(BaseModel):
    name: str = Field(min_length=2, max_length=100)
    identity: str = Field(min_length=2, max_length=120)
    owner_team: str = Field(default="Platform AI")
    risk_tier: str = Field(default="medium", pattern="^(low|medium|high|critical)$")
    permitted_tools: list[str] = Field(default_factory=list)
    approval_required_tools: list[str] = Field(default_factory=list)


class UserCreateRequest(BaseModel):
    email: str
    full_name: str
    password: str = Field(min_length=8)
    role: str = Field(pattern="^(super_admin|tenant_admin|security_analyst|ai_operator|auditor|viewer)$")


class SettingsUpdateRequest(BaseModel):
    retention_days: int = Field(ge=7, le=3650)
    fail_closed_enabled: bool = True
    rate_limit_rpm: int = Field(ge=10, le=10000)
    data_residency: str = Field(min_length=2, max_length=40)


# ---------- Health & Auth ----------

@app.get("/api/health")
def health():
    return {"status": "healthy", "service": "privacyguard-ai-gateway", "mode": "hybrid_simulated", "timestamp": utc_now_iso()}


@app.get("/api/health/live")
def health_live():
    return liveness_check()


@app.get("/api/health/ready")
def health_ready():
    result = readiness_check(rate_limiter=_rate_limiter)
    if result["status"] != "ready":
        return JSONResponse(status_code=status.HTTP_503_SERVICE_UNAVAILABLE, content=result)
    return result


@app.post("/api/auth/login")
def login(body: LoginRequest):
    email_clean = body.email.strip()
    is_pg = resolve_database_config().backend == "postgresql"
    with get_conn() as conn:
        if is_pg:
            rows = conn.execute(
                "SELECT * FROM public.auth_lookup_user_by_email(?)",
                (email_clean,),
            ).fetchall()
        else:
            rows = conn.execute(
                """SELECT u.id, u.tenant_id, u.email, u.full_name, u.password_hash,
                          u.role, u.status, t.name AS tenant_name, t.slug AS tenant_slug,
                          t.status AS tenant_status
                   FROM users u JOIN tenants t ON t.id = u.tenant_id
                   WHERE lower(u.email) = lower(?)
                   LIMIT 2""",
                (email_clean,),
            ).fetchall()
    # Fail closed on missing or ambiguous case-insensitive email matches.
    if len(rows) != 1:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid email or password")
    user = row_to_dict(rows[0])
    if not user or not verify_password(body.password, user["password_hash"]):
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid email or password")
    if user["status"] != "active":
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Account is disabled")
    if user.get("tenant_status", "active") != "active":
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Tenant is inactive")
    now = utc_now_iso()
    # Bind verified tenant_id so last_login_at UPDATE and audit_logs INSERT satisfy forced RLS.
    with get_conn(tenant_id=user["tenant_id"]) as conn:
        conn.execute("UPDATE users SET last_login_at = ? WHERE id = ?", (now, user["id"]))
        log_audit(conn, user["tenant_id"], user["email"], user["role"], "auth.login", "user", user["id"])
    token = create_access_token({"sub": user["id"], "tenant_id": user["tenant_id"], "role": user["role"]})
    return {
        "access_token": token,
        "token_type": "bearer",
        "user": {
            "id": user["id"],
            "tenant_id": user["tenant_id"],
            "tenant_name": user["tenant_name"],
            "tenant_slug": user["tenant_slug"],
            "email": user["email"],
            "full_name": user["full_name"],
            "role": user["role"],
            "permissions": permissions_for_role(user["role"]),
        },
    }


@app.get("/api/auth/me")
def me(user: dict[str, Any] = Depends(get_current_user)):
    return {"user": user}


@app.post("/api/auth/logout")
def logout(
    authorization: str | None = Header(default=None),
    user: dict[str, Any] = Depends(get_current_user),
):
    token = (authorization or "").split(" ", 1)[1].strip()
    payload = decode_access_token(token)
    if not payload:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid or expired token")
    ttl = max(1, int(payload.get("exp", 0)) - int(time.time()))
    try:
        _revocation_store.revoke(token_revocation_id(payload, token), ttl)
    except Exception:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Session revocation service unavailable.",
        ) from None
    with get_conn(tenant_id=user["tenant_id"]) as conn:
        log_audit(conn, user["tenant_id"], user["email"], user["role"], "auth.logout", "user", user["id"])
    return {"ok": True, "revoked": True}


# ---------- Overview & Dashboard ----------

@app.get("/api/overview")
def get_overview(user: dict[str, Any] = Depends(require_permission("dashboard.read"))):
    tid = user["tenant_id"]
    with get_conn(tenant_id=tid) as conn:
        total = conn.execute("SELECT COUNT(*) c FROM ai_requests WHERE tenant_id = ?", (tid,)).fetchone()["c"]
        allowed = conn.execute("SELECT COUNT(*) c FROM ai_requests WHERE tenant_id = ? AND decision = 'allowed'", (tid,)).fetchone()["c"]
        blocked = conn.execute("SELECT COUNT(*) c FROM ai_requests WHERE tenant_id = ? AND decision = 'blocked'", (tid,)).fetchone()["c"]
        redacted = conn.execute("SELECT COUNT(*) c FROM ai_requests WHERE tenant_id = ? AND decision = 'redacted'", (tid,)).fetchone()["c"]
        approval_required = conn.execute("SELECT COUNT(*) c FROM ai_requests WHERE tenant_id = ? AND decision = 'require_approval'", (tid,)).fetchone()["c"]
        pii_count = conn.execute("SELECT COUNT(*) c FROM privacy_detections WHERE tenant_id = ?", (tid,)).fetchone()["c"]
        open_threats = conn.execute("SELECT COUNT(*) c FROM threats WHERE tenant_id = ? AND status IN ('open','investigating')", (tid,)).fetchone()["c"]
        blocked_tools = conn.execute("SELECT COALESCE(SUM(blocked_attempts), 0) s FROM agents WHERE tenant_id = ?", (tid,)).fetchone()["s"]
        recent_events = [
            {
                **dict(r),
                "privacy_reasons": json.loads(r["privacy_reasons_json"]),
                "security_tags": json.loads(r["security_tags_json"]),
            }
            for r in conn.execute(
                "SELECT * FROM ai_requests WHERE tenant_id = ? ORDER BY created_at DESC LIMIT 8", (tid,)
            ).fetchall()
        ]
        providers = [dict(r) for r in conn.execute("SELECT * FROM providers WHERE tenant_id = ?", (tid,)).fetchall()]
    return {
        "metrics": {
            "total_requests": total,
            "allowed_requests": allowed,
            "blocked_requests": blocked,
            "redacted_requests": redacted,
            "approval_required_requests": approval_required,
            "pii_detections": pii_count,
            "open_threats": open_threats,
            "unauthorized_tool_attempts": blocked_tools,
        },
        "gateway_health": {
            "status": "operational",
            "fail_closed": True,
            "mode": get_llm_config()["mode"],
            "active_providers": sum(1 for p in providers if p["status"] == "healthy"),
        },
        "recent_events": recent_events,
    }


# ---------- Live Gateway & Requests (wraps existing app/controller.py) ----------

@app.get("/api/requests")
def list_requests(
    decision: str | None = Query(default=None),
    limit: int = Query(default=50, ge=1, le=200),
    user: dict[str, Any] = Depends(require_permission("requests.read")),
):
    tid = user["tenant_id"]
    query = "SELECT * FROM ai_requests WHERE tenant_id = ?"
    params: list[Any] = [tid]
    if decision:
        query += " AND decision = ?"
        params.append(decision)
    query += " ORDER BY created_at DESC LIMIT ?"
    params.append(limit)
    with get_conn(tenant_id=tid) as conn:
        rows = conn.execute(query, params).fetchall()
    return {
        "items": [
            {
                **dict(r),
                "privacy_reasons": json.loads(r["privacy_reasons_json"]),
                "security_tags": json.loads(r["security_tags_json"]),
            }
            for r in rows
        ]
    }


ALLOWED_GATEWAY_ACTIONS = (
    SecurityAction.ALLOW,
    SecurityAction.REDACT,
    SecurityAction.ALLOW_WITH_REDACTION,
)


def _gateway_decision_label(ok: bool, action: SecurityAction) -> str:
    if not ok:
        if action == SecurityAction.REQUIRE_APPROVAL:
            return "require_approval"
        return "blocked"
    if action in (SecurityAction.ALLOW_WITH_REDACTION, SecurityAction.REDACT):
        return "redacted"
    return "allowed"


def _security_block_error_code(security: Any) -> str:
    if any(
        finding.classification.value == "SECRET"
        for finding in security.dlp_findings
    ):
        return "SECRET_LEAKAGE_BLOCKED"
    if security.injection_signals:
        return "PROMPT_INJECTION_BLOCKED"
    if security.decision.action == SecurityAction.REQUIRE_APPROVAL:
        return "APPROVAL_REQUIRED"
    return "SECURITY_POLICY_BLOCKED"


def _severity_for_classification(classification: Any) -> str:
    value = getattr(classification, "value", str(classification))
    return {
        "SECRET": "critical",
        "RESTRICTED": "high",
        "CONFIDENTIAL": "high",
        "INTERNAL": "medium",
        "PUBLIC": "low",
    }.get(value, "medium")


@app.post("/api/gateway/evaluate")
async def evaluate_gateway_request(
    body: GatewayEvaluateRequest,
    user: dict[str, Any] = Depends(require_permission("requests.inspect")),
):
    """Run a request through centralized security enforcement before any provider call."""
    tid = user["tenant_id"]
    started = time.perf_counter()
    cfg = get_llm_config()
    security_ctx = SecurityContext(
        tenant_id=tid,
        user_role=user["role"],
        user_id=user["id"],
        source_app=body.source_app,
    )

    # Security inspection happens before constructing or invoking any LLM provider.
    inspection_failed = False
    security = None
    try:
        security = security_orchestrator.inspect(
            body.raw_request,
            context=security_ctx,
        )
    except Exception:
        inspection_failed = True

    if not inspection_failed and security is not None and security.decision.action in ALLOWED_GATEWAY_ACTIONS:
        try:
            provider_allowed, provider_policy = security_orchestrator.check_provider_policy(
                security_ctx,
                categories=security.detection_categories,
                classification=security.inspection.classification,
                risk_level=security.decision.risk_level.value,
                risk_score=security.decision.risk_score,
                detection_count=len(security.dlp_findings),
                injection_count=len(security.injection_signals),
            )
            if not provider_allowed:
                security.allowed = False
                security.decision.action = SecurityAction.BLOCK
                security.policy_decision = provider_policy
                if provider_policy is not None:
                    security.decision.policy_id = provider_policy.policy_id or "default-deny"
                    security.decision.decision_id = provider_policy.decision_id
                    security.decision.reason = (
                        f"{security.decision.reason} {provider_policy.reason}".strip()
                    )
        except Exception:
            inspection_failed = True

    result = None
    result_ok = False
    error_code: str | None = None
    answer: str | None = SAFE_UNAVAILABLE_MESSAGE
    privacy_reasons: list[str] = []
    action = SecurityAction.BLOCK
    risk_level = "CRITICAL"
    risk_score = 100
    detection_categories: list[str] = ["SECURITY_INSPECTION_FAILURE"]
    redaction_count = 0
    output_decision: str | None = None
    output_redaction_count = 0
    minimized_query: str | None = None
    correlation_id = security_ctx.correlation_id
    policy_decision = security.policy_decision if security is not None else None
    policy_decision_id = policy_decision.decision_id if policy_decision else None
    policy_id = policy_decision.policy_id if policy_decision else None
    policy_version = policy_decision.policy_version if policy_decision else None
    policy_action = policy_decision.action.value if policy_decision else None

    if inspection_failed:
        error_code = "SECURITY_INSPECTION_FAILED"
        privacy_reasons = [
            "Security inspection failed; request blocked fail-closed."
        ]
    elif security is not None and security.decision.action not in ALLOWED_GATEWAY_ACTIONS:
        action = security.decision.action
        error_code = _security_block_error_code(security)
        answer = SAFE_UNAVAILABLE_MESSAGE
        privacy_reasons = security_orchestrator.safe_reasons(security)
        risk_level = security.decision.risk_level.value
        risk_score = security.decision.risk_score
        detection_categories = security.detection_categories
        redaction_count = security.redaction_count
        correlation_id = security.correlation_id
    else:
        assert security is not None
        action = security.decision.action
        risk_level = security.decision.risk_level.value
        risk_score = security.decision.risk_score
        detection_categories = security.detection_categories
        redaction_count = security.redaction_count
        correlation_id = security.correlation_id

        try:
            model = build_llm_provider()
        except LLMProviderError as exc:
            provider_runtime_state["connection_status"] = "error"
            provider_runtime_state["last_error"] = exc.error_code
            provider_runtime_state["failed_requests"] += 1
            provider_runtime_state["last_failure_at"] = utc_now_iso()
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                detail=f"LLM provider unavailable: {exc.error_code}",
            ) from exc

        context = UserContext(
            name="Alex Morgan",
            location=UserLocation(
                city=body.city or "Amsterdam",
                exact_address="123 Example Street",
                latitude=52.3676,
                longitude=4.9041,
            ),
            preferences=UserPreferences(
                food=body.food_preferences or ["vegetarian"]
            ),
        )
        search_client = SimulatedWebSearch(failure=body.simulate_failure)
        result = handle_request(
            body.raw_request,
            context,
            search_client,
            model,
            security_context=security_ctx,
            precomputed_security=security,
        )
        result_ok = result.ok
        error_code = result.error_code
        answer = result.answer
        privacy_reasons = list(result.privacy_reasons)
        output_decision = result.output_decision
        output_redaction_count = result.output_redaction_count
        minimized_query = result.minimized_query
        correlation_id = result.correlation_id or correlation_id
        if result.policy_decision_id:
            policy_decision_id = result.policy_decision_id
            policy_id = result.policy_id
            policy_version = result.policy_version
            policy_action = result.policy_action

        provider_runtime_state["total_requests"] += 1
        if result.ok:
            provider_runtime_state["successful_requests"] += 1
            provider_runtime_state["connection_status"] = "connected"
            provider_runtime_state["last_success_at"] = utc_now_iso()
            provider_runtime_state["last_latency_ms"] = max(
                1, int((time.perf_counter() - started) * 1000)
            )
            provider_runtime_state["last_error"] = None
        else:
            provider_runtime_state["connection_status"] = "connected"
            provider_runtime_state["last_error"] = result.error_code
            if result.error_code == "ANSWER_VALIDATION_FAILED":
                provider_runtime_state["failed_requests"] += 1
                provider_runtime_state["last_failure_at"] = utc_now_iso()

    latency_ms = max(1, int((time.perf_counter() - started) * 1000))
    decision_label = _gateway_decision_label(result_ok, action)

    preview_source = (
        security.sanitized_text if security is not None else body.raw_request
    )
    redacted_preview = _redact_preview(preview_source)
    tags = [decision_label]
    if redaction_count:
        tags.append("pii_detected")
    if security is not None and security.injection_signals:
        tags.append("prompt_injection")
    if inspection_failed:
        tags.append("fail_closed")
    if output_decision in ("BLOCK", "REDACT", "ALLOW_WITH_REDACTION"):
        tags.append("output_inspected")

    req_id = new_id("req")
    now = utc_now_iso()

    with get_conn(tenant_id=tid) as conn:
        conn.execute(
            """INSERT INTO ai_requests
            (id, tenant_id, actor_email, source_app, provider, model, agent_id, raw_query_redacted, minimized_query, decision, error_code, latency_ms, privacy_reasons_json, security_tags_json, simulated, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            (
                req_id,
                tid,
                user["email"],
                body.source_app,
                cfg["provider"],
                cfg["model"],
                None,
                redacted_preview,
                minimized_query,
                decision_label,
                error_code,
                latency_ms,
                json.dumps(privacy_reasons),
                json.dumps(tags),
                1 if cfg["mode"] == "simulated" else 0,
                now,
            ),
        )

        if security is not None:
            for finding in security.dlp_findings[:10]:
                conn.execute(
                    """INSERT INTO privacy_detections
                    (id, tenant_id, request_id, category, severity, action_taken, redacted_snippet, rule_name, created_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                    (
                        new_id("det"),
                        tid,
                        req_id,
                        finding.entity_type.lower(),
                        _severity_for_classification(finding.classification),
                        decision_label,
                        redacted_preview,
                        finding.rule_id,
                        now,
                    ),
                )
            for signal in security.injection_signals[:10]:
                conn.execute(
                    """INSERT INTO privacy_detections
                    (id, tenant_id, request_id, category, severity, action_taken, redacted_snippet, rule_name, created_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                    (
                        new_id("det"),
                        tid,
                        req_id,
                        signal.category.lower(),
                        signal.severity.lower(),
                        decision_label,
                        redacted_preview,
                        signal.evidence_rule,
                        now,
                    ),
                )
        elif inspection_failed:
            conn.execute(
                """INSERT INTO privacy_detections
                (id, tenant_id, request_id, category, severity, action_taken, redacted_snippet, rule_name, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                (
                    new_id("det"),
                    tid,
                    req_id,
                    "security_inspection_failure",
                    "critical",
                    decision_label,
                    "[REDACTED]",
                    "SECURITY_INSPECTION_FAILED",
                    now,
                ),
            )

        log_audit(
            conn,
            tid,
            user["email"],
            user["role"],
            "gateway.evaluate",
            "ai_request",
            req_id,
            decision_label,
            {
                "error_code": error_code,
                "policy_decision": action.value,
                "risk_level": risk_level,
                "risk_score": risk_score,
                "detection_categories": detection_categories,
                "redaction_count": redaction_count,
                "output_decision": output_decision,
                "output_redaction_count": output_redaction_count,
                "enforcement_outcome": decision_label,
                "provider": cfg["provider"],
                "model": cfg["model"],
                "mode": cfg["mode"],
                "policy_decision_id": policy_decision_id,
                "policy_id": policy_id,
                "policy_version": policy_version,
                "policy_action": policy_action,
                "correlation_id": correlation_id,
            },
        )

    event = {
        "type": "ai_request",
        "data": {
            "id": req_id,
            "decision": decision_label,
            "error_code": error_code,
            "latency_ms": latency_ms,
            "raw_query_redacted": redacted_preview,
            "security_tags": tags,
            "security_decision": action.value,
            "risk_level": risk_level,
            "risk_score": risk_score,
            "detection_categories": detection_categories,
            "redaction_count": redaction_count,
            "simulated": cfg["mode"] == "simulated",
            "created_at": now,
        },
    }
    await ws_manager.broadcast_tenant(tid, event)

    return {
        "request_id": req_id,
        "ok": result_ok,
        "decision": decision_label,
        "answer": answer,
        "error_code": error_code,
        "privacy_reasons": privacy_reasons,
        "latency_ms": latency_ms,
        "provider": cfg["provider"],
        "model": cfg["model"],
        "mode": cfg["mode"],
        "security_decision": action.value,
        "risk_level": risk_level,
        "risk_score": risk_score,
        "detection_categories": detection_categories,
        "redaction_count": redaction_count,
        "output_decision": output_decision,
        "output_redaction_count": output_redaction_count,
        "policy_decision_id": policy_decision_id,
        "policy_id": policy_id,
        "policy_version": policy_version,
        "policy_action": policy_action,
        "correlation_id": correlation_id,
    }


@app.get("/api/gateway/provider-status")
def get_provider_status(user: dict[str, Any] = Depends(require_permission("dashboard.read"))):
    del user
    cfg = get_llm_config()
    return {
        "configured_provider": cfg["provider"],
        "provider": cfg["provider"],
        "active_provider": cfg["provider"] if provider_runtime_state["connection_status"] == "connected" else None,
        "model": cfg["model"],
        "mode": cfg["mode"],
        "timeout_seconds": cfg["timeout_seconds"],
        "api_key_configured": cfg["api_key_configured"],
        "connection_status": (
            "connected"
            if cfg["provider"] == "mock" and provider_runtime_state["connection_status"] == "standby"
            else provider_runtime_state["connection_status"]
        ),
        "last_success_at": provider_runtime_state["last_success_at"],
        "last_failure_at": provider_runtime_state["last_failure_at"],
        "last_error": provider_runtime_state["last_error"],
        "last_latency_ms": provider_runtime_state["last_latency_ms"],
        "total_requests": provider_runtime_state["total_requests"],
        "successful_requests": provider_runtime_state["successful_requests"],
        "failed_requests": provider_runtime_state["failed_requests"],
        "total_tokens": provider_runtime_state["total_tokens"],
    }


@app.post("/api/gateway/provider-test")
def test_provider_connectivity(user: dict[str, Any] = Depends(require_permission("requests.inspect"))):
    """Controlled provider connectivity check that never exposes secrets."""
    del user
    cfg = get_llm_config()
    provider_runtime_state["total_requests"] += 1
    try:
        provider = build_llm_provider()
        resp = provider.complete([{"role": "user", "content": "Connectivity check: reply OK."}])
    except LLMProviderError as exc:
        provider_runtime_state["failed_requests"] += 1
        provider_runtime_state["last_failure_at"] = utc_now_iso()
        provider_runtime_state["connection_status"] = "error"
        provider_runtime_state["last_error"] = exc.error_code
        return {
            "ok": False,
            "provider": cfg["provider"],
            "model": cfg["model"],
            "mode": cfg["mode"],
            "error_code": exc.error_code,
        }

    provider_runtime_state["successful_requests"] += 1
    provider_runtime_state["connection_status"] = "connected"
    provider_runtime_state["last_success_at"] = utc_now_iso()
    provider_runtime_state["last_latency_ms"] = resp.latency_ms
    provider_runtime_state["last_error"] = None
    provider_runtime_state["total_tokens"] += int(resp.total_tokens or 0)
    return {
        "ok": True,
        "provider": resp.provider,
        "model": resp.model,
        "mode": resp.mode,
        "latency_ms": resp.latency_ms,
        "total_tokens": resp.total_tokens,
    }


@app.get("/api/gateway/providers")
def list_providers(user: dict[str, Any] = Depends(require_permission("dashboard.read"))):
    with get_conn(tenant_id=user["tenant_id"]) as conn:
        rows = conn.execute("SELECT * FROM providers WHERE tenant_id = ? ORDER BY name", (user["tenant_id"],)).fetchall()
    return {"items": [dict(r) for r in rows]}


# ---------- Privacy Centre ----------

@app.get("/api/privacy/detections")
def list_detections(user: dict[str, Any] = Depends(require_permission("requests.read"))):
    with get_conn(tenant_id=user["tenant_id"]) as conn:
        rows = conn.execute(
            "SELECT * FROM privacy_detections WHERE tenant_id = ? ORDER BY created_at DESC LIMIT 100",
            (user["tenant_id"],),
        ).fetchall()
    return {"items": [dict(r) for r in rows]}


# ---------- Threats ----------

@app.get("/api/threats")
def list_threats(user: dict[str, Any] = Depends(require_permission("threats.investigate"))):
    with get_conn(tenant_id=user["tenant_id"]) as conn:
        rows = conn.execute(
            "SELECT * FROM threats WHERE tenant_id = ? ORDER BY created_at DESC",
            (user["tenant_id"],),
        ).fetchall()
    return {
        "items": [{**dict(r), "indicators": json.loads(r["indicators_json"])} for r in rows]
    }


@app.patch("/api/threats/{threat_id}")
def update_threat(
    threat_id: str,
    body: ThreatUpdate,
    user: dict[str, Any] = Depends(require_permission("threats.investigate")),
):
    tid = user["tenant_id"]
    with get_conn(tenant_id=tid) as conn:
        cur = conn.execute(
            "UPDATE threats SET status = ?, assigned_to = COALESCE(?, assigned_to) WHERE id = ? AND tenant_id = ?",
            (body.status, body.assigned_to, threat_id, tid),
        )
        if cur.rowcount == 0:
            raise HTTPException(status_code=404, detail="Threat not found")
        log_audit(conn, tid, user["email"], user["role"], "threat.update", "threat", threat_id, "success", {"status": body.status})
    return {"ok": True, "id": threat_id, "status": body.status}


# ---------- Agent Firewall ----------

@app.get("/api/agents")
def list_agents(user: dict[str, Any] = Depends(require_permission("agents.read"))):
    with get_conn(tenant_id=user["tenant_id"]) as conn:
        rows = conn.execute("SELECT * FROM agents WHERE tenant_id = ? ORDER BY name", (user["tenant_id"],)).fetchall()
    return {
        "items": [
            {
                **dict(r),
                "permitted_tools": json.loads(r["permitted_tools_json"]),
                "approval_required_tools": json.loads(r["approval_required_tools_json"]),
            }
            for r in rows
        ]
    }


@app.post("/api/agents", status_code=201)
def create_agent(body: AgentCreateRequest, user: dict[str, Any] = Depends(require_permission("agents.configure"))):
    tid = user["tenant_id"]
    agent_id = new_id("agt")
    now = utc_now_iso()
    with get_conn(tenant_id=tid) as conn:
        conn.execute(
            """INSERT INTO agents
            (id, tenant_id, name, identity, owner_team, status, risk_tier, permitted_tools_json, approval_required_tools_json, blocked_attempts, last_active_at, created_at)
            VALUES (?, ?, ?, ?, ?, 'active', ?, ?, ?, 0, ?, ?)""",
            (
                agent_id,
                tid,
                body.name,
                body.identity,
                body.owner_team,
                body.risk_tier,
                json.dumps(body.permitted_tools),
                json.dumps(body.approval_required_tools),
                now,
                now,
            ),
        )
        log_audit(conn, tid, user["email"], user["role"], "agent.create", "agent", agent_id)
    return {"id": agent_id, "name": body.name}


# ---------- Policies ----------

from app.security.policy import repository as policy_repository
from app.security.policy.exceptions import (
    PolicyNotFoundError,
    PolicyStateConflict,
    PolicyValidationError,
)
from app.security.policy.schemas import EvaluationSubject, PolicyStage


def _raise_policy_http(exc: Exception) -> None:
    if isinstance(exc, PolicyNotFoundError):
        raise HTTPException(status_code=404, detail="Policy not found") from exc
    if isinstance(exc, PolicyStateConflict):
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    if isinstance(exc, PolicyValidationError):
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    raise exc


@app.get("/api/policies")
def list_policies(user: dict[str, Any] = Depends(require_permission("policies.read"))):
    policies = policy_repository.list_policies(user["tenant_id"])
    return {"items": [policy_repository.policy_to_api(p) for p in policies]}


@app.post("/api/policies/simulate")
def simulate_policy(
    body: PolicySimulationRequest,
    user: dict[str, Any] = Depends(require_permission("policies.read")),
):
    subject = EvaluationSubject(
        tenant_id=user["tenant_id"],
        stage=PolicyStage(body.stage),
        categories=body.categories,
        classification=body.classification,
        risk_level=body.risk_level,
        risk_score=body.risk_score,
        tool_name=body.tool_name,
        tool_risk=body.tool_risk,
        source_app=body.source_app,
        approval_requested=body.approval_requested,
        detection_count=body.detection_count,
        injection_count=body.injection_count,
    )
    decision = policy_repository.evaluate_policies(subject, persist=False)
    return {
        "tenant_id": user["tenant_id"],
        "simulation": True,
        "decision": decision.model_dump(mode="json"),
    }


@app.get("/api/policies/{policy_id}")
def get_policy(
    policy_id: str,
    user: dict[str, Any] = Depends(require_permission("policies.read")),
):
    try:
        policy = policy_repository.get_policy(user["tenant_id"], policy_id)
    except Exception as exc:
        _raise_policy_http(exc)
    return {"item": policy_repository.policy_to_api(policy)}


@app.get("/api/policies/{policy_id}/versions")
def get_policy_versions(
    policy_id: str,
    user: dict[str, Any] = Depends(require_permission("policies.read")),
):
    try:
        items = policy_repository.list_policy_versions(user["tenant_id"], policy_id)
    except Exception as exc:
        _raise_policy_http(exc)
    return {"items": items}


@app.post("/api/policies", status_code=201)
def create_policy(
    body: PolicyCreateRequest,
    user: dict[str, Any] = Depends(require_permission("policies.create")),
):
    try:
        policy = policy_repository.create_policy(
            user["tenant_id"],
            name=body.name,
            description=body.description,
            action=body.action or "block",
            priority=body.priority,
            stage=body.stage,
            conditions=body.conditions,
            rules=body.rules,
            actor=user["email"],
            actor_role=user["role"],
        )
    except Exception as exc:
        _raise_policy_http(exc)
    return {
        "id": policy.id,
        "name": policy.name,
        "status": policy.status.value,
        "version": policy.version,
        "item": policy_repository.policy_to_api(policy),
    }


@app.patch("/api/policies/{policy_id}")
def update_policy(
    policy_id: str,
    body: PolicyUpdateRequest,
    user: dict[str, Any] = Depends(require_permission("policies.update")),
):
    updates = {
        key: value
        for key, value in body.model_dump(exclude_unset=True).items()
        if value is not None and key != "expected_version"
    }
    expected_version = body.expected_version
    if body.action and "action" not in updates:
        updates["action"] = body.action
    updates.pop("decision", None)
    if "action" in updates and updates["action"] is None:
        updates.pop("action")
    try:
        policy = policy_repository.update_policy(
            user["tenant_id"],
            policy_id,
            updates=updates,
            actor=user["email"],
            actor_role=user["role"],
            expected_version=expected_version,
        )
    except Exception as exc:
        _raise_policy_http(exc)
    return {
        "ok": True,
        "id": policy.id,
        "version": policy.version,
        "item": policy_repository.policy_to_api(policy),
    }


@app.patch("/api/policies/{policy_id}/status")
def update_policy_status(
    policy_id: str,
    body: PolicyStatusUpdate,
    user: dict[str, Any] = Depends(require_permission("policies.activate")),
):
    try:
        policy = policy_repository.set_policy_status(
            user["tenant_id"],
            policy_id,
            body.status,
            actor=user["email"],
            actor_role=user["role"],
            expected_version=body.expected_version,
        )
    except Exception as exc:
        _raise_policy_http(exc)
    return {
        "ok": True,
        "id": policy_id,
        "status": policy.status.value,
        "version": policy.version,
        "item": policy_repository.policy_to_api(policy),
    }


@app.delete("/api/policies/{policy_id}")
def delete_policy(
    policy_id: str,
    user: dict[str, Any] = Depends(require_permission("policies.update")),
):
    try:
        policy = policy_repository.archive_policy(
            user["tenant_id"],
            policy_id,
            actor=user["email"],
            actor_role=user["role"],
        )
    except Exception as exc:
        _raise_policy_http(exc)
    return {"ok": True, "id": policy_id, "status": policy.status.value}


@app.get("/api/policy-decisions")
def list_policy_decisions(
    limit: int = Query(default=100, ge=1, le=500),
    stage: str | None = Query(default=None),
    user: dict[str, Any] = Depends(require_permission("policies.read")),
):
    return {
        "items": policy_repository.list_decisions(
            user["tenant_id"], limit=limit, stage=stage
        )
    }


# ---------- Audit Logs ----------

@app.get("/api/audit-logs")
def list_audit_logs(
    limit: int = Query(default=100, ge=1, le=500),
    user: dict[str, Any] = Depends(require_permission("audit.read")),
):
    with get_conn(tenant_id=user["tenant_id"]) as conn:
        rows = conn.execute(
            "SELECT * FROM audit_logs WHERE tenant_id = ? ORDER BY created_at DESC LIMIT ?",
            (user["tenant_id"], limit),
        ).fetchall()
    return {"items": [{**dict(r), "details": json.loads(r["details_json"])} for r in rows]}


# ---------- Users & RBAC ----------

@app.get("/api/users")
def list_users(user: dict[str, Any] = Depends(require_permission("users.manage"))):
    with get_conn(tenant_id=user["tenant_id"]) as conn:
        rows = conn.execute(
            "SELECT id, tenant_id, email, full_name, role, status, last_login_at, created_at FROM users WHERE tenant_id = ? ORDER BY created_at DESC",
            (user["tenant_id"],),
        ).fetchall()
    return {"items": [dict(r) for r in rows]}


@app.post("/api/users", status_code=201)
def create_user(body: UserCreateRequest, user: dict[str, Any] = Depends(require_permission("users.manage"))):
    tid = user["tenant_id"]
    uid = new_id("usr")
    now = utc_now_iso()
    with get_conn(tenant_id=tid) as conn:
        existing = conn.execute("SELECT id FROM users WHERE lower(email) = lower(?)", (body.email,)).fetchone()
        if existing:
            raise HTTPException(status_code=409, detail="Email already exists")
        conn.execute(
            """INSERT INTO users (id, tenant_id, email, full_name, password_hash, role, status, created_at)
               VALUES (?, ?, ?, ?, ?, ?, 'active', ?)""",
            (uid, tid, body.email.strip(), body.full_name.strip(), hash_password(body.password), body.role, now),
        )
        log_audit(conn, tid, user["email"], user["role"], "user.create", "user", uid, "success", {"role": body.role})
    return {"id": uid, "email": body.email, "role": body.role}


# ---------- Settings ----------

@app.get("/api/settings")
def get_settings(user: dict[str, Any] = Depends(require_permission("dashboard.read"))):
    with get_conn(tenant_id=user["tenant_id"]) as conn:
        row = row_to_dict(conn.execute("SELECT * FROM tenant_settings WHERE tenant_id = ?", (user["tenant_id"],)).fetchone())
    return {"settings": row}


@app.put("/api/settings")
def update_settings(body: SettingsUpdateRequest, user: dict[str, Any] = Depends(require_permission("tenant.manage"))):
    tid = user["tenant_id"]
    with get_conn(tenant_id=tid) as conn:
        conn.execute(
            """UPDATE tenant_settings
               SET retention_days = ?, fail_closed_enabled = ?, rate_limit_rpm = ?, data_residency = ?, updated_at = ?
               WHERE tenant_id = ?""",
            (body.retention_days, 1 if body.fail_closed_enabled else 0, body.rate_limit_rpm, body.data_residency, utc_now_iso(), tid),
        )
        log_audit(conn, tid, user["email"], user["role"], "settings.update", "tenant", tid)
    return {"ok": True}


# ---------- Customer Support Agent & Approvals (Phase 8) ----------

from app.support_agent import (
    ApprovalExecutionError,
    ApprovalExpiredError,
    ApprovalStateConflict,
    TOOL_RISK_LEVELS,
    _update_idempotency_record,
    execute_approved_refund,
    execute_approved_tool,
    expire_stale_approvals,
    mark_approval_terminal,
    run_support_agent_turn,
)


class SupportChatRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    message: str = Field(min_length=1, max_length=2000)
    idempotency_key: str | None = Field(
        default=None, min_length=1, max_length=128, pattern=r"^[A-Za-z0-9_.:-]+$"
    )


class ApprovalDecisionRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    decision: str = Field(pattern="^(approve|reject)$")
    note: str = Field(default="", max_length=300)


@app.post("/api/support-agent/sessions", status_code=201)
def create_agent_session(user: dict[str, Any] = Depends(require_permission("requests.read"))):
    tid = user["tenant_id"]
    cfg = get_llm_config()
    sid = new_id("sess")
    now = utc_now_iso()
    with get_conn(tenant_id=tid) as conn:
        conn.execute(
            """INSERT INTO agent_sessions
            (id, tenant_id, user_email, provider, model, mode, status, created_at, updated_at)
            VALUES (?, ?, ?, ?, ?, ?, 'active', ?, ?)""",
            (sid, tid, user["email"], cfg["provider"], cfg["model"], cfg["mode"], now, now),
        )
        log_audit(conn, tid, user["email"], user["role"], "agent_session.create", "agent_session", sid)
    return {"id": sid, "provider": cfg["provider"], "model": cfg["model"], "mode": cfg["mode"], "created_at": now}


@app.get("/api/support-agent/sessions")
def list_agent_sessions(user: dict[str, Any] = Depends(require_permission("requests.read"))):
    with get_conn(tenant_id=user["tenant_id"]) as conn:
        rows = conn.execute(
            "SELECT * FROM agent_sessions WHERE tenant_id = ? ORDER BY updated_at DESC LIMIT 50",
            (user["tenant_id"],),
        ).fetchall()
    return {"items": [dict(r) for r in rows]}


@app.get("/api/support-agent/sessions/{session_id}/messages")
def list_session_messages(session_id: str, user: dict[str, Any] = Depends(require_permission("requests.read"))):
    with get_conn(tenant_id=user["tenant_id"]) as conn:
        sess = conn.execute(
            "SELECT id FROM agent_sessions WHERE id = ? AND tenant_id = ?",
            (session_id, user["tenant_id"]),
        ).fetchone()
        if not sess:
            raise HTTPException(status_code=404, detail="Session not found")
        rows = conn.execute(
            "SELECT * FROM agent_messages WHERE session_id = ? AND tenant_id = ? ORDER BY created_at ASC",
            (session_id, user["tenant_id"]),
        ).fetchall()
    return {"items": [{**dict(r), "security_reasons": json.loads(r["security_reasons_json"])} for r in rows]}


@app.post("/api/support-agent/sessions/{session_id}/chat")
async def support_agent_chat(
    session_id: str,
    body: SupportChatRequest,
    user: dict[str, Any] = Depends(require_permission("requests.read")),
    idempotency_key_header: str | None = Header(default=None, alias="Idempotency-Key"),
):
    tid = user["tenant_id"]
    if idempotency_key_header is not None and not re.fullmatch(
        r"[A-Za-z0-9_.:-]{1,128}", idempotency_key_header
    ):
        raise HTTPException(status_code=422, detail="Invalid Idempotency-Key header")
    if (
        body.idempotency_key
        and idempotency_key_header
        and body.idempotency_key != idempotency_key_header
    ):
        raise HTTPException(
            status_code=409, detail="Conflicting idempotency keys supplied"
        )
    effective_idempotency_key = body.idempotency_key or idempotency_key_header
    with get_conn(tenant_id=tid) as conn:
        sess = conn.execute(
            "SELECT id FROM agent_sessions WHERE id = ? AND tenant_id = ?",
            (session_id, tid),
        ).fetchone()
    if not sess:
        raise HTTPException(status_code=404, detail="Session not found")

    try:
        provider = build_llm_provider()
    except LLMProviderError as exc:
        provider_runtime_state["connection_status"] = "error"
        provider_runtime_state["last_error"] = exc.error_code
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail=f"LLM provider unavailable: {exc.error_code}",
        ) from exc

    try:
        result = run_support_agent_turn(
            session_id=session_id,
            tenant_id=tid,
            actor_email=user["email"],
            actor_role=user["role"],
            user_permissions=set(user["permissions"]),
            user_message=body.message,
            provider=provider,
            idempotency_key=effective_idempotency_key,
        )
    except LLMProviderError as exc:
        provider_runtime_state["connection_status"] = "error"
        provider_runtime_state["last_error"] = exc.error_code
        raise HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY,
            detail=f"Provider execution failed: {exc.error_code}",
        ) from exc

    provider_runtime_state["connection_status"] = "connected"
    provider_runtime_state["last_success_at"] = utc_now_iso()
    provider_runtime_state["last_latency_ms"] = result.get("latency_ms")
    provider_runtime_state["last_error"] = None

    await ws_manager.broadcast_tenant(tid, {"type": "support_agent_turn", "data": result})
    return result


@app.get("/api/support-agent/orders")
def list_sandbox_orders(user: dict[str, Any] = Depends(require_permission("requests.read"))):
    with get_conn(tenant_id=user["tenant_id"]) as conn:
        rows = conn.execute(
            """SELECT o.*, c.external_ref AS customer_ref, c.full_name AS customer_name, c.email_masked
               FROM orders o JOIN customers c ON c.id = o.customer_id
               WHERE o.tenant_id = ? ORDER BY o.created_at DESC""",
            (user["tenant_id"],),
        ).fetchall()
    return {"items": [{**dict(r), "refund_eligible": bool(r["refund_eligible"]), "sandbox": True} for r in rows]}


@app.get("/api/support-agent/tool-calls")
def list_tool_calls(user: dict[str, Any] = Depends(require_permission("requests.read"))):
    with get_conn(tenant_id=user["tenant_id"]) as conn:
        rows = conn.execute(
            "SELECT * FROM tool_calls WHERE tenant_id = ? ORDER BY created_at DESC LIMIT 100",
            (user["tenant_id"],),
        ).fetchall()
    return {
        "items": [
            {
                **dict(r),
                "arguments": json.loads(r["arguments_json"]),
                "result": json.loads(r["result_json"]) if r["result_json"] else None,
            }
            for r in rows
        ],
        "risk_levels": TOOL_RISK_LEVELS,
    }


@app.get("/api/approvals")
def list_approvals(user: dict[str, Any] = Depends(require_permission("requests.read"))):
    expire_stale_approvals(
        user["tenant_id"],
        actor_email=user["email"],
        actor_role=user["role"],
    )
    with get_conn(tenant_id=user["tenant_id"]) as conn:
        rows = conn.execute(
            "SELECT * FROM approval_requests WHERE tenant_id = ? ORDER BY created_at DESC LIMIT 100",
            (user["tenant_id"],),
        ).fetchall()
    return {
        "items": [
            {
                **dict(r),
                "arguments": json.loads(r["arguments_json"]),
                "execution_result": json.loads(r["execution_result_json"]) if r["execution_result_json"] else None,
            }
            for r in rows
        ]
    }


@app.post("/api/approvals/{approval_id}/decision")
def decide_approval(
    approval_id: str,
    body: ApprovalDecisionRequest,
    user: dict[str, Any] = Depends(require_permission("tools.approve")),
):
    tid = user["tenant_id"]
    apr: dict[str, Any] | None = None
    expired = False
    current_status: str | None = None
    approved_now = False
    rejected_now = False
    now = utc_now_iso()
    with get_conn(tenant_id=tid) as conn:
        conn.execute("BEGIN IMMEDIATE")
        apr = row_to_dict(
            conn.execute(
                "SELECT * FROM approval_requests WHERE id = ? AND tenant_id = ?",
                (approval_id, tid),
            ).fetchone()
        )
        if not apr:
            raise HTTPException(status_code=404, detail="Approval request not found")
        current_status = apr["status"]
        if apr["status"] == "pending" and apr["expires_at"] <= now:
            cur = conn.execute(
                """UPDATE approval_requests SET status = 'expired', updated_at = ?
                   WHERE id = ? AND tenant_id = ? AND status = 'pending'
                     AND expires_at <= ?""",
                (now, approval_id, tid, now),
            )
            if cur.rowcount == 1:
                expired = True
                _update_idempotency_record(conn, approval_id, tid, "expired")
                log_audit(
                    conn,
                    tid,
                    user["email"],
                    user["role"],
                    "approval.expired",
                    "approval",
                    approval_id,
                    "expired",
                    {"reason": "APPROVAL_TTL_ELAPSED"},
                )
        elif apr["status"] != "pending":
            pass
        elif apr["requested_by"].lower() == user["email"].lower():
            raise HTTPException(
                status_code=403,
                detail="Self-approval of high-risk actions is prohibited",
            )
        elif body.decision == "reject":
            cur = conn.execute(
                """UPDATE approval_requests
                   SET status = 'rejected', decision_by = ?, decision_note = ?, updated_at = ?
                   WHERE id = ? AND tenant_id = ? AND status = 'pending'""",
                (user["email"], body.note, now, approval_id, tid),
            )
            if cur.rowcount != 1:
                current_status = "conflict"
            else:
                rejected_now = True
                _update_idempotency_record(conn, approval_id, tid, "rejected")
                log_audit(
                    conn,
                    tid,
                    user["email"],
                    user["role"],
                    "approval.reject",
                    "approval",
                    approval_id,
                    "rejected",
                    {"note_present": bool(body.note)},
                )
        else:
            cur = conn.execute(
                """UPDATE approval_requests
                   SET status = 'approved', decision_by = ?, decision_note = ?, updated_at = ?
                   WHERE id = ? AND tenant_id = ? AND status = 'pending'
                     AND expires_at > ?
                     AND lower(requested_by) <> lower(?)""",
                (user["email"], body.note, now, approval_id, tid, now, user["email"]),
            )
            if cur.rowcount != 1:
                current_status = "conflict"
            else:
                approved_now = True
                _update_idempotency_record(conn, approval_id, tid, "approved", {})
                log_audit(
                    conn,
                    tid,
                    user["email"],
                    user["role"],
                    "approval.approve",
                    "approval",
                    approval_id,
                    "approved",
                    {"note_present": bool(body.note)},
                )

    if expired:
        raise HTTPException(status_code=409, detail="Approval request has expired")
    if current_status not in ("pending", "approved", "conflict"):
        raise HTTPException(
            status_code=409, detail=f"Approval is already '{apr['status']}'"
        )
    if current_status == "conflict" or (not rejected_now and not approved_now):
        raise HTTPException(
            status_code=409, detail="Approval state changed concurrently"
        )
    if rejected_now:
        return {"id": approval_id, "status": "rejected", "execution_result": None}
    assert apr is not None

    with get_conn(tenant_id=tid) as conn:
        log_audit(
            conn,
            tid,
            user["email"],
            user["role"],
            "approval.execution.started",
            "approval",
            approval_id,
            "started",
            {"tool_name": apr["tool_name"], "decision_by": user["email"]},
        )

    args_dict = json.loads(apr["arguments_json"])
    try:
        exec_output = execute_approved_tool(
            apr["tool_name"],
            args_dict,
            tid,
            approval_id,
            actor_email=user["email"],
            actor_role=user["role"],
        )
        final_status = "executed"
    except ApprovalExpiredError as exc:
        mark_approval_terminal(
            tid,
            approval_id,
            "expired",
            ("approved",),
            actor_email=user["email"],
            actor_role=user["role"],
            note=str(exc),
        )
        raise HTTPException(status_code=409, detail="Approval request has expired") from exc
    except ApprovalStateConflict as exc:
        marked = mark_approval_terminal(
            tid,
            approval_id,
            "failed",
            ("approved",),
            actor_email=user["email"],
            actor_role=user["role"],
            note=str(exc),
            result={"error": str(exc), "error_code": exc.code},
        )
        if not marked:
            with get_conn(tenant_id=tid) as conn:
                latest = row_to_dict(
                    conn.execute(
                        "SELECT status FROM approval_requests WHERE id = ? AND tenant_id = ?",
                        (approval_id, tid),
                    ).fetchone()
                )
            raise HTTPException(
                status_code=409,
                detail=f"Approval is already '{latest['status'] if latest else 'unknown'}'",
            ) from exc
        exec_output = {"error": str(exc), "error_code": exc.code}
        final_status = "failed"
    except Exception as exc:
        error_code = getattr(exc, "code", "APPROVAL_EXECUTION_FAILED")
        error_message = str(exc) or "Approval execution failed."
        mark_approval_terminal(
            tid,
            approval_id,
            "failed",
            ("approved",),
            actor_email=user["email"],
            actor_role=user["role"],
            note=error_message,
            result={"error": error_message, "error_code": error_code},
        )
        exec_output = {"error": error_message, "error_code": error_code}
        final_status = "failed"

    return {
        "id": approval_id,
        "status": final_status,
        "execution_result": exec_output,
        "executed": final_status == "executed",
    }


# ---------- Phase 10 Security Engine APIs ----------

from app.security.evaluation.runner import run_evaluation


class SecurityInspectRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    text: str = Field(min_length=1, max_length=16000)
    tool_risk: str | None = Field(default=None, pattern="^(LOW|MEDIUM|HIGH|CRITICAL|low|medium|high|critical)$")
    stage: str = Field(default="input", pattern="^(all|input|output|tool|provider|approval)$")
    tool_name: str | None = Field(default=None, max_length=80)
    approval_requested: bool = False


@app.post("/api/security/inspect")
def security_inspect(
    body: SecurityInspectRequest,
    user: dict[str, Any] = Depends(require_permission("requests.inspect")),
):
    security_ctx = SecurityContext(
        tenant_id=user["tenant_id"],
        user_role=user["role"],
        user_id=user["id"],
        source_app="security-inspect-api",
    )
    try:
        orchestrated = security_orchestrator.inspect(
            body.text,
            context=security_ctx,
            tool_risk=body.tool_risk,
            stage=PolicyStage(body.stage),
            tool_name=body.tool_name,
            approval_requested=body.approval_requested,
        )
    except Exception:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Security inspection failed closed.",
        ) from None

    result = orchestrated.inspection
    policy_decision = orchestrated.policy_decision
    policy_metadata = {
        "policy_decision_id": policy_decision.decision_id if policy_decision else None,
        "policy_id": policy_decision.policy_id if policy_decision else None,
        "policy_version": policy_decision.policy_version if policy_decision else None,
        "policy_action": policy_decision.action.value if policy_decision else None,
        "policy_default_applied": policy_decision.default_applied if policy_decision else None,
    }
    with get_conn(tenant_id=user["tenant_id"]) as conn:
        log_audit(
            conn,
            user["tenant_id"],
            user["email"],
            user["role"],
            f"security.{result.decision.value.lower()}",
            "security_inspection",
            None,
            orchestrated.action.value.lower(),
            {
                "risk_score": result.risk.risk_score,
                "risk_level": result.risk.risk_level.value,
                "classification": result.classification.value,
                "detection_categories": orchestrated.detection_categories,
                "redaction_count": orchestrated.redaction_count,
                "correlation_id": orchestrated.correlation_id,
                "stage": body.stage,
                **policy_metadata,
            },
        )
    return {
        **result.model_dump(mode="json"),
        "decision": orchestrated.action.value,
        "correlation_id": orchestrated.correlation_id,
        "detection_categories": orchestrated.detection_categories,
        "redaction_count": orchestrated.redaction_count,
        "policy_decision": policy_decision.to_dict() if policy_decision else None,
        **policy_metadata,
    }


@app.post("/api/security/evaluation/run")
def security_evaluation_run(user: dict[str, Any] = Depends(require_permission("threats.investigate"))):
    report = run_evaluation()
    with get_conn(tenant_id=user["tenant_id"]) as conn:
        log_audit(
            conn,
            user["tenant_id"],
            user["email"],
            user["role"],
            "security.evaluation_run",
            "evaluation",
            None,
            "completed",
            {
                "dataset_size": report["dataset_size"],
                "attack_detection_rate": report["attack_detection_rate"],
                "pii_detection_recall": report["pii_detection_recall"],
                "false_positive_rate": report["false_positive_rate"],
                "provider_boundary_leakage_count": report["provider_boundary_leakage_count"],
                "policy_scenarios_total": report["policy_scenarios_total"],
                "policy_scenarios_passed": report["policy_scenarios_passed"],
                "policy_accuracy_percent": report["policy_accuracy_percent"],
            },
        )
    return report


# ---------- WebSocket Live Events ----------

@app.websocket("/ws/events")
async def ws_events(websocket: WebSocket, token: str = Query(default="")):
    payload = decode_access_token(token)
    token_tenant_id = payload.get("tenant_id") if payload else None
    if not payload or not payload.get("sub") or not isinstance(token_tenant_id, str) or not token_tenant_id.strip():
        await websocket.close(code=1008)
        return
    try:
        if _revocation_store.is_revoked(token_revocation_id(payload, token)):
            await websocket.close(code=1008)
            return
    except Exception:
        await websocket.close(code=1008)
        return
    token_tenant_id = token_tenant_id.strip()
    with get_conn(tenant_id=token_tenant_id) as conn:
        user = row_to_dict(
            conn.execute(
                "SELECT id, tenant_id, status FROM users WHERE id = ?",
                (payload.get("sub"),),
            ).fetchone()
        )
    if not user or user["status"] != "active" or str(user["tenant_id"]) != token_tenant_id:
        await websocket.close(code=1008)
        return
    tenant_id = str(user["tenant_id"])
    await ws_manager.connect(websocket, tenant_id)
    try:
        while True:
            await asyncio.sleep(25)
            await websocket.send_json({"type": "heartbeat", "timestamp": utc_now_iso()})
    except WebSocketDisconnect:
        ws_manager.disconnect(websocket)
    except Exception:
        ws_manager.disconnect(websocket)
