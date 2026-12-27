"""Operational health and readiness checks (never exposes secrets or stack traces)."""

from __future__ import annotations

from typing import Any

from app.llm_provider import get_llm_config
from backend.config import ENVIRONMENT
from backend.database import resolve_database_config
from backend.db import get_conn, utc_now_iso


def liveness_check() -> dict[str, Any]:
    return {
        "status": "alive",
        "service": "privacyguard-ai-gateway",
        "environment": ENVIRONMENT,
        "timestamp": utc_now_iso(),
    }


def database_health() -> dict[str, Any]:
    engine_name = "unknown"
    try:
        engine_name = resolve_database_config().backend
        with get_conn() as conn:
            conn.execute("SELECT 1").fetchone()
        return {"status": "healthy", "engine": engine_name}
    except Exception:
        return {"status": "unhealthy", "engine": engine_name}


def rate_limiter_health(limiter: Any | None = None) -> dict[str, Any]:
    if limiter is None:
        return {"status": "unknown", "backend": "unknown", "fail_closed": False}
    backend_name = str(getattr(limiter, "backend_name", "unknown"))
    fail_closed = backend_name == "redis"
    try:
        ok = bool(limiter.ping())
        return {
            "status": "healthy" if ok else "unhealthy",
            "backend": backend_name,
            "fail_closed": fail_closed,
        }
    except Exception:
        return {
            "status": "unhealthy",
            "backend": backend_name,
            "fail_closed": fail_closed,
        }


def readiness_check(rate_limiter: Any | None = None) -> dict[str, Any]:
    db = database_health()
    provider = get_llm_config()
    rl = rate_limiter_health(rate_limiter)
    ready = db["status"] == "healthy" and (rate_limiter is None or rl["status"] == "healthy")
    return {
        "status": "ready" if ready else "not_ready",
        "service": "privacyguard-ai-gateway",
        "environment": ENVIRONMENT,
        "database": db,
        "rate_limiter": rl,
        "provider": {
            "name": provider["provider"],
            "mode": provider["mode"],
            "api_key_configured": provider["api_key_configured"],
        },
        "timestamp": utc_now_iso(),
    }
