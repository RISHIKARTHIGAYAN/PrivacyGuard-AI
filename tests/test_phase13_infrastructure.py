"""Phase 13 — Infrastructure tests (health, rate limiting, config, deployment files)."""

from pathlib import Path

from backend.config import resolve_secret_key
from backend.db import init_db
from backend.health import database_health, liveness_check, readiness_check
from backend.rate_limit import InMemoryRateLimiter, build_rate_limiter_status


def test_health_and_readiness_do_not_expose_secrets():
    init_db()
    live = liveness_check()
    assert live["status"] == "alive"
    db = database_health()
    assert db["status"] == "healthy"
    ready = readiness_check()
    assert ready["status"] == "ready"
    assert "api_key" not in str(ready["provider"]).replace("api_key_configured", "")


def test_in_memory_rate_limiter_enforces_burst_and_retry_after():
    limiter = InMemoryRateLimiter()
    key = "ten_acme:usr_1:login"
    assert limiter.check(key, limit=2, window_seconds=60).allowed is True
    assert limiter.check(key, limit=2, window_seconds=60).allowed is True
    blocked = limiter.check(key, limit=2, window_seconds=60)
    assert blocked.allowed is False
    assert blocked.remaining == 0
    assert blocked.retry_after_seconds >= 1

    # Isolated tenant key still allowed
    assert limiter.check("ten_nordic:usr_2:login", limit=2, window_seconds=60).allowed is True


def test_rate_limiter_production_requires_redis_url():
    dev_status = build_rate_limiter_status("development", None)
    assert dev_status["backend"] == "in_memory_dev"
    prod_missing = build_rate_limiter_status("production", None)
    assert prod_missing["backend"] == "unavailable"
    assert prod_missing["fail_closed"] is True
    prod_ok = build_rate_limiter_status("production", "redis://redis:6379/0")
    assert prod_ok["backend"] == "redis"
    assert prod_ok["production_ready"] is True


def test_deployment_artifacts_exist():
    root = Path(__file__).resolve().parent.parent
    for name in (".env.example", "Dockerfile.backend", "Dockerfile.frontend", "docker-compose.yml"):
        assert (root / name).is_file(), f"Missing {name}"


def test_resolve_secret_key_production_accepts_strong_key():
    assert len(resolve_secret_key(env="production", configured="x" * 40)) == 40
