"""Phase 13.2 — Distributed Redis rate limiter and FastAPI middleware tests."""

from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

import backend.main as backend_main
from backend.rate_limit import (
    InMemoryRateLimiter,
    RedisRateLimiter,
    build_rate_limit_key,
    build_rate_limiter,
    build_rate_limiter_status,
)


class _FakeRedis:
    """Minimal shared in-memory stand-in implementing eval(lua), ping(), and close()."""

    def __init__(self) -> None:
        self.counts: dict[str, int] = {}
        self.ttls: dict[str, int] = {}
        self.fail = False
        self.closed = False

    def eval(self, script: str, numkeys: int, key: str, window_ms: int):
        assert numkeys == 1
        assert "INCR" in script and "PEXPIRE" in script and "PTTL" in script
        if self.fail:
            raise ConnectionError("Redis unavailable")
        current = self.counts.get(key, 0) + 1
        self.counts[key] = current
        if current == 1:
            self.ttls[key] = int(window_ms)
        return [current, self.ttls[key]]

    def ping(self) -> bool:
        if self.fail:
            raise ConnectionError("Redis unavailable")
        return True

    def close(self) -> None:
        self.closed = True


def test_rate_limit_key_is_privacy_preserving_and_isolated():
    k1 = build_rate_limit_key("auth", tenant_id="ten_alpha", actor_id="user@example.com")
    k2 = build_rate_limit_key("auth", tenant_id="ten_beta", actor_id="user@example.com")
    k3 = build_rate_limit_key("auth", client_ip="203.0.113.42")
    assert k1 != k2
    assert "ten_alpha" not in k1
    assert "user@example.com" not in k1
    assert "203.0.113.42" not in k3


def test_in_memory_limiter_enforces_limit_and_validation():
    lim = InMemoryRateLimiter()
    with pytest.raises(ValueError):
        lim.check("k", 0, 60)
    assert lim.check("k", 2, 60).allowed is True
    assert lim.check("k", 2, 60).remaining == 0
    blocked = lim.check("k", 2, 60)
    assert blocked.allowed is False
    assert blocked.retry_after_seconds >= 1
    assert lim.ping() is True
    lim.close()


def test_redis_limiter_shares_state_across_instances_and_fails_closed():
    fake = _FakeRedis()
    lim_a = RedisRateLimiter(fake)
    lim_b = RedisRateLimiter(fake)
    assert lim_a.ping() is True
    assert lim_a.check("pg:rl:shared", 2, 60).allowed is True
    assert lim_b.check("pg:rl:shared", 2, 60).remaining == 0
    blocked = lim_a.check("pg:rl:shared", 2, 60)
    assert blocked.allowed is False
    assert blocked.retry_after_seconds == 60

    fake.fail = True
    assert lim_a.ping() is False
    with pytest.raises(ConnectionError):
        lim_b.check("pg:rl:shared", 2, 60)
    lim_a.close()
    assert fake.closed is True


def test_production_requires_redis_url_and_valid_scheme():
    with pytest.raises(RuntimeError, match="REDIS_URL must be configured"):
        build_rate_limiter(env="production", redis_url="")
    with pytest.raises(RuntimeError, match="Invalid REDIS_URL scheme"):
        build_rate_limiter(env="production", redis_url="http://redis:6379/0")
    status = build_rate_limiter_status("production", "")
    assert status["backend"] == "unavailable"
    assert status["fail_closed"] is True


def test_fastapi_auth_rate_limit_and_health_exempt(monkeypatch):
    from backend.db import init_db

    init_db()
    client = TestClient(backend_main.app)
    orig = backend_main._rate_limiter
    fake_lim = InMemoryRateLimiter()
    monkeypatch.setattr(backend_main, "_rate_limiter", fake_lim)
    monkeypatch.setattr(
        backend_main,
        "AUTH_RATE_LIMIT_POLICY",
        backend_main.AUTH_RATE_LIMIT_POLICY.__class__(name="auth_test", limit=2, window_seconds=60),
    )
    try:
        r1 = client.post("/api/auth/login", json={"email": "bad@example.com", "password": "wrong"})
        assert r1.status_code == 401
        assert r1.headers.get("X-RateLimit-Limit") == "2"

        r2 = client.post("/api/auth/login", json={"email": "bad@example.com", "password": "wrong"})
        assert r2.status_code == 401
        assert r2.headers.get("X-RateLimit-Remaining") == "0"

        r3 = client.post("/api/auth/login", json={"email": "bad@example.com", "password": "wrong"})
        assert r3.status_code == 429
        assert int(r3.headers.get("Retry-After", "0")) >= 1

        # Health endpoint must remain exempt from rate limiting
        h = client.get("/api/health")
        assert h.status_code == 200
    finally:
        monkeypatch.setattr(backend_main, "_rate_limiter", orig)


def test_fastapi_rate_limit_fails_closed_when_redis_unavailable(monkeypatch):
    fake = _FakeRedis()
    fake.fail = True
    monkeypatch.setattr(backend_main, "_rate_limiter", RedisRateLimiter(fake))
    client = TestClient(backend_main.app)
    r = client.post("/api/auth/login", json={"email": "bad@example.com", "password": "wrong"})
    assert r.status_code == 503
    assert "fail-closed" in r.json()["detail"].lower()
