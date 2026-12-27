"""Phase 15 — Production Security Hardening Tests (Revocation, Headers, Production Fail-Closed)."""

from __future__ import annotations

from unittest.mock import patch

import pytest
from fastapi.testclient import TestClient

import backend.main as main_mod
from backend.auth import create_access_token, decode_access_token
from backend.rate_limit import InMemoryRateLimiter
from backend.token_revocation import (
    InMemoryRevocationStore,
    RedisRevocationStore,
    build_revocation_store,
    token_revocation_id,
)

DEMO_PW = "PrivacyGuard!2026"


@pytest.fixture(autouse=True)
def _isolated_state(monkeypatch):
    monkeypatch.setattr(main_mod, "_rate_limiter", InMemoryRateLimiter())
    monkeypatch.setattr(main_mod, "_revocation_store", InMemoryRevocationStore())


@pytest.fixture
def client() -> TestClient:
    with TestClient(main_mod.app) as c:
        yield c


def test_jwt_includes_jti_and_logout_revokes_token(client: TestClient):
    login_resp = client.post(
        "/api/auth/login",
        json={"email": "admin@privacyguard.ai", "password": DEMO_PW},
    )
    assert login_resp.status_code == 200
    token = login_resp.json()["access_token"]
    payload = decode_access_token(token)
    assert payload is not None and isinstance(payload.get("jti"), str) and len(payload["jti"]) >= 16

    hdrs = {"Authorization": f"Bearer {token}"}
    assert client.get("/api/auth/me", headers=hdrs).status_code == 200

    out = client.post("/api/auth/logout", headers=hdrs)
    assert out.status_code == 200
    assert out.json() == {"ok": True, "revoked": True}

    # Revoked token is immediately rejected
    after = client.get("/api/auth/me", headers=hdrs)
    assert after.status_code == 401
    assert "revoked" in after.text.lower()


def test_revocation_store_fails_closed_in_prod_without_redis():
    with pytest.raises(RuntimeError, match="REDIS_URL"):
        build_revocation_store(env="production", redis_url="")


def test_redis_revocation_store_uses_hashed_key_and_ttl():
    calls: dict[str, tuple] = {}

    class _FakeRedis:
        def set(self, key, val, ex=None):
            calls["set"] = (key, val, ex)

        def exists(self, key):
            return 1 if calls.get("set", (None,))[0] == key else 0

        def close(self):
            pass

    store = RedisRevocationStore(_FakeRedis())
    raw_jwt = "eyJhbGciOiJIUzI1NiJ9.payload.sig"
    rev_id = token_revocation_id({"jti": "test-jti-123"}, raw_jwt)
    store.revoke(rev_id, 300)
    assert calls["set"][0].startswith("pg:revoked:")
    assert "test-jti-123" not in calls["set"][0]
    assert raw_jwt not in calls["set"][0]
    assert calls["set"][2] == 300
    assert store.is_revoked(rev_id) is True


def test_revocation_outage_fails_closed_503(client: TestClient):
    token = create_access_token(
        {"sub": "usr_super", "tenant_id": "ten_acme", "role": "super_admin"}
    )

    class _BrokenStore:
        backend_name = "redis"

        def revoke(self, token_id, ttl_seconds):
            raise ConnectionError("redis down")

        def is_revoked(self, token_id):
            raise ConnectionError("redis down")

        def close(self):
            pass

    with patch.object(main_mod, "_revocation_store", _BrokenStore()):
        resp = client.get("/api/auth/me", headers={"Authorization": f"Bearer {token}"})
        assert resp.status_code == 503


def test_security_headers_and_correlation_id(client: TestClient):
    resp = client.get("/api/health", headers={"X-Request-ID": "trace-abc.123"})
    assert resp.status_code == 200
    assert resp.headers["X-Request-ID"] == "trace-abc.123"
    assert resp.headers["X-Content-Type-Options"] == "nosniff"
    assert resp.headers["X-Frame-Options"] == "DENY"
    assert resp.headers["Referrer-Policy"] == "strict-origin-when-cross-origin"
    assert "camera=()" in resp.headers["Permissions-Policy"]

    # Unsafe inbound request ID is replaced
    resp2 = client.get("/api/health", headers={"X-Request-ID": "bad\r\nid<script>"})
    assert resp2.headers["X-Request-ID"].startswith("corr_")
