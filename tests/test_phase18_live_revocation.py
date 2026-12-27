"""Phase 18 — JWT Logout, Revocation, Session Isolation & WebSocket Revocation E2E."""

from __future__ import annotations

from unittest.mock import patch

import pytest
from fastapi.testclient import TestClient
from starlette.websockets import WebSocketDisconnect

import backend.main as main_mod
from backend.auth import create_access_token, decode_access_token
from backend.rate_limit import InMemoryRateLimiter
from backend.token_revocation import InMemoryRevocationStore, token_revocation_id

DEMO_PW = "PrivacyGuard!2026"


@pytest.fixture(autouse=True)
def _isolated(monkeypatch):
    monkeypatch.setattr(main_mod, "_rate_limiter", InMemoryRateLimiter())
    monkeypatch.setattr(main_mod, "_revocation_store", InMemoryRevocationStore())


@pytest.fixture
def client() -> TestClient:
    with TestClient(main_mod.app) as c:
        yield c


def _login(client: TestClient, email: str = "admin@privacyguard.ai") -> str:
    resp = client.post("/api/auth/login", json={"email": email, "password": DEMO_PW})
    assert resp.status_code == 200
    return resp.json()["access_token"]


def test_logout_revokes_only_target_session_and_rejects_ws(client: TestClient):
    t1 = _login(client)
    t2 = _login(client)
    assert t1 != t2
    assert decode_access_token(t1)["jti"] != decode_access_token(t2)["jti"]

    h1 = {"Authorization": f"Bearer {t1}"}
    h2 = {"Authorization": f"Bearer {t2}"}
    assert client.get("/api/auth/me", headers=h1).status_code == 200
    assert client.get("/api/auth/me", headers=h2).status_code == 200

    # Logout session 1
    out = client.post("/api/auth/logout", headers=h1)
    assert out.status_code == 200 and out.json()["revoked"] is True

    # Session 1 rejected on HTTP and WebSocket
    assert client.get("/api/auth/me", headers=h1).status_code == 401
    with pytest.raises(WebSocketDisconnect) as exc_info:
        with client.websocket_connect(f"/ws/events?token={t1}"):
            pass
    assert exc_info.value.code == 1008

    # Session 2 remains completely unaffected
    assert client.get("/api/auth/me", headers=h2).status_code == 200

    # Expired and malformed tokens rejected
    expired = create_access_token({"sub": "usr_super", "tenant_id": "ten_acme", "role": "super_admin"}, expires_in=-5)
    assert client.get("/api/auth/me", headers={"Authorization": f"Bearer {expired}"}).status_code == 401
    assert client.get("/api/auth/me", headers={"Authorization": "Bearer invalid.jwt.token"}).status_code == 401


def test_revocation_id_never_exposes_raw_jwt_or_jti():
    raw = "eyJhbGciOiJIUzI1NiJ9.secretpayload.sig"
    rev_id = token_revocation_id({"jti": "raw-jti-value"}, raw)
    assert len(rev_id) == 32
    assert "raw-jti-value" not in rev_id
    assert raw not in rev_id


def test_revocation_store_outage_fails_closed_for_http_and_ws(client: TestClient):
    token = _login(client)

    class _DownStore:
        backend_name = "redis"

        def revoke(self, token_id, ttl_seconds):
            raise ConnectionError("redis outage")

        def is_revoked(self, token_id):
            raise ConnectionError("redis outage")

        def close(self):
            pass

    with patch.object(main_mod, "_revocation_store", _DownStore()):
        assert client.get("/api/auth/me", headers={"Authorization": f"Bearer {token}"}).status_code == 503
        with pytest.raises(WebSocketDisconnect) as exc_info:
            with client.websocket_connect(f"/ws/events?token={token}"):
                pass
        assert exc_info.value.code == 1008
