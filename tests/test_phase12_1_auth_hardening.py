"""Phase 12.1 Stage 2 — Auth hardening verification (WS-01, AUTH-02, AUTH-01)."""

import base64
import hashlib
import hmac
import json
import time

import pytest
from fastapi.testclient import TestClient
from starlette.websockets import WebSocketDisconnect

from backend.auth import create_access_token, decode_access_token
from backend.config import SECRET_KEY, resolve_secret_key
from backend.db import init_db
from backend.main import app


def _forge_jwt(header: dict, payload: dict) -> str:
    def b64(data: bytes) -> str:
        return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")

    h = b64(json.dumps(header, separators=(",", ":")).encode())
    p = b64(json.dumps(payload, separators=(",", ":")).encode())
    sig = b64(hmac.new(SECRET_KEY.encode(), f"{h}.{p}".encode(), hashlib.sha256).digest())
    return f"{h}.{p}.{sig}"


def test_auth_01_secret_validation_dev_vs_production():
    # Dev allows fallback when unset
    dev_secret = resolve_secret_key(env="development", configured="")
    assert len(dev_secret) >= 32

    # Production rejects missing secret
    with pytest.raises(RuntimeError, match="must be set"):
        resolve_secret_key(env="production", configured="")

    # Production rejects known dev fallback
    with pytest.raises(RuntimeError, match="default development fallback"):
        resolve_secret_key(env="production", configured=dev_secret)

    # Production rejects weak/short secret and never echoes it
    weak = "too-short-secret"
    with pytest.raises(RuntimeError, match="at least 32 characters") as exc_info:
        resolve_secret_key(env="production", configured=weak)
    assert weak not in str(exc_info.value)

    # Production accepts strong secret
    strong = "a" * 48
    assert resolve_secret_key(env="production", configured=strong) == strong


def test_auth_02_jwt_algorithm_header_strictly_enforced():
    now = int(time.time())
    payload = {"sub": "usr_super", "tenant_id": "ten_acme", "exp": now + 60}

    assert decode_access_token(create_access_token(payload)) is not None
    assert decode_access_token(_forge_jwt({"typ": "JWT"}, payload)) is None
    assert decode_access_token(_forge_jwt({"alg": "HS512", "typ": "JWT"}, payload)) is None
    assert decode_access_token(_forge_jwt({"alg": "none", "typ": "JWT"}, payload)) is None
    assert decode_access_token("not.a.valid-jwt") is None
    assert decode_access_token(create_access_token(payload, expires_in=-5)) is None


def test_ws_01_websocket_enforces_db_active_user():
    init_db()
    client = TestClient(app)

    # Missing/invalid token rejected
    with pytest.raises(WebSocketDisconnect):
        with client.websocket_connect("/ws/events?token="):
            pass

    # Validly signed token for non-existent user rejected
    ghost = create_access_token({"sub": "usr_missing_121", "tenant_id": "ten_acme"})
    with pytest.raises(WebSocketDisconnect):
        with client.websocket_connect(f"/ws/events?token={ghost}"):
            pass
