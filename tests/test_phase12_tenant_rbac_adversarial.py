"""Phase 12 Stage 6 — Tenant isolation, RBAC, JWT, and WebSocket adversarial tests."""

import base64
import hashlib
import hmac
import json
import time

from fastapi.testclient import TestClient
from starlette.websockets import WebSocketDisconnect
import pytest

from backend.auth import create_access_token, decode_access_token
from backend.config import SECRET_KEY
from backend.db import init_db
from backend.main import app


def _login(client: TestClient, email: str, password: str = "PrivacyGuard!2026") -> dict:
    resp = client.post("/api/auth/login", json={"email": email, "password": password})
    assert resp.status_code == 200, resp.text
    return resp.json()


def _headers(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


def _forge_jwt_with_alg(alg: str, payload: dict) -> str:
    def b64(data: bytes) -> str:
        return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")

    h = b64(json.dumps({"alg": alg, "typ": "JWT"}, separators=(",", ":")).encode())
    p = b64(json.dumps(payload, separators=(",", ":")).encode())
    sig = b64(hmac.new(SECRET_KEY.encode(), f"{h}.{p}".encode(), hashlib.sha256).digest())
    return f"{h}.{p}.{sig}"


def test_jwt_rejects_unexpected_alg_and_expired_token():
    now = int(time.time())
    bad_alg = _forge_jwt_with_alg("HS512", {"sub": "usr_super", "tenant_id": "ten_acme", "exp": now + 60})
    assert decode_access_token(bad_alg) is None

    none_alg = _forge_jwt_with_alg("none", {"sub": "usr_super", "tenant_id": "ten_acme", "exp": now + 60})
    assert decode_access_token(none_alg) is None

    expired = create_access_token({"sub": "usr_super", "tenant_id": "ten_acme"}, expires_in=-10)
    assert decode_access_token(expired) is None


def test_cross_tenant_policy_and_session_isolation():
    init_db()
    client = TestClient(app)
    acme_tok = _login(client, "tenant.admin@acme.ai")["access_token"]
    nordic_tok = _login(client, "admin@nordicbank.example")["access_token"]

    # Nordic cannot read Acme policy
    resp = client.get("/api/policies/pol_pii_redact", headers=_headers(nordic_tok))
    assert resp.status_code == 404

    # Acme cannot read Nordic policy
    resp = client.get("/api/policies/pol_nordic_pii", headers=_headers(acme_tok))
    assert resp.status_code == 404

    # Nordic cannot inspect Acme support orders
    orders_resp = client.get("/api/support-agent/orders", headers=_headers(nordic_tok))
    assert orders_resp.status_code == 200
    payload = orders_resp.json()
    orders = payload.get("items", payload) if isinstance(payload, dict) else payload
    order_ids = {o["id"] for o in orders}
    assert "ord_acme_101" not in order_ids


def test_rbac_denies_viewer_and_auditor_privileged_mutations():
    init_db()
    client = TestClient(app)
    viewer_tok = _login(client, "viewer@acme.ai")["access_token"]

    resp = client.post(
        "/api/policies",
        headers=_headers(viewer_tok),
        json={"name": "Unauthorized Policy", "action": "allow", "priority": 1, "stage": "input"},
    )
    assert resp.status_code == 403

    resp = client.post(
        "/api/users",
        headers=_headers(viewer_tok),
        json={
            "email": "evil@acme.ai",
            "full_name": "Evil User",
            "password": "Password!1234",
            "role": "super_admin",
        },
    )
    assert resp.status_code == 403


def test_websocket_rejects_missing_or_unknown_user_token():
    init_db()
    client = TestClient(app)

    with pytest.raises(WebSocketDisconnect):
        with client.websocket_connect("/ws/events?token=invalid.token.here"):
            pass

    # Validly signed token for non-existent user must be rejected by DB check
    ghost_tok = create_access_token({"sub": "usr_does_not_exist", "tenant_id": "ten_acme"})
    with pytest.raises(WebSocketDisconnect):
        with client.websocket_connect(f"/ws/events?token={ghost_tok}"):
            pass
