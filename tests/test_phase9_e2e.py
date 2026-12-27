import time

from fastapi.testclient import TestClient

from backend.auth import create_access_token
from backend.db import init_db
from backend.main import app


def _login(client: TestClient, email: str) -> str:
    res = client.post("/api/auth/login", json={"email": email, "password": "PrivacyGuard!2026"})
    assert res.status_code == 200, res.text
    return res.json()["access_token"]


def _headers(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


def test_provider_status_and_connectivity_mock():
    init_db()
    client = TestClient(app)
    headers = _headers(_login(client, "operator@acme.ai"))

    st = client.get("/api/gateway/provider-status", headers=headers)
    assert st.status_code == 200
    body = st.json()
    for field in (
        "configured_provider",
        "model",
        "mode",
        "api_key_configured",
        "total_requests",
        "successful_requests",
        "failed_requests",
        "total_tokens",
    ):
        assert field in body

    probe = client.post("/api/gateway/provider-test", headers=headers)
    assert probe.status_code == 200
    assert probe.json()["ok"] is True


def test_provider_test_fails_closed_when_groq_missing_key(monkeypatch):
    monkeypatch.setenv("LLM_PROVIDER", "groq")
    monkeypatch.delenv("GROQ_API_KEY", raising=False)
    init_db()
    client = TestClient(app)
    headers = _headers(_login(client, "operator@acme.ai"))

    probe = client.post("/api/gateway/provider-test", headers=headers)
    assert probe.status_code == 200
    data = probe.json()
    assert data["ok"] is False
    assert data["error_code"] == "PROVIDER_CONFIG_ERROR"


def test_expired_token_is_rejected():
    client = TestClient(app)
    expired = create_access_token({"sub": "usr_super", "tenant_id": "ten_acme", "role": "super_admin"}, expires_in=-10)
    time.sleep(0.05)
    assert client.get("/api/overview", headers=_headers(expired)).status_code == 401
