from fastapi.testclient import TestClient

from backend.db import init_db
from backend.main import app


def _login(client: TestClient, email: str, password: str = "PrivacyGuard!2026") -> str:
    res = client.post("/api/auth/login", json={"email": email, "password": password})
    assert res.status_code == 200, res.text
    return res.json()["access_token"]


def test_health_endpoint():
    init_db()
    client = TestClient(app)
    res = client.get("/api/health")
    assert res.status_code == 200
    assert res.json()["status"] == "healthy"


def test_unauthenticated_access_rejected():
    client = TestClient(app)
    assert client.get("/api/overview").status_code == 401
    assert client.get("/api/policies").status_code == 401


def test_rbac_enforcement_for_viewer():
    init_db()
    client = TestClient(app)
    token = _login(client, "viewer@acme.ai")
    headers = {"Authorization": f"Bearer {token}"}

    assert client.get("/api/overview", headers=headers).status_code == 200
    assert client.get("/api/users", headers=headers).status_code == 403
    assert client.get("/api/audit-logs", headers=headers).status_code == 403
    assert client.post(
        "/api/policies",
        headers=headers,
        json={"name": "Unauthorized Policy", "decision": "block"},
    ).status_code == 403


def test_tenant_isolation_between_acme_and_nordic():
    init_db()
    client = TestClient(app)
    acme_token = _login(client, "admin@privacyguard.ai")
    nordic_token = _login(client, "admin@nordicbank.example")

    acme_threats = client.get("/api/threats", headers={"Authorization": f"Bearer {acme_token}"}).json()["items"]
    nordic_threats = client.get("/api/threats", headers={"Authorization": f"Bearer {nordic_token}"}).json()["items"]

    acme_ids = {t["id"] for t in acme_threats}
    nordic_ids = {t["id"] for t in nordic_threats}
    assert acme_ids.isdisjoint(nordic_ids)

    # Cross-tenant update must return 404
    res = client.patch(
        "/api/threats/thr_001",
        headers={"Authorization": f"Bearer {nordic_token}"},
        json={"status": "resolved"},
    )
    assert res.status_code == 404


def test_gateway_evaluate_wraps_parvai_controller():
    init_db()
    client = TestClient(app)
    token = _login(client, "operator@acme.ai")
    headers = {"Authorization": f"Bearer {token}"}

    ok_res = client.post(
        "/api/gateway/evaluate",
        headers=headers,
        json={"raw_request": "Find a quiet vegetarian restaurant in Amsterdam"},
    )
    assert ok_res.status_code == 200
    assert ok_res.json()["ok"] is True
    assert ok_res.json()["decision"] == "allowed"

    timeout_res = client.post(
        "/api/gateway/evaluate",
        headers=headers,
        json={"raw_request": "Find a restaurant in Amsterdam", "simulate_failure": "timeout"},
    )
    assert timeout_res.status_code == 200
    assert timeout_res.json()["ok"] is False
    assert timeout_res.json()["error_code"] == "SEARCH_UNAVAILABLE"
