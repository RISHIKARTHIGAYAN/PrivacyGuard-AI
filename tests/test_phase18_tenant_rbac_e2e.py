"""Phase 18 — Cross-Tenant Isolation & Six-Role RBAC E2E Matrix."""

from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

import backend.main as main_mod
from backend.rate_limit import InMemoryRateLimiter
from backend.token_revocation import InMemoryRevocationStore

DEMO_PW = "PrivacyGuard!2026"


@pytest.fixture(autouse=True)
def _isolated(monkeypatch):
    monkeypatch.setattr(main_mod, "_rate_limiter", InMemoryRateLimiter())
    monkeypatch.setattr(main_mod, "_revocation_store", InMemoryRevocationStore())


@pytest.fixture
def client() -> TestClient:
    with TestClient(main_mod.app) as c:
        yield c


def _hdrs(client: TestClient, email: str) -> dict[str, str]:
    tok = client.post("/api/auth/login", json={"email": email, "password": DEMO_PW}).json()["access_token"]
    return {"Authorization": f"Bearer {tok}"}


def test_cross_tenant_isolation_across_endpoints(client: TestClient):
    acme = _hdrs(client, "admin@privacyguard.ai")
    nordic = _hdrs(client, "admin@nordicbank.example")

    for path in ("/api/requests", "/api/policies", "/api/audit-logs", "/api/users", "/api/support-agent/orders"):
        a_ids = {x["id"] for x in client.get(path, headers=acme).json()["items"]}
        n_ids = {x["id"] for x in client.get(path, headers=nordic).json()["items"]}
        assert a_ids.isdisjoint(n_ids), f"Cross-tenant leak on {path}"

    # Nordic cannot access or mutate Acme threat or policy
    assert client.patch("/api/threats/thr_001", headers=nordic, json={"status": "resolved"}).status_code == 404
    assert client.get("/api/policies/pol_pii_redact", headers=nordic).status_code == 404


@pytest.mark.parametrize(
    "email,users_ok,audit_ok,threats_ok,policies_ok,settings_put_ok",
    [
        ("admin@privacyguard.ai", True, True, True, True, True),
        ("tenant.admin@acme.ai", True, True, True, True, True),
        ("analyst@acme.ai", False, True, True, True, False),
        ("operator@acme.ai", False, False, False, True, False),
        ("auditor@acme.ai", False, True, True, True, False),
        ("viewer@acme.ai", False, False, False, True, False),
    ],
)
def test_rbac_enforcement_all_six_roles(
    client: TestClient,
    email: str,
    users_ok: bool,
    audit_ok: bool,
    threats_ok: bool,
    policies_ok: bool,
    settings_put_ok: bool,
):
    h = _hdrs(client, email)
    assert (client.get("/api/users", headers=h).status_code == 200) is users_ok
    assert (client.get("/api/audit-logs", headers=h).status_code == 200) is audit_ok
    assert (client.get("/api/threats", headers=h).status_code == 200) is threats_ok
    assert (client.get("/api/policies", headers=h).status_code == 200) is policies_ok
    put = client.put(
        "/api/settings",
        headers=h,
        json={"retention_days": 90, "fail_closed_enabled": True, "rate_limit_rpm": 120, "data_residency": "eu-west-1"},
    )
    assert (put.status_code == 200) is settings_put_ok
