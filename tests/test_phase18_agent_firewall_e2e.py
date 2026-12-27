"""Phase 18 — Agent Firewall & Approval Workflow E2E Verification."""

from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone

import pytest
from fastapi.testclient import TestClient

import backend.main as main_mod
from backend.db import get_conn, new_id, utc_now_iso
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


def _tok(client: TestClient, email: str) -> str:
    r = client.post("/api/auth/login", json={"email": email, "password": DEMO_PW})
    assert r.status_code == 200
    return r.json()["access_token"]


def test_agent_approval_segregation_expiry_and_idempotency(client: TestClient):
    admin = _tok(client, "admin@privacyguard.ai")
    analyst = _tok(client, "analyst@acme.ai")
    viewer = _tok(client, "viewer@acme.ai")
    nordic = _tok(client, "admin@nordicbank.example")

    apr_ok = new_id("apr")
    apr_exp = new_id("apr")
    now = utc_now_iso()
    fut = (datetime.now(timezone.utc) + timedelta(minutes=20)).isoformat()
    past = (datetime.now(timezone.utc) - timedelta(minutes=10)).isoformat()

    with get_conn(tenant_id="ten_acme") as conn:
        for aid, exp in [(apr_ok, fut), (apr_exp, past)]:
            conn.execute(
                """INSERT INTO approval_requests
                (id, tenant_id, tool_name, resource_id, amount_usd, arguments_json,
                 requested_by, status, expires_at, created_at, updated_at)
                VALUES (?, 'ten_acme', 'create_refund_request', 'ord_acme_101', 120.0, ?,
                        'admin@privacyguard.ai', 'pending', ?, ?, ?)""",
                (aid, json.dumps({"order_number": "ORD-1001", "reason": "phase18-test"}), exp, now, now),
            )

    try:
        # Viewer lacks tools.approve permission
        assert client.post(
            f"/api/approvals/{apr_ok}/decision",
            headers={"Authorization": f"Bearer {viewer}"},
            json={"decision": "reject"},
        ).status_code == 403

        # Self-approval blocked
        assert client.post(
            f"/api/approvals/{apr_ok}/decision",
            headers={"Authorization": f"Bearer {admin}"},
            json={"decision": "approve"},
        ).status_code == 403

        # Cross-tenant approval blocked
        assert client.post(
            f"/api/approvals/{apr_ok}/decision",
            headers={"Authorization": f"Bearer {nordic}"},
            json={"decision": "approve"},
        ).status_code == 404

        # Expired approval rejected
        assert client.post(
            f"/api/approvals/{apr_exp}/decision",
            headers={"Authorization": f"Bearer {analyst}"},
            json={"decision": "approve"},
        ).status_code == 409

        # Valid reject + duplicate blocked
        assert client.post(
            f"/api/approvals/{apr_ok}/decision",
            headers={"Authorization": f"Bearer {analyst}"},
            json={"decision": "reject", "note": "Synthetic test reject"},
        ).status_code == 200
        assert client.post(
            f"/api/approvals/{apr_ok}/decision",
            headers={"Authorization": f"Bearer {analyst}"},
            json={"decision": "reject"},
        ).status_code == 409
    finally:
        with get_conn(tenant_id="ten_acme") as conn:
            conn.execute("DELETE FROM approval_requests WHERE id IN (?, ?)", (apr_ok, apr_exp))
