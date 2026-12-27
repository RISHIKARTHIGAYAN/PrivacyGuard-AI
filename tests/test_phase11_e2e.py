from __future__ import annotations

import json

from fastapi.testclient import TestClient

from backend.db import get_conn, init_db
from backend.main import app


def _login(client: TestClient, email: str) -> dict[str, str]:
    res = client.post(
        "/api/auth/login",
        json={"email": email, "password": "PrivacyGuard!2026"},
    )
    assert res.status_code == 200, res.text
    return {"Authorization": f"Bearer {res.json()['access_token']}"}


def test_phase11_end_to_end_policy_approval_idempotency_and_audit():
    init_db()
    client = TestClient(app)
    operator = _login(client, "operator@acme.ai")
    analyst = _login(client, "analyst@acme.ai")
    admin = _login(client, "admin@privacyguard.ai")

    session = client.post(
        "/api/support-agent/sessions", headers=operator
    ).json()["id"]
    request_headers = {**operator, "Idempotency-Key": "phase11-refund-1001"}
    first = client.post(
        f"/api/support-agent/sessions/{session}/chat",
        headers=request_headers,
        json={"message": "Please request a refund for ORD-1001 for $249"},
    )
    assert first.status_code == 200, first.text
    first_body = first.json()
    assert first_body["decision"] == "require_approval"
    approval_id = first_body["approval"]["approval_id"]
    assert "policy_decision_id" in first_body["approval"]

    repeated = client.post(
        f"/api/support-agent/sessions/{session}/chat",
        headers=request_headers,
        json={"message": "Please request a refund for ORD-1001 for $249"},
    )
    assert repeated.status_code == 200
    assert repeated.json()["approval"]["duplicate"] is True
    assert repeated.json()["approval"]["approval_id"] == approval_id

    approved = client.post(
        f"/api/approvals/{approval_id}/decision",
        headers=analyst,
        json={"decision": "approve", "note": "verified sandbox order"},
    )
    assert approved.status_code == 200, approved.text
    assert approved.json()["status"] == "executed"

    replay = client.post(
        f"/api/approvals/{approval_id}/decision",
        headers=admin,
        json={"decision": "approve"},
    )
    assert replay.status_code == 409

    with get_conn() as conn:
        order = conn.execute(
            "SELECT refund_status, refund_eligible FROM orders WHERE order_number = 'ORD-1001'"
        ).fetchone()
        approval = conn.execute(
            "SELECT * FROM approval_requests WHERE id = ?", (approval_id,)
        ).fetchone()
        audits = conn.execute(
            "SELECT action, outcome, details_json FROM audit_logs WHERE resource_id = ? ORDER BY created_at",
            (approval_id,),
        ).fetchall()
        policy_decisions = conn.execute(
            "SELECT * FROM policy_decisions WHERE tenant_id = 'ten_acme' ORDER BY created_at DESC"
        ).fetchall()
    assert order["refund_status"] == "refunded"
    assert order["refund_eligible"] == 0
    assert approval["status"] == "executed"
    assert json.loads(approval["execution_result_json"])["sandbox"] is True
    actions = [row["action"] for row in audits]
    assert "approval.approve" in actions
    assert "approval.execution.started" in actions
    assert "approval.execution.succeeded" in actions
    assert actions.count("approval.execution.succeeded") == 1
    assert policy_decisions
    assert any(row["stage"] == "tool" for row in policy_decisions)
    assert all("create_refund_request" not in (row["reason"] or "") for row in policy_decisions)
    serialized = json.dumps([dict(row) for row in audits])
    assert "PrivacyGuard!2026" not in serialized

    audit_api = client.get("/api/audit-logs", headers=admin)
    assert audit_api.status_code == 200
    assert any(
        item["action"] == "approval.execution.succeeded"
        and item["resource_id"] == approval_id
        for item in audit_api.json()["items"]
    )
