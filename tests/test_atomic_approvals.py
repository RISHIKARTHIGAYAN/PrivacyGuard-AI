from __future__ import annotations

import json
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone

from fastapi.testclient import TestClient

from app.support_agent import (
    ApprovalExecutionError,
    ApprovalExpiredError,
    execute_approved_refund,
)
from backend.db import get_conn, init_db, utc_now_iso
from backend.main import app


def _login(client: TestClient, email: str) -> dict[str, str]:
    res = client.post(
        "/api/auth/login",
        json={"email": email, "password": "PrivacyGuard!2026"},
    )
    assert res.status_code == 200, res.text
    return {"Authorization": f"Bearer {res.json()['access_token']}"}


def _create_refund_approval(
    client: TestClient,
    operator_headers: dict[str, str],
    message: str = "Please request a refund for ORD-1001 for $249",
    idempotency_key: str | None = None,
) -> dict:
    session = client.post(
        "/api/support-agent/sessions", headers=operator_headers
    ).json()["id"]
    body = {"message": message}
    headers = dict(operator_headers)
    if idempotency_key:
        body["idempotency_key"] = idempotency_key
    res = client.post(
        f"/api/support-agent/sessions/{session}/chat",
        headers=headers,
        json=body,
    )
    assert res.status_code == 200, res.text
    return res.json()


def test_approval_lifecycle_executes_once_and_rejects_second_decision():
    init_db()
    client = TestClient(app)
    operator = _login(client, "operator@acme.ai")
    analyst = _login(client, "analyst@acme.ai")
    admin = _login(client, "admin@privacyguard.ai")

    queued = _create_refund_approval(client, operator)
    approval_id = queued["approval"]["approval_id"]
    assert queued["tool_call"]["status"] == "approval_required"

    first = client.post(
        f"/api/approvals/{approval_id}/decision",
        headers=analyst,
        json={"decision": "approve", "note": "verified"},
    )
    assert first.status_code == 200, first.text
    assert first.json()["status"] == "executed"
    assert first.json()["executed"] is True

    second = client.post(
        f"/api/approvals/{approval_id}/decision",
        headers=admin,
        json={"decision": "approve"},
    )
    assert second.status_code == 409
    assert "executed" in second.json()["detail"]

    with get_conn() as conn:
        order = conn.execute(
            "SELECT refund_status, refund_eligible FROM orders WHERE order_number = 'ORD-1001'"
        ).fetchone()
        approval = conn.execute(
            "SELECT status, execution_result_json, idempotency_key FROM approval_requests WHERE id = ?",
            (approval_id,),
        ).fetchone()
        executions = conn.execute(
            "SELECT COUNT(*) AS c FROM audit_logs WHERE action = 'approval.execution.succeeded' AND resource_id = ?",
            (approval_id,),
        ).fetchone()["c"]
        idem = conn.execute(
            "SELECT status, result_json FROM approval_idempotency WHERE approval_id = ?",
            (approval_id,),
        ).fetchone()
    assert order["refund_status"] == "refunded"
    assert order["refund_eligible"] == 0
    assert approval["status"] == "executed"
    assert approval["idempotency_key"]
    assert json.loads(approval["execution_result_json"])["refunded"] is True
    assert executions == 1
    assert idem["status"] == "executed"
    assert json.loads(idem["result_json"])["refunded"] is True


def test_self_approval_cross_tenant_and_rejection_paths():
    init_db()
    client = TestClient(app)
    operator = _login(client, "operator@acme.ai")
    nordic = _login(client, "admin@nordicbank.example")
    analyst = _login(client, "analyst@acme.ai")

    queued = _create_refund_approval(client, operator)
    approval_id = queued["approval"]["approval_id"]

    own = client.post(
        f"/api/approvals/{approval_id}/decision",
        headers=operator,
        json={"decision": "approve"},
    )
    assert own.status_code == 403

    cross = client.post(
        f"/api/approvals/{approval_id}/decision",
        headers=nordic,
        json={"decision": "approve"},
    )
    assert cross.status_code == 404

    rejected = client.post(
        f"/api/approvals/{approval_id}/decision",
        headers=analyst,
        json={"decision": "reject", "note": "not eligible"},
    )
    assert rejected.status_code == 200
    assert rejected.json()["status"] == "rejected"

    after_reject = client.post(
        f"/api/approvals/{approval_id}/decision",
        headers=analyst,
        json={"decision": "approve"},
    )
    assert after_reject.status_code == 409

    with get_conn() as conn:
        order = conn.execute(
            "SELECT refund_status FROM orders WHERE order_number = 'ORD-1001'"
        ).fetchone()
        idem = conn.execute(
            "SELECT status FROM approval_idempotency WHERE approval_id = ?",
            (approval_id,),
        ).fetchone()
    assert order["refund_status"] == "none"
    assert idem["status"] == "rejected"


def test_persistent_idempotency_prevents_duplicate_approval_after_rejection():
    init_db()
    client = TestClient(app)
    operator = _login(client, "operator@acme.ai")
    analyst = _login(client, "analyst@acme.ai")
    session = client.post(
        "/api/support-agent/sessions", headers=operator
    ).json()["id"]

    first = client.post(
        f"/api/support-agent/sessions/{session}/chat",
        headers={**operator, "Idempotency-Key": "refund-ORD-1001-001"},
        json={"message": "Please request a refund for ORD-1001 for $249"},
    ).json()
    approval_id = first["approval"]["approval_id"]

    duplicate = client.post(
        f"/api/support-agent/sessions/{session}/chat",
        headers={**operator, "Idempotency-Key": "refund-ORD-1001-001"},
        json={"message": "Please request a refund for ORD-1001 for $249"},
    ).json()
    assert duplicate["approval"]["duplicate"] is True
    assert duplicate["approval"]["approval_id"] == approval_id

    reject = client.post(
        f"/api/approvals/{approval_id}/decision",
        headers=analyst,
        json={"decision": "reject"},
    )
    assert reject.status_code == 200

    retry = client.post(
        f"/api/support-agent/sessions/{session}/chat",
        headers={**operator, "Idempotency-Key": "refund-ORD-1001-001"},
        json={"message": "Please request a refund for ORD-1001 for $249"},
    ).json()
    assert retry["approval"]["duplicate"] is True
    assert retry["approval"]["approval_id"] == approval_id
    assert retry["approval"]["existing_status"] == "rejected"

    with get_conn() as conn:
        count = conn.execute(
            "SELECT COUNT(*) AS c FROM approval_requests WHERE resource_id = 'ORD-1001'"
        ).fetchone()["c"]
    assert count == 1


def test_expired_approval_cannot_be_approved_or_executed():
    init_db()
    client = TestClient(app)
    operator = _login(client, "operator@acme.ai")
    analyst = _login(client, "analyst@acme.ai")

    queued = _create_refund_approval(client, operator)
    approval_id = queued["approval"]["approval_id"]
    past = (datetime.now(timezone.utc) - timedelta(minutes=1)).isoformat()
    with get_conn() as conn:
        conn.execute(
            "UPDATE approval_requests SET expires_at = ? WHERE id = ?",
            (past, approval_id),
        )

    decision = client.post(
        f"/api/approvals/{approval_id}/decision",
        headers=analyst,
        json={"decision": "approve"},
    )
    assert decision.status_code == 409
    assert "expired" in decision.json()["detail"].lower()

    with get_conn() as conn:
        row = conn.execute(
            "SELECT status FROM approval_requests WHERE id = ?", (approval_id,)
        ).fetchone()
        order = conn.execute(
            "SELECT refund_status FROM orders WHERE order_number = 'ORD-1001'"
        ).fetchone()
        idem = conn.execute(
            "SELECT status FROM approval_idempotency WHERE approval_id = ?",
            (approval_id,),
        ).fetchone()
    assert row["status"] == "expired"
    assert order["refund_status"] == "none"
    assert idem["status"] == "expired"

    with get_conn() as conn:
        future = (datetime.now(timezone.utc) + timedelta(hours=1)).isoformat()
        conn.execute(
            "UPDATE approval_requests SET status = 'approved', decision_by = ?, expires_at = ? WHERE id = ?",
            ("analyst@acme.ai", future, approval_id),
        )
        conn.execute(
            "UPDATE approval_requests SET expires_at = ? WHERE id = ?",
            (past, approval_id),
        )
        args = json.loads(
            conn.execute(
                "SELECT arguments_json FROM approval_requests WHERE id = ?",
                (approval_id,),
            ).fetchone()["arguments_json"]
        )
    try:
        execute_approved_refund(args, "ten_acme", approval_id)
        assert False, "expired approval executed"
    except ApprovalExpiredError:
        pass


def test_execution_rejects_argument_tampering_and_ineligible_order_fails_permanently():
    init_db()
    client = TestClient(app)
    operator = _login(client, "operator@acme.ai")
    analyst = _login(client, "analyst@acme.ai")

    queued = _create_refund_approval(client, operator)
    approval_id = queued["approval"]["approval_id"]
    with get_conn() as conn:
        conn.execute(
            "UPDATE approval_requests SET status = 'approved', decision_by = ? WHERE id = ?",
            ("analyst@acme.ai", approval_id),
        )
    tampered = {
        "order_number": "ORD-1001",
        "reason": "Customer requested refund via support agent",
        "amount_usd": 1.0,
    }
    try:
        execute_approved_refund(tampered, "ten_acme", approval_id)
        assert False, "tampered arguments executed"
    except ApprovalExecutionError:
        pass
    with get_conn() as conn:
        assert conn.execute(
            "SELECT refund_status FROM orders WHERE order_number = 'ORD-1001'"
        ).fetchone()["refund_status"] == "none"
        assert conn.execute(
            "SELECT status FROM approval_requests WHERE id = ?", (approval_id,)
        ).fetchone()["status"] == "approved"

    ineligible = _create_refund_approval(
        client, operator, "Please request a refund for ORD-1002 for $129"
    )
    ineligible_id = ineligible["approval"]["approval_id"]
    failed = client.post(
        f"/api/approvals/{ineligible_id}/decision",
        headers=analyst,
        json={"decision": "approve"},
    )
    assert failed.status_code == 200, failed.text
    assert failed.json()["status"] == "failed"
    with get_conn() as conn:
        order = conn.execute(
            "SELECT refund_status, refund_eligible FROM orders WHERE order_number = 'ORD-1002'"
        ).fetchone()
        approval = conn.execute(
            "SELECT status FROM approval_requests WHERE id = ?", (ineligible_id,)
        ).fetchone()
        idem = conn.execute(
            "SELECT status FROM approval_idempotency WHERE approval_id = ?",
            (ineligible_id,),
        ).fetchone()
    assert order["refund_status"] == "none"
    assert order["refund_eligible"] == 0
    assert approval["status"] == "failed"
    assert idem["status"] == "failed"

    retry = client.post(
        f"/api/approvals/{ineligible_id}/decision",
        headers=analyst,
        json={"decision": "approve"},
    )
    assert retry.status_code == 409


def test_concurrent_approval_decisions_execute_refund_once():
    init_db()
    client = TestClient(app)
    operator = _login(client, "operator@acme.ai")
    analyst = _login(client, "analyst@acme.ai")
    admin = _login(client, "admin@privacyguard.ai")

    queued = _create_refund_approval(client, operator)
    approval_id = queued["approval"]["approval_id"]

    def decide(headers: dict[str, str]):
        local = TestClient(app)
        return local.post(
            f"/api/approvals/{approval_id}/decision",
            headers=headers,
            json={"decision": "approve"},
        )

    with ThreadPoolExecutor(max_workers=2) as pool:
        responses = list(pool.map(decide, [analyst, admin]))
    statuses = sorted(response.status_code for response in responses)
    assert statuses == [200, 409], [r.text for r in responses]

    with get_conn() as conn:
        order = conn.execute(
            "SELECT refund_status FROM orders WHERE order_number = 'ORD-1001'"
        ).fetchone()
        executions = conn.execute(
            "SELECT COUNT(*) AS c FROM audit_logs WHERE action = 'approval.execution.succeeded' AND resource_id = ?",
            (approval_id,),
        ).fetchone()["c"]
    assert order["refund_status"] == "refunded"
    assert executions == 1


def test_approval_list_marks_stale_approved_and_pending_expired():
    init_db()
    client = TestClient(app)
    operator = _login(client, "operator@acme.ai")
    analyst = _login(client, "analyst@acme.ai")
    queued = _create_refund_approval(client, operator)
    approval_id = queued["approval"]["approval_id"]
    past = (datetime.now(timezone.utc) - timedelta(seconds=1)).isoformat()
    with get_conn() as conn:
        conn.execute(
            "UPDATE approval_requests SET status = 'pending', expires_at = ? WHERE id = ?",
            (past, approval_id),
        )
    listed = client.get("/api/approvals", headers=analyst)
    assert listed.status_code == 200
    item = [i for i in listed.json()["items"] if i["id"] == approval_id][0]
    assert item["status"] == "expired"
    assert item["updated_at"]
    assert item["execution_result"] is None
    assert item["idempotency_key"]
    assert not (item["status"] == "approved")
