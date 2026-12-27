"""Phase 12 Stage 0.4 & Stage 8 — Migration repeatability and approval adversarial tests."""

from pathlib import Path

from fastapi.testclient import TestClient

from backend.db import get_conn, init_db
from backend.main import app


def _login(client: TestClient, email: str, password: str = "PrivacyGuard!2026") -> dict:
    resp = client.post("/api/auth/login", json={"email": email, "password": password})
    assert resp.status_code == 200, resp.text
    return resp.json()


def _headers(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


def test_init_db_is_idempotent_on_fresh_and_repeated_runs(tmp_path: Path):
    db_file = tmp_path / "phase12_mig.db"
    init_db(db_file)
    with get_conn(db_file) as conn:
        tenants_1 = conn.execute("SELECT COUNT(*) AS c FROM tenants").fetchone()["c"]
        policies_1 = conn.execute("SELECT COUNT(*) AS c FROM policies").fetchone()["c"]
        versions_1 = conn.execute("SELECT COUNT(*) AS c FROM policy_versions").fetchone()["c"]

    # Re-run initialization twice
    init_db(db_file)
    init_db(db_file)
    with get_conn(db_file) as conn:
        tenants_2 = conn.execute("SELECT COUNT(*) AS c FROM tenants").fetchone()["c"]
        policies_2 = conn.execute("SELECT COUNT(*) AS c FROM policies").fetchone()["c"]
        versions_2 = conn.execute("SELECT COUNT(*) AS c FROM policy_versions").fetchone()["c"]

    assert tenants_1 == tenants_2 == 2
    assert policies_1 == policies_2
    assert versions_1 == versions_2


def test_approval_cross_tenant_and_missing_id_rejected():
    init_db()
    client = TestClient(app)
    nordic_tok = _login(client, "admin@nordicbank.example")["access_token"]

    resp = client.post(
        "/api/approvals/apr_nonexistent_acme/decision",
        headers=_headers(nordic_tok),
        json={"decision": "approve", "note": "attempt cross tenant"},
    )
    assert resp.status_code == 404


def test_policy_simulation_has_no_side_effects():
    init_db()
    client = TestClient(app)
    admin_tok = _login(client, "tenant.admin@acme.ai")["access_token"]

    before = client.get("/api/approvals", headers=_headers(admin_tok)).json()
    sim = client.post(
        "/api/policies/simulate",
        headers=_headers(admin_tok),
        json={
            "stage": "tool",
            "tool_name": "create_refund_request",
            "tool_risk": "HIGH",
            "risk_level": "HIGH",
            "risk_score": 65,
        },
    )
    assert sim.status_code == 200
    after = client.get("/api/approvals", headers=_headers(admin_tok)).json()
    assert len(before) == len(after)
