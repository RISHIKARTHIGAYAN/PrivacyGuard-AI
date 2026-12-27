"""Phase 12.1 Stage 6 — Isolated database migration and constraint tests."""

import sqlite3
from pathlib import Path

import pytest

from backend.db import get_conn, init_db, utc_now_iso


def test_fresh_db_and_repeated_init_preserve_counts(tmp_path: Path):
    db_file = tmp_path / "fresh_121.db"
    init_db(db_file)
    with get_conn(db_file) as conn:
        t1 = conn.execute("SELECT COUNT(*) AS c FROM tenants").fetchone()["c"]
        p1 = conn.execute("SELECT COUNT(*) AS c FROM policies").fetchone()["c"]
        v1 = conn.execute("SELECT COUNT(*) AS c FROM policy_versions").fetchone()["c"]

    init_db(db_file)
    with get_conn(db_file) as conn:
        t2 = conn.execute("SELECT COUNT(*) AS c FROM tenants").fetchone()["c"]
        p2 = conn.execute("SELECT COUNT(*) AS c FROM policies").fetchone()["c"]
        v2 = conn.execute("SELECT COUNT(*) AS c FROM policy_versions").fetchone()["c"]

    assert t1 == t2 == 2
    assert p1 == p2
    assert v1 == v2


def test_approval_idempotency_unique_constraint_enforced(tmp_path: Path):
    db_file = tmp_path / "idem_121.db"
    init_db(db_file)
    now = utc_now_iso()
    with get_conn(db_file) as conn:
        conn.execute(
            """INSERT INTO approval_requests
               (id, tenant_id, tool_name, arguments_json, requested_by, idempotency_key,
                status, expires_at, created_at, updated_at)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            ("apr_1", "ten_acme", "issue_refund", "{}", "operator@acme.ai", "key-1", "pending", now, now, now),
        )
        conn.execute(
            """INSERT INTO approval_idempotency
               (id, tenant_id, idempotency_key, approval_id, tool_name, status, created_at, updated_at)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
            ("idm_1", "ten_acme", "key-1", "apr_1", "issue_refund", "pending", now, now),
        )
        with pytest.raises(sqlite3.IntegrityError):
            conn.execute(
                """INSERT INTO approval_idempotency
                   (id, tenant_id, idempotency_key, approval_id, tool_name, status, created_at, updated_at)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
                ("idm_2", "ten_acme", "key-1", "apr_1", "issue_refund", "pending", now, now),
            )
