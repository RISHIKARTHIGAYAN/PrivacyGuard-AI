"""Non-vacuous live PostgreSQL RLS & restricted-role verification suite.

Requires a dedicated isolated test database (NEVER run against primary DB):
  PRIVACYGUARD_PG_ADMIN_TEST_URL — admin/migration role URL (seeds & cleans up fixtures)
  PRIVACYGUARD_PG_TEST_URL       — restricted app role URL (runs all RLS assertions)

Recommended execution inside a one-off Docker backend container on the Compose network
using `postgres:5432` (no host port exposure required).
"""

from __future__ import annotations

import os
import uuid
from datetime import datetime, timezone

import psycopg
import pytest
from sqlalchemy import create_engine, text
from sqlalchemy.exc import DBAPIError

PG_ADMIN_URL = os.getenv("PRIVACYGUARD_PG_ADMIN_TEST_URL", "").strip()
PG_APP_URL = os.getenv("PRIVACYGUARD_PG_TEST_URL", "").strip()
PG_ADMIN_PW = os.getenv("PG_ADMIN_PW", "")
PG_APP_PW = os.getenv("PG_APP_PW", "")
PG_HOST = os.getenv("PRIVACYGUARD_PG_HOST", "postgres").strip() or "postgres"
PG_PORT = int(os.getenv("PRIVACYGUARD_PG_PORT", "5432").strip() or "5432")
PG_DB = os.getenv("PRIVACYGUARD_PG_DB", "privacyguard_rls_test").strip() or "privacyguard_rls_test"
PG_ADMIN_USER = os.getenv("PRIVACYGUARD_PG_ADMIN_USER", "privacyguard").strip() or "privacyguard"
PG_APP_USER = os.getenv("PRIVACYGUARD_PG_APP_USER", "privacyguard_app").strip() or "privacyguard_app"

_HAS_EXPLICIT_CREDS = bool(PG_ADMIN_PW and PG_APP_PW)
_HAS_URL_CREDS = bool(PG_ADMIN_URL and PG_APP_URL)

if _HAS_EXPLICIT_CREDS and _HAS_URL_CREDS:
    raise RuntimeError(
        "Conflicting PostgreSQL credential sources configured: set either "
        "PG_ADMIN_PW/PG_APP_PW or PRIVACYGUARD_PG_ADMIN_TEST_URL/PRIVACYGUARD_PG_TEST_URL, not both."
    )

pytestmark = pytest.mark.skipif(
    not (_HAS_EXPLICIT_CREDS or _HAS_URL_CREDS),
    reason=(
        "Set PG_ADMIN_PW and PG_APP_PW (preferred explicit psycopg params) or "
        "PRIVACYGUARD_PG_ADMIN_TEST_URL and PRIVACYGUARD_PG_TEST_URL for non-vacuous live RLS tests."
    ),
)


def _make_engine(role: str, **engine_kwargs):
    """Build a SQLAlchemy engine using explicit psycopg params when available."""
    if role not in ("admin", "app"):
        raise ValueError(f"Unsupported database role selector: {role!r}")

    if _HAS_EXPLICIT_CREDS:
        user = PG_ADMIN_USER if role == "admin" else PG_APP_USER
        password = PG_ADMIN_PW if role == "admin" else PG_APP_PW
        if not password:
            env_name = "PG_ADMIN_PW" if role == "admin" else "PG_APP_PW"
            raise RuntimeError(f"Missing required credential environment variable: {env_name}")

        def _creator():
            return psycopg.connect(
                host=PG_HOST,
                port=PG_PORT,
                dbname=PG_DB,
                user=user,
                password=password,
            )

        return create_engine("postgresql+psycopg://", creator=_creator, future=True, **engine_kwargs)

    url = PG_ADMIN_URL if role == "admin" else PG_APP_URL
    if not url:
        env_name = "PRIVACYGUARD_PG_ADMIN_TEST_URL" if role == "admin" else "PRIVACYGUARD_PG_TEST_URL"
        raise RuntimeError(f"Missing required credential environment variable: {env_name}")
    return create_engine(url, future=True, **engine_kwargs)

_RUN_ID = uuid.uuid4().hex[:8]
TENANT_A = f"ten_rls_a_{_RUN_ID}"
TENANT_B = f"ten_rls_b_{_RUN_ID}"
POLICY_A = f"pol_rls_a_{_RUN_ID}"
POLICY_B = f"pol_rls_b_{_RUN_ID}"


@pytest.fixture(scope="module")
def seeded_rls_fixtures():
    """Deterministically seed two unique tenants/policies on an isolated test DB only."""
    admin_engine = _make_engine("admin")
    with admin_engine.connect() as conn:
        db_name = conn.execute(text("SELECT current_database()")).scalar()
        if not db_name or db_name == "privacyguard" or "test" not in db_name.lower():
            admin_engine.dispose()
            pytest.fail(
                f"Refusing to run live RLS fixtures against non-test database: {db_name!r}. "
                "Use a dedicated database whose name contains 'test'."
            )

    now = datetime.now(timezone.utc).isoformat()
    created_policies: list[str] = []
    created_tenants: list[str] = []
    with admin_engine.begin() as conn:
        for tid, name, slug in [
            (TENANT_A, "RLS Test Tenant A", f"rls-test-a-{_RUN_ID}"),
            (TENANT_B, "RLS Test Tenant B", f"rls-test-b-{_RUN_ID}"),
        ]:
            conn.execute(
                text(
                    "INSERT INTO tenants (id, name, slug, plan, status, created_at) "
                    "VALUES (:id, :name, :slug, 'enterprise', 'active', :now)"
                ),
                {"id": tid, "name": name, "slug": slug, "now": now},
            )
            created_tenants.append(tid)
        for pid, tid, name in [
            (POLICY_A, TENANT_A, "RLS Policy A"),
            (POLICY_B, TENANT_B, "RLS Policy B"),
        ]:
            conn.execute(
                text(
                    "INSERT INTO policies "
                    "(id, tenant_id, name, description, decision, priority, status, version, "
                    "conditions_json, rules_json, stage, updated_by, created_at, updated_at) "
                    "VALUES (:id, :tid, :name, 'RLS test', 'block', 10, 'active', 1, "
                    "'{}', '[]', 'input', 'rls-fixture', :now, :now)"
                ),
                {"id": pid, "tid": tid, "name": name, "now": now},
            )
            created_policies.append(pid)
    try:
        yield {"tenant_a": TENANT_A, "tenant_b": TENANT_B, "policy_a": POLICY_A, "policy_b": POLICY_B}
    finally:
        with admin_engine.begin() as conn:
            if created_policies:
                conn.execute(text("DELETE FROM policies WHERE id = ANY(:ids)"), {"ids": created_policies})
            if created_tenants:
                conn.execute(text("DELETE FROM tenants WHERE id = ANY(:ids)"), {"ids": created_tenants})
        admin_engine.dispose()


def test_restricted_role_flags_and_identity():
    engine = _make_engine("app")
    try:
        with engine.connect() as conn:
            row = conn.execute(
                text(
                    "SELECT current_user, rolsuper, rolbypassrls, rolcreaterole, rolcreatedb "
                    "FROM pg_roles WHERE rolname = current_user"
                )
            ).fetchone()
            assert row is not None
            assert row[1] is False, "Application role must not be SUPERUSER"
            assert row[2] is False, "Application role must not have BYPASSRLS"
            assert row[3] is False, "Application role must not have CREATEROLE"
            assert row[4] is False, "Application role must not have CREATEDB"
    finally:
        engine.dispose()


def test_non_vacuous_read_isolation(seeded_rls_fixtures):
    engine = _make_engine("app", pool_size=1, max_overflow=0)
    try:
        # Tenant A must see POLICY_A and MUST NOT see POLICY_B
        with engine.begin() as conn:
            conn.execute(text("SELECT set_config('app.tenant_id', :tid, true)"), {"tid": TENANT_A})
            ids = {r[0] for r in conn.execute(text("SELECT id FROM policies")).fetchall()}
            assert POLICY_A in ids, "Tenant A must see its own seeded policy"
            assert POLICY_B not in ids, "Tenant A must not see Tenant B's policy"

        # Tenant B must see POLICY_B and MUST NOT see POLICY_A
        with engine.begin() as conn:
            conn.execute(text("SELECT set_config('app.tenant_id', :tid, true)"), {"tid": TENANT_B})
            ids = {r[0] for r in conn.execute(text("SELECT id FROM policies")).fetchall()}
            assert POLICY_B in ids, "Tenant B must see its own seeded policy"
            assert POLICY_A not in ids, "Tenant B must not see Tenant A's policy"

        # Missing tenant context after commit on reused pooled connection must return 0 rows
        with engine.begin() as conn:
            rows = conn.execute(text("SELECT id FROM policies")).fetchall()
            assert rows == [], "Missing tenant context must fail closed with 0 rows"
    finally:
        engine.dispose()


def test_cross_tenant_write_update_delete_blocked(seeded_rls_fixtures):
    engine = _make_engine("app")
    now = datetime.now(timezone.utc).isoformat()
    try:
        with engine.begin() as conn:
            conn.execute(text("SELECT set_config('app.tenant_id', :tid, true)"), {"tid": TENANT_A})
            # UPDATE Tenant B row must affect 0 rows
            upd = conn.execute(
                text("UPDATE policies SET name = 'Tampered' WHERE id = :pid"),
                {"pid": POLICY_B},
            )
            assert upd.rowcount == 0
            # DELETE Tenant B row must affect 0 rows
            dele = conn.execute(text("DELETE FROM policies WHERE id = :pid"), {"pid": POLICY_B})
            assert dele.rowcount == 0

        # INSERT Tenant B row under Tenant A context must raise RLS violation
        with pytest.raises(DBAPIError):
            with engine.begin() as conn:
                conn.execute(text("SELECT set_config('app.tenant_id', :tid, true)"), {"tid": TENANT_A})
                conn.execute(
                    text(
                        "INSERT INTO policies "
                        "(id, tenant_id, name, description, decision, priority, status, version, "
                        "conditions_json, rules_json, stage, updated_by, created_at, updated_at) "
                        "VALUES ('pol_rls_evil', :other_tid, 'Evil', '', 'allow', 1, 'active', 1, "
                        "'{}', '[]', 'input', 'evil', :now, :now)"
                    ),
                    {"other_tid": TENANT_B, "now": now},
                )
    finally:
        engine.dispose()


def test_context_does_not_leak_after_rollback(seeded_rls_fixtures):
    engine = _make_engine("app", pool_size=1, max_overflow=0)
    try:
        conn = engine.connect()
        trans = conn.begin()
        conn.execute(text("SELECT set_config('app.tenant_id', :tid, true)"), {"tid": TENANT_A})
        assert conn.execute(text("SELECT id FROM policies WHERE id = :p"), {"p": POLICY_A}).fetchone() is not None
        trans.rollback()
        conn.close()

        # Reacquire same pooled connection without setting tenant context
        with engine.begin() as conn2:
            assert conn2.execute(text("SELECT id FROM policies")).fetchall() == []
    finally:
        engine.dispose()
