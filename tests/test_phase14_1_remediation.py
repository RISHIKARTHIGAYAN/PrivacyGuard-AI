"""Phase 14.1 — Readiness Accuracy, Forced-RLS Login & Dependency Consistency Tests."""

from __future__ import annotations

import json
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest
from fastapi.testclient import TestClient

import backend.health as health_mod
import backend.main as main_mod
from backend.auth import hash_password
from backend.database import DatabaseConfig
from backend.rate_limit import InMemoryRateLimiter


REPO_ROOT = Path(__file__).resolve().parents[1]
DEMO_PW = "PrivacyGuard!2026"


class _FakeRedisLimiter:
    backend_name = "redis"

    def __init__(self, healthy: bool = True) -> None:
        self._healthy = healthy

    def ping(self) -> bool:
        return self._healthy

    def check(self, *args, **kwargs):
        raise RuntimeError("not used in readiness tests")

    def close(self) -> None:
        pass


@pytest.fixture(autouse=True)
def _fresh_rate_limiter(monkeypatch):
    monkeypatch.setattr(main_mod, "_rate_limiter", InMemoryRateLimiter())


@pytest.fixture
def client() -> TestClient:
    with TestClient(main_mod.app) as c:
        yield c


def test_readiness_sqlite_in_memory_and_mock_provider(client: TestClient, monkeypatch):
    monkeypatch.setenv("LLM_PROVIDER", "mock")
    monkeypatch.delenv("GROQ_API_KEY", raising=False)
    resp = client.get("/api/health/ready")
    assert resp.status_code == 200
    body = resp.json()
    assert body["status"] == "ready"
    assert body["service"] == "privacyguard-ai-gateway"
    assert "environment" in body
    assert body["database"] == {"status": "healthy", "engine": "sqlite"}
    assert body["rate_limiter"] == {
        "status": "healthy",
        "backend": "in_memory_dev",
        "fail_closed": False,
    }
    assert body["provider"] == {
        "name": "mock",
        "mode": "simulated",
        "api_key_configured": False,
    }


def test_readiness_postgres_redis_and_groq_config(client: TestClient, monkeypatch):
    fake_secret = "gsk_unit_test_secret_never_exposed_12345"
    monkeypatch.setenv("LLM_PROVIDER", "groq")
    monkeypatch.setenv("GROQ_API_KEY", fake_secret)

    pg_cfg = DatabaseConfig(backend="postgresql", redacted_target="postgresql+psycopg://***:***@postgres:5432/privacyguard")
    fake_conn = MagicMock()
    fake_conn.__enter__.return_value = fake_conn
    fake_conn.__exit__.return_value = False
    fake_conn.execute.return_value.fetchone.return_value = (1,)

    with (
        patch.object(health_mod, "resolve_database_config", return_value=pg_cfg),
        patch.object(health_mod, "get_conn", return_value=fake_conn),
        patch.object(main_mod, "_rate_limiter", _FakeRedisLimiter(healthy=True)),
    ):
        resp = client.get("/api/health/ready")

    assert resp.status_code == 200
    body = resp.json()
    assert body["status"] == "ready"
    assert body["database"] == {"status": "healthy", "engine": "postgresql"}
    assert body["rate_limiter"] == {
        "status": "healthy",
        "backend": "redis",
        "fail_closed": True,
    }
    assert body["provider"] == {
        "name": "groq",
        "mode": "real",
        "api_key_configured": True,
    }
    assert fake_secret not in json.dumps(body)


def test_readiness_503_on_redis_down_liveness_stays_200(client: TestClient):
    with patch.object(main_mod, "_rate_limiter", _FakeRedisLimiter(healthy=False)):
        ready = client.get("/api/health/ready")
        live = client.get("/api/health/live")
    assert ready.status_code == 503
    assert ready.json()["status"] == "not_ready"
    assert ready.json()["rate_limiter"]["status"] == "unhealthy"
    assert live.status_code == 200
    assert live.json()["status"] == "alive"


def test_readiness_503_on_database_down_liveness_stays_200(client: TestClient):
    with patch.object(health_mod, "get_conn", side_effect=RuntimeError("db down secret")):
        ready = client.get("/api/health/ready")
        live = client.get("/api/health/live")
    assert ready.status_code == 503
    assert ready.json()["status"] == "not_ready"
    assert ready.json()["database"]["status"] == "unhealthy"
    assert "db down secret" not in ready.text
    assert live.status_code == 200
    assert live.json()["status"] == "alive"


def test_login_binds_tenant_id_for_writes_sqlite(client: TestClient):
    seen_tenant_ids: list[str | None] = []
    real_get_conn = main_mod.get_conn

    def spy_get_conn(*args, **kwargs):
        seen_tenant_ids.append(kwargs.get("tenant_id"))
        return real_get_conn(*args, **kwargs)

    with patch.object(main_mod, "get_conn", side_effect=spy_get_conn):
        resp = client.post(
            "/api/auth/login",
            json={"email": "admin@privacyguard.ai", "password": DEMO_PW},
        )
    assert resp.status_code == 200
    # First call looks up by globally unique email; second call updates last_login_at + audit_logs with tenant_id bound.
    assert seen_tenant_ids == [None, "ten_acme"]


def test_login_uses_security_definer_lookup_on_postgres(client: TestClient):
    pg_cfg = DatabaseConfig(backend="postgresql", redacted_target="postgresql+psycopg://***:***@postgres:5432/privacyguard")
    pw_hash = hash_password(DEMO_PW)
    executed_sql: list[tuple[str, str | None]] = []

    class _FakeConn:
        def __init__(self, tenant_id: str | None) -> None:
            self.tenant_id = tenant_id

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

        def execute(self, sql: str, params=()):
            executed_sql.append((sql.strip(), self.tenant_id))
            res = MagicMock()
            if "auth_lookup_user_by_email" in sql:
                res.fetchall.return_value = [
                    {
                        "id": "usr_pg_1",
                        "tenant_id": "ten_pg",
                        "email": "pg@example.com",
                        "full_name": "PG User",
                        "password_hash": pw_hash,
                        "role": "tenant_admin",
                        "status": "active",
                        "tenant_name": "PG Tenant",
                        "tenant_slug": "pg-tenant",
                        "tenant_status": "active",
                    }
                ]
            else:
                res.fetchall.return_value = []
            return res

    with (
        patch.object(main_mod, "resolve_database_config", return_value=pg_cfg),
        patch.object(main_mod, "get_conn", side_effect=lambda *a, tenant_id=None, **kw: _FakeConn(tenant_id)),
    ):
        resp = client.post(
            "/api/auth/login",
            json={"email": "pg@example.com", "password": DEMO_PW},
        )

    assert resp.status_code == 200
    assert any("public.auth_lookup_user_by_email" in sql and tid is None for sql, tid in executed_sql)
    assert any(sql.startswith("UPDATE users SET last_login_at") and tid == "ten_pg" for sql, tid in executed_sql)
    assert any("INSERT INTO audit_logs" in sql and tid == "ten_pg" for sql, tid in executed_sql)
    assert "password_hash" not in json.dumps(resp.json())


def test_auth_lookup_migration_security_properties():
    sql_path = REPO_ROOT / "backend" / "migrations" / "003_auth_lookup_function.sql"
    sql = sql_path.read_text(encoding="utf-8")
    assert "SECURITY DEFINER" in sql
    assert "SET search_path = pg_catalog, public" in sql
    assert "REVOKE ALL ON FUNCTION public.auth_lookup_user_by_email(text) FROM PUBLIC" in sql
    assert "GRANT EXECUTE ON FUNCTION public.auth_lookup_user_by_email(text) TO privacyguard_app" in sql
    assert "LIMIT 2" in sql
    assert "tenant_status" in sql
    assert "EXECUTE format" not in sql


def test_login_fails_closed_on_ambiguous_duplicate_email(client: TestClient):
    pg_cfg = DatabaseConfig(backend="postgresql", redacted_target="postgresql+psycopg://***:***@postgres:5432/privacyguard")
    pw_hash = hash_password(DEMO_PW)

    class _DupConn:
        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

        def execute(self, sql: str, params=()):
            res = MagicMock()
            res.fetchall.return_value = [
                {"id": "u1", "tenant_id": "t1", "email": "a@x.com", "full_name": "A", "password_hash": pw_hash, "role": "viewer", "status": "active", "tenant_name": "T1", "tenant_slug": "t1", "tenant_status": "active"},
                {"id": "u2", "tenant_id": "t2", "email": "A@x.com", "full_name": "A", "password_hash": pw_hash, "role": "viewer", "status": "active", "tenant_name": "T2", "tenant_slug": "t2", "tenant_status": "active"},
            ]
            return res

    with (
        patch.object(main_mod, "resolve_database_config", return_value=pg_cfg),
        patch.object(main_mod, "get_conn", return_value=_DupConn()),
    ):
        resp = client.post("/api/auth/login", json={"email": "a@x.com", "password": DEMO_PW})
    assert resp.status_code == 401


def test_login_rejects_inactive_tenant(client: TestClient):
    pg_cfg = DatabaseConfig(backend="postgresql", redacted_target="postgresql+psycopg://***:***@postgres:5432/privacyguard")
    pw_hash = hash_password(DEMO_PW)

    class _InactiveTenantConn:
        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

        def execute(self, sql: str, params=()):
            res = MagicMock()
            res.fetchall.return_value = [
                {"id": "u1", "tenant_id": "t1", "email": "a@x.com", "full_name": "A", "password_hash": pw_hash, "role": "viewer", "status": "active", "tenant_name": "T1", "tenant_slug": "t1", "tenant_status": "suspended"},
            ]
            return res

    with (
        patch.object(main_mod, "resolve_database_config", return_value=pg_cfg),
        patch.object(main_mod, "get_conn", return_value=_InactiveTenantConn()),
    ):
        resp = client.post("/api/auth/login", json={"email": "a@x.com", "password": DEMO_PW})
    assert resp.status_code == 403
    assert "inactive" in resp.text.lower()


def test_requirements_and_dockerfile_include_fastapi_uvicorn():
    reqs = (REPO_ROOT / "requirements.txt").read_text(encoding="utf-8").lower()
    dockerfile = (REPO_ROOT / "Dockerfile.backend").read_text(encoding="utf-8")
    assert "fastapi" in reqs
    assert "uvicorn" in reqs
    assert "RUN pip install --no-cache-dir -r requirements.txt\n" in dockerfile


def test_migration_004_least_privilege_owner_invariants():
    sql = (REPO_ROOT / "backend" / "migrations" / "004_auth_lookup_least_privilege.sql").read_text(encoding="utf-8")
    assert "CREATE ROLE privacyguard_auth_lookup" in sql
    assert "NOLOGIN" in sql
    assert "NOSUPERUSER" in sql
    assert "NOCREATEDB" in sql
    assert "NOCREATEROLE" in sql
    assert "NOINHERIT" in sql
    assert "BYPASSRLS" in sql
    assert "GRANT SELECT (id, tenant_id, email, full_name, password_hash, role, status)" in sql
    assert "GRANT SELECT (id, name, slug, status)" in sql
    assert "ALTER FUNCTION public.auth_lookup_user_by_email(text) OWNER TO privacyguard_auth_lookup" in sql
    assert "REVOKE ALL ON FUNCTION public.auth_lookup_user_by_email(text) FROM PUBLIC" in sql
    assert "GRANT EXECUTE ON FUNCTION public.auth_lookup_user_by_email(text) TO privacyguard_app" in sql
    assert "pg_has_role('privacyguard_app', 'privacyguard_auth_lookup', 'MEMBER')" in sql
    assert "search_path=pg_catalog, public" in sql
