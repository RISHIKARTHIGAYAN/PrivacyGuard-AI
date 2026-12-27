"""Phase 13.1.4 — Runtime identity separation, tenant context, and pool hardening tests."""

from __future__ import annotations

import pytest

from backend.database import (
    PgConnectionAdapter,
    resolve_database_config,
    resolve_migration_database_url,
)
from backend.db import dispose_pg_engine, get_tenant_conn
from backend.health import database_health


def test_runtime_rejects_admin_role_usernames_in_production():
    for admin_user in ("privacyguard", "postgres", "root"):
        with pytest.raises(RuntimeError, match="restricted application role"):
            resolve_database_config(
                env="production",
                database_url=f"postgresql+psycopg://{admin_user}:StrongPass!1@postgres:5432/privacyguard",
            )


def test_runtime_accepts_restricted_role_in_production():
    cfg = resolve_database_config(
        env="production",
        database_url="postgresql+psycopg://privacyguard_app:StrongPass!1@postgres:5432/privacyguard",
    )
    assert cfg.backend == "postgresql"
    assert "StrongPass!1" not in cfg.redacted_target
    assert "privacyguard_app" not in cfg.redacted_target


def test_runtime_rejects_matching_migration_url(monkeypatch):
    shared_url = "postgresql+psycopg://privacyguard_app:StrongPass!1@postgres:5432/privacyguard"
    monkeypatch.setenv("MIGRATION_DATABASE_URL", shared_url)
    with pytest.raises(RuntimeError, match="must not match MIGRATION_DATABASE_URL"):
        resolve_database_config(env="production", database_url=shared_url)


def test_migration_url_prefers_explicit_env_and_fails_closed():
    mig = "postgresql+psycopg://privacyguard:AdminPass!1@postgres:5432/privacyguard"
    app = "postgresql+psycopg://privacyguard_app:AppPass!1@postgres:5432/privacyguard"
    assert resolve_migration_database_url(migration_url=mig, database_url=app) == mig
    assert resolve_migration_database_url(migration_url="", database_url=app) == app
    with pytest.raises(RuntimeError, match="MIGRATION_DATABASE_URL or DATABASE_URL"):
        resolve_migration_database_url(migration_url="", database_url="")
    with pytest.raises(RuntimeError, match="Invalid MIGRATION_DATABASE_URL"):
        resolve_migration_database_url(migration_url="sqlite:///local.db", database_url="")


def test_get_tenant_conn_rejects_empty_tenant_id():
    with pytest.raises(ValueError, match="non-empty"):
        with get_tenant_conn("   "):
            pass


def test_pg_adapter_sets_transaction_local_tenant_context():
    recorded: list[tuple[str, dict]] = []

    class FakeConn:
        def execute(self, stmt, params=None):
            recorded.append((str(stmt), dict(params or {})))

    adapter = PgConnectionAdapter(FakeConn(), tenant_id="ten_alpha")
    assert len(recorded) == 1
    assert "set_config('app.tenant_id', :tid, true)" in recorded[0][0]
    assert recorded[0][1] == {"tid": "ten_alpha"}

    # BEGIN IMMEDIATE / PRAGMA are safe no-ops on PostgreSQL
    res = adapter.execute("BEGIN IMMEDIATE")
    assert res.rowcount == 0
    assert res.fetchall() == []


def test_database_health_reports_actual_backend_engine():
    health = database_health()
    assert health["status"] == "healthy"
    assert health["engine"] == "sqlite"


def test_dispose_pg_engine_is_idempotent():
    dispose_pg_engine()
    dispose_pg_engine()
