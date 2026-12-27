"""Phase 13.1.3 — Database selection and fail-closed configuration tests."""

import pytest

from backend.database import resolve_database_config


def test_dev_defaults_to_sqlite_when_database_url_unset():
    cfg = resolve_database_config(env="development", database_url="", db_path="data/test.db")
    assert cfg.backend == "sqlite"
    assert "sqlite:///" in cfg.redacted_target


def test_production_rejects_missing_or_sqlite_database_url():
    with pytest.raises(RuntimeError, match="DATABASE_URL must be configured"):
        resolve_database_config(env="production", database_url="")

    with pytest.raises(RuntimeError, match="SQLite is not permitted"):
        resolve_database_config(env="production", database_url="sqlite:///local.db")


def test_postgresql_url_validates_and_redacts_credentials():
    secret_pw = "SuperSecretPgPass123!"
    cfg = resolve_database_config(
        env="production",
        database_url=f"postgresql+psycopg://appuser:{secret_pw}@postgres:5432/privacyguard",
    )
    assert cfg.backend == "postgresql"
    assert secret_pw not in cfg.redacted_target
    assert "appuser" not in cfg.redacted_target
    assert "postgres:5432/privacyguard" in cfg.redacted_target


def test_unsupported_or_incomplete_database_url_fails_closed():
    with pytest.raises(RuntimeError, match="Unsupported DATABASE_URL scheme"):
        resolve_database_config(env="production", database_url="mysql://user:pass@host/db")

    with pytest.raises(RuntimeError, match="credentials are required"):
        resolve_database_config(env="production", database_url="postgresql://postgres:5432/privacyguard")


def test_translate_qmark_to_named_preserves_order():
    from backend.database import translate_qmark_to_named

    sql = "SELECT * FROM policies WHERE tenant_id = ? AND status = ?"
    assert translate_qmark_to_named(sql) == "SELECT * FROM policies WHERE tenant_id = :p0 AND status = :p1"
    assert translate_qmark_to_named("SELECT 1") == "SELECT 1"


def test_restricted_app_role_sql_is_least_privilege():
    from pathlib import Path

    sql = Path("backend/migrations/002_create_restricted_app_role.sql").read_text(encoding="utf-8")
    assert "NOSUPERUSER NOBYPASSRLS NOCREATEROLE NOCREATEDB" in sql
    assert "ALL TABLES IN SCHEMA public" not in sql
    assert "ALTER DEFAULT PRIVILEGES" not in sql
    assert "current_setting('privacyguard.app_role_password'" not in sql
    assert "REVOKE ALL ON TABLE public.alembic_version FROM privacyguard_app" in sql
    assert "GRANT SELECT ON TABLE public.tenants TO privacyguard_app" in sql
