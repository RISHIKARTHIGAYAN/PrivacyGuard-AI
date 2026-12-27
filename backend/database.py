"""Centralized database selection and PostgreSQL pool configuration.

Guarantees:
- Explicit SQLite or PostgreSQL selection.
- Non-development environments require a valid PostgreSQL DATABASE_URL.
- Never silently falls back to SQLite when PostgreSQL is configured or required.
- Never logs or includes credentials in errors or diagnostic summaries.
"""

from __future__ import annotations

import os
from dataclasses import dataclass
from urllib.parse import urlparse

_DEV_ENVIRONMENTS = {"development", "dev", "local", "test"}
_PG_SCHEMES = {"postgresql", "postgresql+psycopg", "postgresql+psycopg2", "postgres"}
_ADMIN_RUNTIME_USERNAMES = {"postgres", "privacyguard", "root"}


@dataclass(frozen=True)
class DatabaseConfig:
    backend: str  # "sqlite" | "postgresql"
    redacted_target: str
    pool_size: int = 5
    max_overflow: int = 5
    pool_recycle_seconds: int = 1800


def _redact_url(url: str) -> str:
    parsed = urlparse(url)
    host = parsed.hostname or ""
    port = f":{parsed.port}" if parsed.port else ""
    db = parsed.path or ""
    return f"{parsed.scheme}://***:***@{host}{port}{db}"


def resolve_migration_database_url(
    *,
    migration_url: str | None = None,
    database_url: str | None = None,
) -> str:
    """Resolve the administrative/migration database URL for Alembic.

    Prefers MIGRATION_DATABASE_URL so runtime DATABASE_URL can remain strictly
    scoped to the restricted privacyguard_app role.
    """
    mig = (migration_url if migration_url is not None else os.getenv("MIGRATION_DATABASE_URL", "")).strip()
    if mig:
        parsed = urlparse(mig)
        if (parsed.scheme or "").lower() not in _PG_SCHEMES or not parsed.hostname or not parsed.path or parsed.path == "/":
            raise RuntimeError("Invalid MIGRATION_DATABASE_URL: valid PostgreSQL URL with hostname and database is required.")
        return mig
    fallback = (database_url if database_url is not None else os.getenv("DATABASE_URL", "")).strip()
    if not fallback:
        raise RuntimeError("MIGRATION_DATABASE_URL or DATABASE_URL must be set to run Alembic migrations.")
    return fallback


def resolve_database_config(
    *,
    env: str | None = None,
    database_url: str | None = None,
    db_path: str | None = None,
    require_restricted_role: bool | None = None,
) -> DatabaseConfig:
    active_env = (env if env is not None else os.getenv("PRIVACYGUARD_ENV", "development")).strip().lower() or "development"
    raw_url = (database_url if database_url is not None else os.getenv("DATABASE_URL", "")).strip()
    is_prod = active_env not in _DEV_ENVIRONMENTS
    enforce_restricted = is_prod if require_restricted_role is None else require_restricted_role

    if raw_url:
        parsed = urlparse(raw_url)
        scheme = (parsed.scheme or "").lower()
        if scheme in _PG_SCHEMES:
            if not parsed.hostname or not parsed.path or parsed.path == "/":
                raise RuntimeError("Invalid PostgreSQL DATABASE_URL: hostname and database name are required.")
            if not parsed.username:
                raise RuntimeError("Invalid PostgreSQL DATABASE_URL: credentials are required.")
            if enforce_restricted and parsed.username.lower() in _ADMIN_RUNTIME_USERNAMES:
                raise RuntimeError(
                    "Runtime DATABASE_URL must use a restricted application role (e.g. privacyguard_app), not an administrative role."
                )
            mig_env = os.getenv("MIGRATION_DATABASE_URL", "").strip()
            if enforce_restricted and mig_env and raw_url == mig_env:
                raise RuntimeError(
                    "Runtime DATABASE_URL must not match MIGRATION_DATABASE_URL."
                )
            return DatabaseConfig(
                backend="postgresql",
                redacted_target=_redact_url(raw_url),
                pool_size=int(os.getenv("DB_POOL_SIZE", "5")),
                max_overflow=int(os.getenv("DB_MAX_OVERFLOW", "5")),
            )
        if scheme == "sqlite":
            if is_prod:
                raise RuntimeError("SQLite is not permitted in non-development environments; configure PostgreSQL DATABASE_URL.")
            return DatabaseConfig(backend="sqlite", redacted_target=raw_url)
        raise RuntimeError(f"Unsupported DATABASE_URL scheme: {scheme!r}")

    if is_prod:
        raise RuntimeError("DATABASE_URL must be configured with PostgreSQL in non-development environments.")

    target = db_path or os.getenv("PRIVACYGUARD_DB_PATH", "data/privacyguard.db")
    return DatabaseConfig(backend="sqlite", redacted_target=f"sqlite:///{target}")


def create_pg_engine(database_url: str | None = None, *, env: str | None = None):
    """Create a bounded SQLAlchemy 2.x engine for PostgreSQL.

    Raises RuntimeError if PostgreSQL is not configured or URL is invalid.
    Never logs or echoes credentials.
    """
    cfg = resolve_database_config(env=env, database_url=database_url)
    if cfg.backend != "postgresql":
        raise RuntimeError("create_pg_engine requires a PostgreSQL DATABASE_URL.")
    raw_url = (database_url if database_url is not None else os.getenv("DATABASE_URL", "")).strip()
    from sqlalchemy import create_engine

    return create_engine(
        raw_url,
        pool_pre_ping=True,
        pool_size=cfg.pool_size,
        max_overflow=cfg.max_overflow,
        pool_recycle=cfg.pool_recycle_seconds,
        future=True,
    )


def translate_qmark_to_named(sql: str) -> str:
    """Convert DB-API '?' placeholders to SQLAlchemy ':p0, :p1, ...' style."""
    parts = sql.split("?")
    if len(parts) == 1:
        return sql
    out: list[str] = []
    for idx, part in enumerate(parts[:-1]):
        out.append(part)
        out.append(f":p{idx}")
    out.append(parts[-1])
    return "".join(out)


class PgResultAdapter:
    """Thin wrapper over SQLAlchemy CursorResult matching sqlite3.Cursor basics."""

    def __init__(self, result):
        self._result = result

    @property
    def rowcount(self) -> int:
        return self._result.rowcount

    def fetchone(self):
        row = self._result.mappings().fetchone()
        return dict(row) if row is not None else None

    def fetchall(self):
        return [dict(r) for r in self._result.mappings().fetchall()]


class PgConnectionAdapter:
    """SQLAlchemy 2.x PostgreSQL connection adapter matching get_conn() interface."""

    def __init__(self, conn, tenant_id: str | None = None):
        self._conn = conn
        self._tenant_id = None
        if tenant_id:
            self.set_tenant_context(tenant_id)

    def set_tenant_context(self, tenant_id: str) -> None:
        tid = (tenant_id or "").strip()
        if not tid:
            raise ValueError("tenant_id must be non-empty when setting transaction-local tenant context.")
        from sqlalchemy import text

        self._conn.execute(
            text("SELECT set_config('app.tenant_id', :tid, true)"),
            {"tid": tid},
        )
        self._tenant_id = tid

    def execute(self, sql: str, params=()):
        stripped = sql.strip().upper()
        if stripped.startswith("BEGIN IMMEDIATE") or stripped.startswith("PRAGMA "):
            return _NoOpResult()
        from sqlalchemy import text

        named_sql = translate_qmark_to_named(sql)
        bound = {f"p{i}": v for i, v in enumerate(params)} if params else {}
        return PgResultAdapter(self._conn.execute(text(named_sql), bound))

    def executemany(self, sql: str, seq_of_params):
        from sqlalchemy import text

        named_sql = translate_qmark_to_named(sql)
        bound = [{f"p{i}": v for i, v in enumerate(p)} for p in seq_of_params]
        if bound:
            self._conn.execute(text(named_sql), bound)
        return _NoOpResult()


class _NoOpResult:
    rowcount = 0

    def fetchone(self):
        return None

    def fetchall(self):
        return []
