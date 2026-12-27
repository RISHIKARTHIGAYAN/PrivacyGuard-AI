"""Initial PrivacyGuard AI schema and PostgreSQL RLS activation.

Revision ID: 0001_initial_schema
Revises:
Create Date: 2026-12-26
"""

from __future__ import annotations

from pathlib import Path

from alembic import op
from sqlalchemy import text

revision = "0001_initial_schema"
down_revision = None
branch_labels = None
depends_on = None


def upgrade() -> None:
    from backend.db import SCHEMA_SQL

    bind = op.get_bind()
    for statement in SCHEMA_SQL.split(";"):
        stmt = statement.strip()
        if stmt:
            bind.execute(text(stmt))

    if bind.dialect.name == "postgresql":
        rls_sql_path = Path(__file__).resolve().parents[2] / "backend" / "migrations" / "001_postgres_rls.sql"
        if rls_sql_path.is_file():
            bind.execute(text(rls_sql_path.read_text(encoding="utf-8")))


def downgrade() -> None:
    # Deliberately non-destructive: never auto-drop production tenant data.
    pass
