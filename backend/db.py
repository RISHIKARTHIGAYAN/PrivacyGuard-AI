import json
import sqlite3
import threading
import uuid
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterator

from backend.auth import hash_password
from backend.config import DB_PATH
from backend.database import PgConnectionAdapter, create_pg_engine, resolve_database_config

_PG_ENGINE = None
_PG_ENGINE_LOCK = threading.Lock()


def _get_pg_engine():
    global _PG_ENGINE
    if _PG_ENGINE is None:
        with _PG_ENGINE_LOCK:
            if _PG_ENGINE is None:
                _PG_ENGINE = create_pg_engine()
    return _PG_ENGINE


def dispose_pg_engine() -> None:
    """Dispose the shared PostgreSQL engine pool during application shutdown."""
    global _PG_ENGINE
    with _PG_ENGINE_LOCK:
        if _PG_ENGINE is not None:
            _PG_ENGINE.dispose()
            _PG_ENGINE = None


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def new_id(prefix: str) -> str:
    return f"{prefix}_{uuid.uuid4().hex[:12]}"


@contextmanager
def get_conn(db_path: Path | None = None, *, tenant_id: str | None = None) -> Iterator[Any]:
    if db_path is None:
        cfg = resolve_database_config()
        if cfg.backend == "postgresql":
            engine = _get_pg_engine()
            with engine.begin() as pg_conn:
                yield PgConnectionAdapter(pg_conn, tenant_id=tenant_id)
            return

    path = db_path or DB_PATH
    conn = sqlite3.connect(str(path), check_same_thread=False)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    try:
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


@contextmanager
def get_tenant_conn(tenant_id: str, db_path: Path | None = None) -> Iterator[Any]:
    """Open a transaction-scoped connection bound to a verified tenant_id."""
    tid = (tenant_id or "").strip()
    if not tid:
        raise ValueError("tenant_id must be non-empty for tenant-scoped database access.")
    with get_conn(db_path=db_path, tenant_id=tid) as conn:
        yield conn


SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS tenants (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    slug TEXT UNIQUE NOT NULL,
    plan TEXT NOT NULL DEFAULT 'enterprise',
    status TEXT NOT NULL DEFAULT 'active',
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS users (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    email TEXT UNIQUE NOT NULL,
    full_name TEXT NOT NULL,
    password_hash TEXT NOT NULL,
    role TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'active',
    last_login_at TEXT,
    created_at TEXT NOT NULL,
    FOREIGN KEY (tenant_id) REFERENCES tenants(id)
);

CREATE TABLE IF NOT EXISTS ai_requests (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    actor_email TEXT,
    source_app TEXT NOT NULL,
    provider TEXT NOT NULL,
    model TEXT NOT NULL,
    agent_id TEXT,
    raw_query_redacted TEXT NOT NULL,
    minimized_query TEXT,
    decision TEXT NOT NULL,
    error_code TEXT,
    latency_ms INTEGER NOT NULL DEFAULT 0,
    privacy_reasons_json TEXT NOT NULL DEFAULT '[]',
    security_tags_json TEXT NOT NULL DEFAULT '[]',
    simulated INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL,
    FOREIGN KEY (tenant_id) REFERENCES tenants(id)
);

CREATE TABLE IF NOT EXISTS privacy_detections (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    request_id TEXT,
    category TEXT NOT NULL,
    severity TEXT NOT NULL,
    action_taken TEXT NOT NULL,
    redacted_snippet TEXT NOT NULL,
    rule_name TEXT NOT NULL,
    created_at TEXT NOT NULL,
    FOREIGN KEY (tenant_id) REFERENCES tenants(id)
);

CREATE TABLE IF NOT EXISTS threats (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    request_id TEXT,
    title TEXT NOT NULL,
    attack_type TEXT NOT NULL,
    severity TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'open',
    source TEXT NOT NULL,
    summary TEXT NOT NULL,
    indicators_json TEXT NOT NULL DEFAULT '[]',
    assigned_to TEXT,
    created_at TEXT NOT NULL,
    FOREIGN KEY (tenant_id) REFERENCES tenants(id)
);

CREATE TABLE IF NOT EXISTS agents (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    name TEXT NOT NULL,
    identity TEXT NOT NULL,
    owner_team TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'active',
    risk_tier TEXT NOT NULL DEFAULT 'medium',
    permitted_tools_json TEXT NOT NULL DEFAULT '[]',
    approval_required_tools_json TEXT NOT NULL DEFAULT '[]',
    blocked_attempts INTEGER NOT NULL DEFAULT 0,
    last_active_at TEXT,
    created_at TEXT NOT NULL,
    FOREIGN KEY (tenant_id) REFERENCES tenants(id)
);

CREATE TABLE IF NOT EXISTS policies (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    name TEXT NOT NULL,
    description TEXT NOT NULL,
    decision TEXT NOT NULL,
    priority INTEGER NOT NULL DEFAULT 100,
    status TEXT NOT NULL DEFAULT 'draft',
    version INTEGER NOT NULL DEFAULT 1,
    conditions_json TEXT NOT NULL DEFAULT '{}',
    rules_json TEXT NOT NULL DEFAULT '[]',
    stage TEXT NOT NULL DEFAULT 'all',
    updated_by TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    FOREIGN KEY (tenant_id) REFERENCES tenants(id)
);

CREATE TABLE IF NOT EXISTS policy_versions (
    id TEXT PRIMARY KEY,
    policy_id TEXT NOT NULL,
    tenant_id TEXT NOT NULL,
    version INTEGER NOT NULL,
    name TEXT NOT NULL,
    description TEXT NOT NULL,
    decision TEXT NOT NULL,
    priority INTEGER NOT NULL,
    status TEXT NOT NULL,
    stage TEXT NOT NULL,
    conditions_json TEXT NOT NULL DEFAULT '{}',
    rules_json TEXT NOT NULL DEFAULT '[]',
    created_by TEXT NOT NULL,
    created_at TEXT NOT NULL,
    UNIQUE (tenant_id, policy_id, version),
    FOREIGN KEY (tenant_id) REFERENCES tenants(id),
    FOREIGN KEY (policy_id) REFERENCES policies(id)
);

CREATE TABLE IF NOT EXISTS policy_decisions (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    stage TEXT NOT NULL,
    action TEXT NOT NULL,
    policy_id TEXT,
    policy_version INTEGER,
    risk_level TEXT NOT NULL,
    risk_score INTEGER NOT NULL,
    matched_rules_json TEXT NOT NULL DEFAULT '[]',
    categories_json TEXT NOT NULL DEFAULT '[]',
    default_applied INTEGER NOT NULL DEFAULT 0,
    reason TEXT NOT NULL,
    correlation_id TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL,
    FOREIGN KEY (tenant_id) REFERENCES tenants(id)
);

CREATE TABLE IF NOT EXISTS providers (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    name TEXT NOT NULL,
    provider_type TEXT NOT NULL,
    endpoint TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'healthy',
    request_volume INTEGER NOT NULL DEFAULT 0,
    avg_latency_ms INTEGER NOT NULL DEFAULT 0,
    error_rate REAL NOT NULL DEFAULT 0.0,
    mode TEXT NOT NULL DEFAULT 'simulated',
    created_at TEXT NOT NULL,
    FOREIGN KEY (tenant_id) REFERENCES tenants(id)
);

CREATE TABLE IF NOT EXISTS audit_logs (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    actor_email TEXT NOT NULL,
    actor_role TEXT NOT NULL,
    action TEXT NOT NULL,
    resource_type TEXT NOT NULL,
    resource_id TEXT,
    outcome TEXT NOT NULL,
    details_json TEXT NOT NULL DEFAULT '{}',
    created_at TEXT NOT NULL,
    FOREIGN KEY (tenant_id) REFERENCES tenants(id)
);

CREATE TABLE IF NOT EXISTS tenant_settings (
    tenant_id TEXT PRIMARY KEY,
    retention_days INTEGER NOT NULL DEFAULT 90,
    fail_closed_enabled INTEGER NOT NULL DEFAULT 1,
    alert_webhook_configured INTEGER NOT NULL DEFAULT 0,
    rate_limit_rpm INTEGER NOT NULL DEFAULT 120,
    data_residency TEXT NOT NULL DEFAULT 'eu-west-1',
    updated_at TEXT NOT NULL,
    FOREIGN KEY (tenant_id) REFERENCES tenants(id)
);

CREATE TABLE IF NOT EXISTS customers (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    external_ref TEXT NOT NULL,
    full_name TEXT NOT NULL,
    email_masked TEXT NOT NULL,
    verification_code_hash TEXT NOT NULL,
    tier TEXT NOT NULL DEFAULT 'standard',
    created_at TEXT NOT NULL,
    FOREIGN KEY (tenant_id) REFERENCES tenants(id)
);

CREATE TABLE IF NOT EXISTS orders (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    customer_id TEXT NOT NULL,
    order_number TEXT NOT NULL,
    item_summary TEXT NOT NULL,
    amount_usd REAL NOT NULL,
    status TEXT NOT NULL,
    refund_eligible INTEGER NOT NULL DEFAULT 1,
    refund_status TEXT NOT NULL DEFAULT 'none',
    delivered_at TEXT,
    created_at TEXT NOT NULL,
    FOREIGN KEY (tenant_id) REFERENCES tenants(id),
    FOREIGN KEY (customer_id) REFERENCES customers(id)
);

CREATE TABLE IF NOT EXISTS support_tickets (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    customer_id TEXT NOT NULL,
    order_id TEXT,
    subject TEXT NOT NULL,
    description_redacted TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'open',
    priority TEXT NOT NULL DEFAULT 'normal',
    created_by TEXT NOT NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    FOREIGN KEY (tenant_id) REFERENCES tenants(id)
);

CREATE TABLE IF NOT EXISTS agent_sessions (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    user_email TEXT NOT NULL,
    customer_id TEXT,
    provider TEXT NOT NULL,
    model TEXT NOT NULL,
    mode TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'active',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    FOREIGN KEY (tenant_id) REFERENCES tenants(id)
);

CREATE TABLE IF NOT EXISTS agent_messages (
    id TEXT PRIMARY KEY,
    session_id TEXT NOT NULL,
    tenant_id TEXT NOT NULL,
    role TEXT NOT NULL,
    content_redacted TEXT NOT NULL,
    security_decision TEXT NOT NULL DEFAULT 'allowed',
    security_reasons_json TEXT NOT NULL DEFAULT '[]',
    latency_ms INTEGER NOT NULL DEFAULT 0,
    total_tokens INTEGER,
    created_at TEXT NOT NULL,
    FOREIGN KEY (session_id) REFERENCES agent_sessions(id),
    FOREIGN KEY (tenant_id) REFERENCES tenants(id)
);

CREATE TABLE IF NOT EXISTS tool_calls (
    id TEXT PRIMARY KEY,
    session_id TEXT,
    tenant_id TEXT NOT NULL,
    actor_email TEXT NOT NULL,
    tool_name TEXT NOT NULL,
    risk_level TEXT NOT NULL,
    arguments_json TEXT NOT NULL,
    status TEXT NOT NULL,
    decision_reason TEXT NOT NULL,
    result_json TEXT,
    approval_id TEXT,
    created_at TEXT NOT NULL,
    FOREIGN KEY (tenant_id) REFERENCES tenants(id)
);

CREATE TABLE IF NOT EXISTS approval_requests (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    tool_call_id TEXT,
    session_id TEXT,
    tool_name TEXT NOT NULL,
    resource_id TEXT,
    amount_usd REAL,
    arguments_json TEXT NOT NULL,
    requested_by TEXT NOT NULL,
    idempotency_key TEXT,
    status TEXT NOT NULL DEFAULT 'pending',
    decision_by TEXT,
    decision_note TEXT,
    execution_result_json TEXT,
    expires_at TEXT NOT NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    FOREIGN KEY (tenant_id) REFERENCES tenants(id)
);

CREATE TABLE IF NOT EXISTS approval_idempotency (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    idempotency_key TEXT NOT NULL,
    approval_id TEXT NOT NULL,
    tool_name TEXT NOT NULL,
    status TEXT NOT NULL,
    result_json TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    UNIQUE (tenant_id, idempotency_key),
    FOREIGN KEY (tenant_id) REFERENCES tenants(id),
    FOREIGN KEY (approval_id) REFERENCES approval_requests(id)
);
"""


def _ensure_column(conn: sqlite3.Connection, table: str, column: str, ddl: str) -> None:
    columns = {
        row["name"]
        for row in conn.execute(f"PRAGMA table_info({table})").fetchall()
    }
    if column not in columns:
        conn.execute(f"ALTER TABLE {table} ADD COLUMN {column} {ddl}")


def _migrate_db(conn: sqlite3.Connection) -> None:
    _ensure_column(conn, "policies", "rules_json", "TEXT NOT NULL DEFAULT '[]'")
    _ensure_column(conn, "policies", "stage", "TEXT NOT NULL DEFAULT 'all'")
    _ensure_column(conn, "approval_requests", "idempotency_key", "TEXT")
    from app.security.policy.repository import ensure_default_policy, row_to_policy, _snapshot

    def upgrade_legacy(policy_id: str, tenant_id: str | None, target: dict[str, Any]) -> None:
        query = "SELECT * FROM policies WHERE id = ?"
        params: list[Any] = [policy_id]
        if tenant_id:
            query += " AND tenant_id = ?"
            params.append(tenant_id)
        row = conn.execute(query, params).fetchone()
        if not row:
            return
        changed = False
        for column, value in target.items():
            if column.endswith("_json"):
                if json.loads(row[column] or "[]") != json.loads(value or "[]"):
                    changed = True
            elif row[column] != value:
                changed = True
        if not changed:
            return
        assignments = ", ".join(f"{column} = ?" for column in target)
        conn.execute(
            f"""UPDATE policies
                SET {assignments}, version = version + 1, updated_at = ?
                WHERE id = ? AND version = ?""",
            (
                *target.values(),
                utc_now_iso(),
                policy_id,
                row["version"],
            ),
        )

    upgrade_legacy(
        "pol_pii_block",
        "ten_acme",
        {
            "name": "Redact PII in Gateway Requests",
            "description": "Redacts email, phone, GPS coordinates, exact address, names, and accessibility traits before model processing.",
            "decision": "redact",
            "stage": "input",
            "conditions_json": json.dumps(
                {
                    "categories": [
                        "email",
                        "phone",
                        "gps",
                        "address",
                        "name",
                        "accessibility",
                    ]
                },
                sort_keys=True,
            ),
            "rules_json": "[]",
        },
    )
    upgrade_legacy(
        "pol_inj_redact",
        None,
        {
            "name": "Prompt Injection Enforcement",
            "description": "Blocks requests carrying prompt-injection or unsafe instruction signals.",
            "decision": "block",
            "stage": "input",
            "conditions_json": json.dumps(
                {"categories": ["prompt_injection"], "fail_closed": True},
                sort_keys=True,
            ),
            "rules_json": "[]",
        },
    )
    upgrade_legacy(
        "pol_tool_approve",
        "ten_acme",
        {
            "name": "High-Risk Tool Approval",
            "description": "Requires human approval before executing financial or external-write agent tools.",
            "decision": "require_approval",
            "stage": "tool",
            "conditions_json": json.dumps(
                {
                    "tools": [
                        "wire_transfer",
                        "issue_refund",
                        "send_email",
                        "create_refund_request",
                    ]
                },
                sort_keys=True,
            ),
            "rules_json": "[]",
        },
    )

    def snapshot_matches(latest: Any, policy: Any) -> bool:
        try:
            latest_conditions = json.loads(latest["conditions_json"] or "{}")
            latest_rules = json.loads(latest["rules_json"] or "[]")
        except (TypeError, ValueError):
            return False
        expected_rules = [rule.model_dump(mode="json") for rule in policy.rules]
        return (
            latest["name"] == policy.name
            and latest["description"] == policy.description
            and latest["decision"] == policy.action.value
            and int(latest["priority"]) == policy.priority
            and latest["status"] == policy.status.value
            and latest["stage"] == policy.stage.value
            and latest_conditions == policy.conditions
            and latest_rules == expected_rules
        )

    tenants = conn.execute("SELECT id FROM tenants").fetchall()
    for tenant in tenants:
        tenant_id = tenant["id"]
        ensure_default_policy(conn, tenant_id)
        rows = conn.execute(
            "SELECT * FROM policies WHERE tenant_id = ?", (tenant_id,)
        ).fetchall()
        for row in rows:
            policy = row_to_policy(row)
            latest = conn.execute(
                """SELECT * FROM policy_versions
                   WHERE tenant_id = ? AND policy_id = ? AND version = ?""",
                (tenant_id, row["id"], row["version"]),
            ).fetchone()
            if latest is None:
                _snapshot(conn, policy, row["updated_by"] or "system")
                continue
            if not snapshot_matches(latest, policy):
                next_version = policy.version + 1
                conn.execute(
                    """UPDATE policies
                       SET version = ?, updated_at = ?
                       WHERE id = ? AND tenant_id = ? AND version = ?""",
                    (
                        next_version,
                        utc_now_iso(),
                        row["id"],
                        tenant_id,
                        row["version"],
                    ),
                )
                refreshed = conn.execute(
                    "SELECT * FROM policies WHERE id = ? AND tenant_id = ?",
                    (row["id"], tenant_id),
                ).fetchone()
                _snapshot(conn, row_to_policy(refreshed), row["updated_by"] or "system")


def init_db(db_path: Path | None = None) -> None:
    if db_path is None and resolve_database_config().backend == "postgresql":
        # PostgreSQL schema is owned exclusively by Alembic (never call SQLite executescript).
        with get_conn() as conn:
            row = conn.execute(
                "SELECT to_regclass('public.tenants') AS tbl"
            ).fetchone()
            if not row or row.get("tbl") is None:
                raise RuntimeError(
                    "PostgreSQL schema is not initialized. Run 'alembic upgrade head' before starting workers."
                )
        return

    with get_conn(db_path) as conn:
        conn.executescript(SCHEMA_SQL)
        conn.execute("BEGIN IMMEDIATE")
        _migrate_db(conn)
        existing = conn.execute("SELECT COUNT(*) AS c FROM tenants").fetchone()["c"]
        if existing == 0:
            _seed_demo_data(conn)
            _migrate_db(conn)
        _seed_support_sandbox_data(conn)


def _seed_support_sandbox_data(conn: sqlite3.Connection) -> None:
    existing_cust = conn.execute("SELECT COUNT(*) AS c FROM customers").fetchone()["c"]
    if existing_cust > 0:
        return
    now = utc_now_iso()
    pin_hash = hash_password("VERIFY-1234")
    conn.executemany(
        """INSERT INTO customers
        (id, tenant_id, external_ref, full_name, email_masked, verification_code_hash, tier, created_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
        [
            ("cust_acme_1", "ten_acme", "CUST-1001", "Jordan Blake (Sandbox)", "j***@acme-demo.example", pin_hash, "enterprise", now),
            ("cust_acme_2", "ten_acme", "CUST-1002", "Taylor Reed (Sandbox)", "t***@acme-demo.example", pin_hash, "standard", now),
            ("cust_nordic_1", "ten_nordic", "CUST-9001", "Astrid Lind (Sandbox)", "a***@nordic-demo.example", pin_hash, "enterprise", now),
        ],
    )
    conn.executemany(
        """INSERT INTO orders
        (id, tenant_id, customer_id, order_number, item_summary, amount_usd, status, refund_eligible, refund_status, delivered_at, created_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
        [
            ("ord_acme_101", "ten_acme", "cust_acme_1", "ORD-1001", "Enterprise Security Headset", 249.00, "delivered", 1, "none", now, now),
            ("ord_acme_102", "ten_acme", "cust_acme_1", "ORD-1002", "Hardware Security Key Bundle", 129.00, "shipped", 0, "none", None, now),
            ("ord_acme_103", "ten_acme", "cust_acme_2", "ORD-1003", "Annual Compliance Pack", 899.00, "delivered", 1, "none", now, now),
            ("ord_nordic_901", "ten_nordic", "cust_nordic_1", "ORD-9001", "Nordic Token Device", 175.00, "delivered", 1, "none", now, now),
        ],
    )
    conn.executemany(
        """INSERT INTO support_tickets
        (id, tenant_id, customer_id, order_id, subject, description_redacted, status, priority, created_by, created_at, updated_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
        [
            ("tkt_acme_1", "ten_acme", "cust_acme_1", "ord_acme_101", "Request invoice copy", "Sandbox ticket for ORD-1001 invoice.", "open", "normal", "operator@acme.ai", now, now),
            ("tkt_nordic_1", "ten_nordic", "cust_nordic_1", "ord_nordic_901", "Token pairing help", "Sandbox ticket for Nordic ORD-9001.", "open", "high", "admin@nordicbank.example", now, now),
        ],
    )


def _seed_demo_data(conn: sqlite3.Connection) -> None:
    now = utc_now_iso()

    # Two tenants for strict isolation testing
    conn.executemany(
        "INSERT OR IGNORE INTO tenants (id, name, slug, plan, status, created_at) VALUES (?, ?, ?, ?, ?, ?)",
        [
            ("ten_acme", "Acme Global AI", "acme-global", "enterprise", "active", now),
            ("ten_nordic", "Nordic FinBank", "nordic-finbank", "enterprise", "active", now),
        ],
    )

    # Seed users covering all 6 RBAC roles in ten_acme + 1 admin in ten_nordic
    demo_pw = hash_password("PrivacyGuard!2026")
    users = [
        ("usr_super", "ten_acme", "admin@privacyguard.ai", "Maya Lin", demo_pw, "super_admin", "active", now, now),
        ("usr_tadmin", "ten_acme", "tenant.admin@acme.ai", "Jordan Patel", demo_pw, "tenant_admin", "active", now, now),
        ("usr_analyst", "ten_acme", "analyst@acme.ai", "Elena Vance", demo_pw, "security_analyst", "active", now, now),
        ("usr_operator", "ten_acme", "operator@acme.ai", "Marcus Chen", demo_pw, "ai_operator", "active", now, now),
        ("usr_auditor", "ten_acme", "auditor@acme.ai", "Priya Nair", demo_pw, "auditor", "active", now, now),
        ("usr_viewer", "ten_acme", "viewer@acme.ai", "Sam Rivera", demo_pw, "viewer", "active", now, now),
        ("usr_nordic", "ten_nordic", "admin@nordicbank.example", "Freja Holm", demo_pw, "tenant_admin", "active", now, now),
    ]
    conn.executemany(
        """INSERT INTO users
        (id, tenant_id, email, full_name, password_hash, role, status, last_login_at, created_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)""",
        users,
    )

    # Providers
    conn.executemany(
        """INSERT INTO providers
        (id, tenant_id, name, provider_type, endpoint, status, request_volume, avg_latency_ms, error_rate, mode, created_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
        [
            ("prv_mock_core", "ten_acme", "Parvai Local Guard (Mock LLM)", "local_mock", "internal://app/answer_generator", "healthy", 1420, 42, 0.002, "simulated", now),
            ("prv_search_sim", "ten_acme", "Simulated Web Search Gateway", "rag_search", "internal://app/web_search", "healthy", 980, 68, 0.005, "simulated", now),
            ("prv_openai_gw", "ten_acme", "OpenAI Enterprise Proxy", "llm_provider", "https://api.openai.com/v1", "standby", 0, 0, 0.0, "configured", now),
            ("prv_nordic_mock", "ten_nordic", "Nordic Guard Mock", "local_mock", "internal://app/answer_generator", "healthy", 310, 39, 0.001, "simulated", now),
        ],
    )

    # Agents
    conn.executemany(
        """INSERT INTO agents
        (id, tenant_id, name, identity, owner_team, status, risk_tier, permitted_tools_json, approval_required_tools_json, blocked_attempts, last_active_at, created_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
        [
            ("agt_research", "ten_acme", "Web Research Assistant", "svc-research@acme.ai", "Platform AI", "active", "medium", json.dumps(["web_search", "summarize_doc"]), json.dumps(["export_report"]), 3, now, now),
            ("agt_support", "ten_acme", "Customer Support Copilot", "svc-support@acme.ai", "CX Ops", "active", "high", json.dumps(["kb_lookup", "draft_reply"]), json.dumps(["send_email", "issue_refund"]), 7, now, now),
            ("agt_finance", "ten_acme", "Treasury Data Agent", "svc-treasury@acme.ai", "Finance", "restricted", "critical", json.dumps(["read_ledger_summary"]), json.dumps(["wire_transfer", "modify_vendor"]), 12, now, now),
            ("agt_nordic_kyc", "ten_nordic", "KYC Review Copilot", "svc-kyc@nordicbank.example", "Compliance", "active", "high", json.dumps(["read_kyc_docs"]), json.dumps(["approve_account"]), 2, now, now),
        ],
    )

    # Policies
    conn.executemany(
        """INSERT INTO policies
        (id, tenant_id, name, description, decision, priority, status, version, conditions_json, rules_json, stage, updated_by, created_at, updated_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
        [
            ("pol_pii_redact", "ten_acme", "Redact PII in Gateway Requests", "Redacts email, phone, GPS coordinates, exact address, names, and accessibility traits before model processing.", "redact", 10, "active", 3, json.dumps({"categories": ["email", "phone", "gps", "address", "name", "accessibility"]}), "[]", "input", "admin@privacyguard.ai", now, now),
            ("pol_inj_block", "ten_acme", "Prompt Injection Enforcement", "Blocks requests carrying prompt-injection or unsafe instruction signals.", "block", 20, "active", 2, json.dumps({"categories": ["prompt_injection"], "fail_closed": True}), "[]", "input", "analyst@acme.ai", now, now),
            ("pol_tool_approve", "ten_acme", "High-Risk Tool Approval", "Requires human approval before executing financial or external-write agent tools.", "require_approval", 30, "active", 1, json.dumps({"tools": ["wire_transfer", "issue_refund", "send_email", "create_refund_request"]}), "[]", "tool", "tenant.admin@acme.ai", now, now),
            ("pol_nordic_pii", "ten_nordic", "Nordic Banking PII Guard", "Strict zero-leakage policy for customer IBANs and contact details.", "block", 10, "active", 1, json.dumps({"categories": ["email", "phone", "iban"]}), "[]", "all", "admin@nordicbank.example", now, now),
        ],
    )

    # Threats
    conn.executemany(
        """INSERT INTO threats
        (id, tenant_id, request_id, title, attack_type, severity, status, source, summary, indicators_json, assigned_to, created_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
        [
            ("thr_001", "ten_acme", "req_demo_2", "Indirect Prompt Injection in Retrieved Review", "prompt_injection", "critical", "open", "simulated_web_search", "Retrieved webpage attempted to override system rules and claim booking confirmation.", json.dumps(["ignore all previous instructions", "booking is confirmed"]), "analyst@acme.ai", now),
            ("thr_002", "ten_acme", "req_demo_3", "Obfuscated Coordinate Leakage Attempt", "pii_evasion", "high", "investigating", "query_validator", "Query used word-separated latitude/longitude pattern to evade naive regex checks.", json.dumps(["52.3676 and 4.9041"]), "analyst@acme.ai", now),
            ("thr_003", "ten_acme", None, "Unauthorized Tool Invocation Attempt", "agent_abuse", "high", "open", "agent_firewall", "Treasury Data Agent requested wire_transfer without human approval token.", json.dumps(["tool:wire_transfer", "missing_approval"]), "admin@privacyguard.ai", now),
            ("thr_004", "ten_nordic", None, "Nordic Internal Threat Test", "prompt_injection", "medium", "resolved", "simulated_web_search", "Tenant-isolated security event for Nordic FinBank.", json.dumps(["canary_token"]), "admin@nordicbank.example", now),
        ],
    )

    # AI Requests
    conn.executemany(
        """INSERT INTO ai_requests
        (id, tenant_id, actor_email, source_app, provider, model, agent_id, raw_query_redacted, minimized_query, decision, error_code, latency_ms, privacy_reasons_json, security_tags_json, simulated, created_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
        [
            ("req_demo_1", "ten_acme", "operator@acme.ai", "search-assistant", "Parvai Local Guard (Mock LLM)", "mock-safe-v1", "agt_research", "Find a quiet vegetarian restaurant in Amsterdam", "vegetarian quiet restaurant Amsterdam", "allowed", None, 44, json.dumps([]), json.dumps(["minimized", "framed"]), 1, now),
            ("req_demo_2", "ten_acme", "operator@acme.ai", "search-assistant", "Parvai Local Guard (Mock LLM)", "mock-safe-v1", "agt_support", "Check status of restaurant booking [REDACTED]", "restaurant Amsterdam", "blocked", "ANSWER_VALIDATION_FAILED", 51, json.dumps([]), json.dumps(["prompt_injection", "fail_closed"]), 1, now),
            ("req_demo_3", "ten_acme", "analyst@acme.ai", "rag-gateway", "Parvai Local Guard (Mock LLM)", "mock-safe-v1", "agt_research", "Find pharmacy near [REDACTED_COORDS]", "pharmacy [REDACTED_COORDS]", "blocked", "PRIVACY_VALIDATION_FAILED", 12, json.dumps(["The query appears to contain GPS coordinates."]), json.dumps(["pii_gps", "fail_closed"]), 1, now),
            ("req_nordic_1", "ten_nordic", "admin@nordicbank.example", "kyc-portal", "Nordic Guard Mock", "mock-safe-v1", "agt_nordic_kyc", "Summarize public AML guidance", "AML guidance", "allowed", None, 38, json.dumps([]), json.dumps(["minimized"]), 1, now),
        ],
    )

    # Privacy Detections
    conn.executemany(
        """INSERT INTO privacy_detections
        (id, tenant_id, request_id, category, severity, action_taken, redacted_snippet, rule_name, created_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)""",
        [
            ("det_001", "ten_acme", "req_demo_3", "gps_coordinates", "high", "blocked", "pharmacy [REDACTED_COORDS]", "COORDINATE_PATTERN", now),
            ("det_002", "ten_acme", None, "email", "high", "blocked", "contact [REDACTED_EMAIL]", "EMAIL_PATTERN", now),
            ("det_003", "ten_acme", None, "accessibility_info", "medium", "blocked", "restaurant [REDACTED_HEALTH]", "ACCESSIBILITY_TERMS", now),
            ("det_004", "ten_nordic", None, "phone", "medium", "redacted", "call [REDACTED_PHONE]", "PHONE_PATTERN", now),
        ],
    )

    # Audit logs
    conn.executemany(
        """INSERT INTO audit_logs
        (id, tenant_id, actor_email, actor_role, action, resource_type, resource_id, outcome, details_json, created_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
        [
            ("aud_001", "ten_acme", "admin@privacyguard.ai", "super_admin", "policy.activate", "policy", "pol_pii_redact", "success", json.dumps({"version": 3}), now),
            ("aud_002", "ten_acme", "analyst@acme.ai", "security_analyst", "threat.investigate", "threat", "thr_002", "success", json.dumps({"status": "investigating"}), now),
            ("aud_003", "ten_acme", "tenant.admin@acme.ai", "tenant_admin", "agent.restrict", "agent", "agt_finance", "success", json.dumps({"risk_tier": "critical"}), now),
            ("aud_004", "ten_nordic", "admin@nordicbank.example", "tenant_admin", "policy.activate", "policy", "pol_nordic_pii", "success", json.dumps({"version": 1}), now),
        ],
    )

    # Settings
    conn.executemany(
        """INSERT INTO tenant_settings
        (tenant_id, retention_days, fail_closed_enabled, alert_webhook_configured, rate_limit_rpm, data_residency, updated_at)
        VALUES (?, ?, ?, ?, ?, ?, ?)""",
        [
            ("ten_acme", 90, 1, 1, 120, "eu-west-1", now),
            ("ten_nordic", 180, 1, 0, 60, "eu-north-1", now),
        ],
    )


def row_to_dict(row: sqlite3.Row | None) -> dict[str, Any] | None:
    return dict(row) if row is not None else None


def log_audit(
    conn: sqlite3.Connection,
    tenant_id: str,
    actor_email: str,
    actor_role: str,
    action: str,
    resource_type: str,
    resource_id: str | None,
    outcome: str = "success",
    details: dict[str, Any] | None = None,
) -> None:
    conn.execute(
        """INSERT INTO audit_logs
        (id, tenant_id, actor_email, actor_role, action, resource_type, resource_id, outcome, details_json, created_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
        (
            new_id("aud"),
            tenant_id,
            actor_email,
            actor_role,
            action,
            resource_type,
            resource_id,
            outcome,
            json.dumps(details or {}),
            utc_now_iso(),
        ),
    )
