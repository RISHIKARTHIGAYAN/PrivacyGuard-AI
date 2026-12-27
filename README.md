# PrivacyGuard AI — Enterprise AI Security & Privacy Gateway

**PrivacyGuard AI** is an independent enterprise AI security and privacy gateway designed to protect LLM applications and AI agents from data leakage, prompt injection, unauthorized tool execution, and cross-tenant access.

## Architecture Overview

```mermaid
flowchart LR
    UI["React + TypeScript SOC Dashboard (:5173)"] --> API["FastAPI Gateway (:8001 -> :8000)"]
    API --> SEC["Security Headers + Correlation ID + Redis Rate Limit"]
    SEC --> AUTH["HS256 JWT + JTI Revocation + 6-Role RBAC"]
    AUTH --> PIPE["Normalizer -> DLP -> Injection Detector -> Risk & Policy Engine"]
    PIPE --> LLM["Provider Abstraction (Mock / Groq)"]
    PIPE --> AGT["Agent Firewall + Pydantic Tools + Human Approvals"]
    AUTH --> PG["PostgreSQL 16 (private, 19 FORCE-RLS tables, privacyguard_app)"]
    SEC --> REDIS["Redis 7 (private, atomic rate limit + hashed JWT revocation)"]
```

## Key Features
- **PII Detection & DLP:** NFKC + zero-width normalization, email/phone/PAN/UPI/Aadhaar-like/API-key/DB-URI detection and redaction before external provider transmission.
- **Prompt-Injection Defense:** Heuristic injection detection, risk scoring, untrusted-content isolation, output inspection, and fail-closed blocking.
- **Provider-Independent AI Gateway:** Supports deterministic offline `mock` mode and live `groq` provider integration with timeout handling and normalized errors.
- **Agent Tool Firewall:** Allowlisted customer-support tools (`verify_customer_identity`, `lookup_order`, `get_order_status`, `check_refund_eligibility`, `create_refund_request`, `create_support_ticket`, `get_ticket_status`) with Pydantic validation, RBAC, atomic human approval transitions, and idempotency.
- **Multi-Tenant Isolation (PostgreSQL RLS):** 19 tenant-owned tables protected by `ENABLE` + `FORCE ROW LEVEL SECURITY` using transaction-local `app.tenant_id` and restricted runtime role `privacyguard_app`.
- **Least-Privilege Pre-Auth Lookup:** `public.auth_lookup_user_by_email(text)` owned by dedicated `NOLOGIN`, `NOSUPERUSER` role `privacyguard_auth_lookup` with column-level `SELECT` only.
- **Authentication & Revocation:** PBKDF2-SHA256 hashing, HS256 JWTs with `jti`, Redis-backed SHA-256 token revocation with bounded TTL, fail-closed `503` on Redis outage, and WebSocket `1008` rejection.
- **Distributed Rate Limiting:** Atomic Redis Lua fixed-window counters (`HTTP 429` + `Retry-After` + `X-RateLimit-Limit`), health endpoint exemption, fail-closed outage behavior.
- **SOC-Style Dashboard:** React + TypeScript + Vite + Tailwind CSS + TanStack Query featuring Security Overview, Live Activity, Support Agent, Approval Queue, AI Gateway, Privacy Centre, Threat Intelligence, Evaluation Bench, Agent Firewall, Policy Management, Audit Logs, Users & RBAC, and System Settings.

## Tech Stack
- **Backend:** Python 3.12, FastAPI, Pydantic v2, SQLAlchemy 2, Alembic, psycopg 3, Redis 5, Groq SDK.
- **Frontend:** React 18, TypeScript, Vite 6, Tailwind CSS, TanStack Query, React Router, Recharts, Lucide.
- **Infrastructure:** Docker Compose, PostgreSQL 16, Redis 7, Nginx.

## Quick Start (Docker Compose)
```powershell
Copy-Item .env.example .env
# Edit .env with local secrets (never commit .env)

# First-time setup:
docker compose up -d postgres redis
Get-Content .\backend\migrations\002a_create_app_role_cluster.sql -Raw | docker compose exec -T postgres psql -U privacyguard -d privacyguard -v ON_ERROR_STOP=1
# Set privacyguard_app password interactively to match POSTGRES_APP_PASSWORD in .env:
# docker compose exec postgres psql -U privacyguard -d privacyguard -c "\password privacyguard_app"

# Run Alembic migrations inside Compose network (never runs automatically on startup):
docker compose --profile migrate run --rm migrate

Get-Content .\backend\migrations\002b_grant_app_role_db.sql -Raw | docker compose exec -T postgres psql -U privacyguard -d privacyguard -v ON_ERROR_STOP=1
Get-Content .\backend\migrations\003_auth_lookup_function.sql -Raw | docker compose exec -T postgres psql -U privacyguard -d privacyguard -v ON_ERROR_STOP=1
Get-Content .\backend\migrations\004_auth_lookup_least_privilege.sql -Raw | docker compose exec -T postgres psql -U privacyguard -d privacyguard -v ON_ERROR_STOP=1

docker compose up -d --build backend frontend
```
- Backend API: `http://127.0.0.1:8001` (OpenAPI docs at `/docs`; mapped `8001:8000` to avoid Windows WSL port `8000` conflicts).
- Frontend Dashboard: `http://127.0.0.1:5173`.
- Health endpoints: `/api/health`, `/api/health/live`, `/api/health/ready`.

## Running Tests
```powershell
# Backend regression suite
python -m pytest -q

# Frontend production build
npm --prefix frontend run build

# Live host security verification scripts
.\scripts\verify_auth_lookup_security.ps1
.\scripts\validate_release_live.ps1
.\scripts\run_phase18_live_auth_closure.ps1
```

## Documentation
- [Architecture](docs/ARCHITECTURE.md)
- [Security Model](docs/SECURITY_MODEL.md)
- [Threat Model](docs/THREAT_MODEL.md)
- [Deployment Guide](docs/DEPLOYMENT_GUIDE.md)
- [Backup & Recovery](docs/BACKUP_AND_RECOVERY.md)
- [Operations Runbook](docs/OPERATIONS_RUNBOOK.md)
- [Production Checklist](docs/PRODUCTION_CHECKLIST.md)
- [Known Limitations](docs/KNOWN_LIMITATIONS.md)
- [Final Release Certification](docs/FINAL_RELEASE_CERTIFICATION.md)
- [Release Readiness Report](docs/RELEASE_READINESS_REPORT.md)

## Known Limitations
See [docs/KNOWN_LIMITATIONS.md](docs/KNOWN_LIMITATIONS.md). In particular, Playwright browser E2E testing is intentionally excluded from project scope, heuristic DLP/injection detection cannot guarantee universal coverage, and live Groq completion testing is optional.
