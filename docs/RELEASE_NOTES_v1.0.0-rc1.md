# PrivacyGuard AI v1.0.0-rc1 — Enterprise AI Security & Privacy Gateway

> **Release Candidate:** This is a release candidate (`v1.0.0-rc1`). Live production deployment has not been performed.

## Overview
PrivacyGuard AI is an independent enterprise AI security and privacy gateway for LLM-powered applications and AI agents, built with FastAPI, React + TypeScript + Vite, PostgreSQL 16 (forced RLS), Redis 7, and a provider-independent gateway supporting deterministic `mock` and live `groq` modes.

## Highlights
- **Multi-Tenant PostgreSQL Isolation:** 19 tenant-owned tables with `ENABLE` + `FORCE ROW LEVEL SECURITY`, restricted runtime role `privacyguard_app` (`NOSUPERUSER`, `NOBYPASSRLS`), `public.tenants` `SELECT`-only, `alembic_version` denied (`002b_grant_app_role_db.sql`).
- **Least-Privilege Pre-Auth Lookup:** `public.auth_lookup_user_by_email(text)` owned by dedicated `NOLOGIN`, `NOSUPERUSER` role `privacyguard_auth_lookup` with column-level `SELECT` only (`003` + `004` migrations), inactive-tenant rejection (`403`), and `LIMIT 2` ambiguous-email protection.
- **Distributed Rate Limiting & JWT Revocation:** Atomic Redis Lua fixed-window rate limiting (`429` + `Retry-After`), health endpoint exemption, `jti` claims + hashed SHA-256 Redis revocation keys with bounded TTL, WebSocket `1008` rejection, and fail-closed `503` on Redis outage.
- **AI Security Pipeline & Agent Firewall:** Normalization, DLP/PII redaction, prompt-injection detection, risk scoring, dynamic policy engine, output inspection, allowlisted Pydantic-validated tools, segregation of duties, and atomic human approvals.
- **SOC Dashboard & Performance:** Route-level `React.lazy()` code splitting (initial JS chunk reduced from `712.55 kB` to **`246.80 kB`**, `0` Vite warnings), production demo-credential gating (`DEMO_PW_IN_DIST=false`), Evaluation Bench (`/evaluation`), Audit Log filter, and dynamic provider mode badge.
- **FastAPI `lifespan` Cleanup:** Replaced deprecated `@app.on_event` handlers (warnings reduced from `5` to `1`).

## Verification Results
- Backend regression (`python -m pytest -q`): **`239 passed, 5 skipped, 1 warning in 69.59s (0:01:09)`** (exit `0`).
- Mocked Groq provider tests (`tests/test_groq_provider.py`): **`10 passed, 1 skipped in 2.54s`** (exit `0`).
- Frontend production build (`npm --prefix frontend run build`): **exit `0`**, `0` warnings, `2,068` modules, `246.80 kB` initial chunk (`78.90 kB` gzip).
- Host live checks (`http://127.0.0.1:8001`): `AUTH_LOOKUP_SECURITY_VERIFICATION=OK`, `FINAL_RELEASE_LIVE_VALIDATION=OK`, `PHASE_18_FINAL_LIVE_AUTH_CLOSURE=OK`.

## Known Limitations
- Live Groq completion/PII/injection test script prepared (`scripts/verify_rc1_groq_live.ps1`); not yet executed from this sandbox.
- `tenant_settings.rate_limit_rpm` is not dynamically wired into `rate_limit_middleware` (global policy enforced).
- Playwright browser E2E testing is intentionally excluded from project scope (not a failed test).
- No `LICENSE` file has been selected yet.
- Switch `.env` to `PRIVACYGUARD_ENV=production` with a dedicated strong secret, TLS reverse proxy, and strict CORS before external deployment.
