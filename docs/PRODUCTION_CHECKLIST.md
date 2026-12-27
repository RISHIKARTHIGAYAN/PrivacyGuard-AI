# PrivacyGuard AI — Production Checklist

- [ ] `PRIVACYGUARD_ENV=production` configured in `.env` (not `development`).
- [ ] `PRIVACYGUARD_SECRET_KEY` is unique, random, and >= 32 characters.
- [ ] `DATABASE_URL` uses restricted role `privacyguard_app` (`NOSUPERUSER`, `NOBYPASSRLS`).
- [ ] `MIGRATION_DATABASE_URL` is kept separate from runtime containers.
- [ ] Migrations `001`–`004` applied; `scripts/verify_auth_lookup_security.ps1` passes.
- [ ] All 19 tenant-owned tables have `ENABLE` + `FORCE ROW LEVEL SECURITY` and `tenant_isolation_*` policies.
- [ ] `public.tenants` is `SELECT`-only for `privacyguard_app`; `alembic_version` is denied.
- [ ] `REDIS_URL` configured for distributed rate limiting and JWT revocation (no in-memory fallback).
- [ ] `PRIVACYGUARD_CORS_ORIGINS` restricted to production HTTPS origin(s).
- [ ] TLS terminated at reverse proxy; PostgreSQL and Redis ports remain private.
- [ ] Demo credentials removed or disabled in `frontend/src/pages/LoginPage.tsx`.
- [ ] Automated encrypted PostgreSQL backups scheduled and restore tested.
- [ ] `/api/health/live` and `/api/health/ready` wired to orchestrator probes and alerting.
- [ ] Optional live Groq completion test verified if `LLM_PROVIDER=groq` is enabled.
- [ ] Independent penetration test completed prior to high-sensitivity production traffic.
