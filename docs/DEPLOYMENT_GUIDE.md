# PrivacyGuard AI — Deployment Guide

## Prerequisites
- Docker & Docker Compose v2.
- `.env` populated from `.env.example` (never committed to Git).
- Strong `PRIVACYGUARD_SECRET_KEY` (>= 32 chars, not the dev fallback) for `PRIVACYGUARD_ENV=production`.
- Separate database credentials for migration role (`privacyguard`) and restricted runtime role (`privacyguard_app`).

## Network Topology
- **PostgreSQL 16:** Private on Compose network (`postgres:5432`); no host port published.
- **Redis 7:** Private on Compose network (`redis:6379`); no host port published.
- **Backend (FastAPI):** Internal port `8000`, published on host port **`8001`** (`8001:8000`) to avoid Windows `wslrelay.exe` conflicts on port `8000`. Runs as non-root `appuser`.
- **Frontend (React/Vite via Nginx):** Host port `5173:80`.

## Migration Architecture
- Migrations are **not** run automatically on app startup (`init_db()` on PostgreSQL only verifies `public.tenants` exists and fails closed otherwise).
- `alembic/env.py` uses `resolve_migration_database_url()`, preferring `MIGRATION_DATABASE_URL` (admin/migration role).
- The running `backend` container only receives `DATABASE_URL` (restricted `privacyguard_app` role) — never `MIGRATION_DATABASE_URL`.
- PostgreSQL stays private on the Compose network (`postgres:5432`, no host port). Run Alembic via the opt-in `migrate` Compose profile (`docker compose --profile migrate run --rm migrate`), which executes inside the Compose network using `.env` migration credentials and exits immediately.

## First-Time Deployment Sequence
```powershell
# 1. Start private PostgreSQL and Redis
docker compose up -d postgres redis

# 2. Provision restricted cluster role privacyguard_app (first time only; set password interactively)
Get-Content .\backend\migrations\002a_create_app_role_cluster.sql -Raw | docker compose exec -T postgres psql -U privacyguard -d privacyguard -v ON_ERROR_STOP=1
# Then set the role password interactively (matches POSTGRES_APP_PASSWORD in .env):
# docker compose exec postgres psql -U privacyguard -d privacyguard -c "\password privacyguard_app"

# 3. Run Alembic schema + RLS policies via opt-in migrate profile (private Compose network)
docker compose --profile migrate run --rm migrate

# 4. Apply least-privilege DB grants & pre-auth lookup function (migration role only)
Get-Content .\backend\migrations\002b_grant_app_role_db.sql -Raw | docker compose exec -T postgres psql -U privacyguard -d privacyguard -v ON_ERROR_STOP=1
Get-Content .\backend\migrations\003_auth_lookup_function.sql -Raw | docker compose exec -T postgres psql -U privacyguard -d privacyguard -v ON_ERROR_STOP=1
Get-Content .\backend\migrations\004_auth_lookup_least_privilege.sql -Raw | docker compose exec -T postgres psql -U privacyguard -d privacyguard -v ON_ERROR_STOP=1

# 5. Build and start backend and frontend
docker compose up -d --build backend frontend

# 6. Verify live health and security invariants
Invoke-RestMethod http://127.0.0.1:8001/api/health/live
Invoke-RestMethod http://127.0.0.1:8001/api/health/ready
.\scripts\verify_auth_lookup_security.ps1
.\scripts\validate_release_live.ps1
```

## Subsequent Application Updates
```powershell
# 1. Apply any new Alembic revisions (does NOT reset data, volumes, or passwords)
docker compose --profile migrate run --rm migrate

# 2. Apply any newly added forward SQL scripts in backend/migrations/ (if any)

# 3. Rebuild and restart backend and frontend
docker compose up -d --build backend frontend
```

## Production Hardening Before External Exposure
- Set `PRIVACYGUARD_ENV=production` in `.env`.
- Terminate TLS at a reverse proxy (Nginx / Caddy / ALB / Cloudflare).
- Restrict `PRIVACYGUARD_CORS_ORIGINS` to the exact production dashboard origin(s).
- Remove/gate demo credential pre-fill in `frontend/src/pages/LoginPage.tsx`.
- Live production deployment has **not** been executed in this repository phase.
