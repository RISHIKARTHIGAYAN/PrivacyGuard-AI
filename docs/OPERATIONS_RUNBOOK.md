# PrivacyGuard AI — Operations Runbook

## Health Endpoints
- `GET /api/health` — backward-compatible gateway liveness check (rate-limit exempt).
- `GET /api/health/live` — dependency-independent liveness check (`status: "alive"`).
- `GET /api/health/ready` — dependency readiness check verifying DB `SELECT 1`, active rate-limiter `ping()`, `environment`, and LLM provider mode (`HTTP 503` when degraded).

## Host Port Mapping (WSL `wslrelay.exe` Port 8000 Conflict)
Docker Compose publishes the backend on host port **`8001`** (`8001:8000`) while keeping internal container port **`8000`** unchanged so Windows `wslrelay.exe` on port `8000` cannot intercept host validation requests.

## Safe Startup & Verification (Windows Host PowerShell)
```powershell
# Confirm host port 8001 status (no WSL processes terminated)
Get-NetTCPConnection -LocalPort 8001 -State Listen -ErrorAction SilentlyContinue | Select-Object LocalAddress,LocalPort,OwningProcess

# Apply pre-auth lookup function once as migration role (non-destructive)
Get-Content .\backend\migrations\003_auth_lookup_function.sql -Raw | docker compose exec -T postgres psql -U privacyguard -d privacyguard -v ON_ERROR_STOP=1

# Recreate backend with updated 8001:8000 mapping (preserves volumes and credentials)
docker compose up -d --force-recreate backend

# Verify live readiness and runtime security checks against port 8001
Invoke-RestMethod http://127.0.0.1:8001/api/health/live
Invoke-RestMethod http://127.0.0.1:8001/api/health/ready
.\scripts\validate_release_live.ps1
```

## Rollback Notes
- `003_auth_lookup_function.sql` rollback: `DROP FUNCTION IF EXISTS public.auth_lookup_user_by_email(text);`
- Never delete `pgdata` or `redisdata` Docker volumes in production.
- Remember PowerShell session env var overrides (e.g. `POSTGRES_APP_PASSWORD`) can override `.env` values during `docker compose` commands.
