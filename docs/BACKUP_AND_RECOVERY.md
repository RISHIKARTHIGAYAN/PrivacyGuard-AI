# PrivacyGuard AI — Backup and Recovery Guide

## Persistent State
- **PostgreSQL 16:** Docker volume `pgdata` (`/var/lib/postgresql/data`). Authoritative store for tenants, users, policies, audit logs, approvals, and gateway history.
- **Redis 7:** Docker volume `redisdata` (`/data`, `--appendonly yes`). Holds ephemeral rate-limit windows and TTL-bounded JWT revocation hashes.

## Logical PostgreSQL Backup (Non-Destructive)
```powershell
# Creates a timestamped custom-format dump on the host without stopping PostgreSQL
$stamp = (Get-Date).ToUniversalTime().ToString("yyyyMMdd-HHmmss")
docker compose exec -T postgres pg_dump -U privacyguard -d privacyguard -Fc > ".\backups\privacyguard-$stamp.dump"
```
Store backups encrypted off-host with strict access controls and never commit backup files to Git.

## Recovery Procedure (Isolated Restore Test First)
1. Restore into a **separate** verification database before touching production:
   ```powershell
   docker compose exec -T postgres createdb -U privacyguard privacyguard_restore_test
   Get-Content ".\backups\privacyguard-<stamp>.dump" -AsByteStream -Raw | docker compose exec -T postgres pg_restore -U privacyguard -d privacyguard_restore_test --no-owner
   ```
2. Re-apply `002b_grant_app_role_db.sql`, `003_auth_lookup_function.sql`, and `004_auth_lookup_least_privilege.sql` on the restored DB if needed, then verify forced RLS (`verify_auth_lookup_security.ps1`).
3. Verify `alembic_version`, row counts, and `/api/health/ready` before switching traffic.

## Redis Recovery
- Redis holds short-lived security state (rate limits + JWT revocation TTLs).
- If Redis restarts with AOF enabled, revocation keys persist. If Redis is lost/unavailable, the gateway **fails closed (`HTTP 503`)** on rate-limited and authenticated endpoints until Redis recovers.
