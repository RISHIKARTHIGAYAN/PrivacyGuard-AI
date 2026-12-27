# PrivacyGuard AI — Phase 18 Live Authentication Verification & Safe Cleanup Runner
# Executes Stages 0-5 non-destructively against http://127.0.0.1:8001.
# Never prints passwords, password hashes, JWTs, API keys, or database URLs.

param(
    [string]$BaseUrl = "http://127.0.0.1:8001"
)

$ErrorActionPreference = "Stop"
$BaseUrl = $BaseUrl.Trim().TrimEnd("/")

$repoRoot = Split-Path -Parent $PSScriptRoot
Push-Location $repoRoot
$tenantCreated = $false
$userCreated = $false
$verificationPassed = $false

try {
    Write-Host "=== STAGE 0: Preflight Readiness ==="
    $live = Invoke-RestMethod -Uri "$BaseUrl/api/health/live" -TimeoutSec 5
    $ready = Invoke-RestMethod -Uri "$BaseUrl/api/health/ready" -TimeoutSec 5
    Write-Host ("LIVE status={0} env={1} service={2}" -f $live.status, $live.environment, $live.service)
    Write-Host ("READY status={0} env={1} db={2}:{3} rl={4}:{5} fail_closed={6} provider={7}:{8}" -f `
        $ready.status, $ready.environment, $ready.database.engine, $ready.database.status, `
        $ready.rate_limiter.backend, $ready.rate_limiter.status, $ready.rate_limiter.fail_closed, `
        $ready.provider.name, $ready.provider.mode)
    if ($live.status -ne "alive" -or $ready.status -ne "ready" -or $ready.database.engine -ne "postgresql" -or $ready.rate_limiter.backend -ne "redis") {
        throw "FAIL_CLOSED: Backend readiness check failed. Aborting before fixture creation."
    }

    Write-Host "=== STAGE 1: Ephemeral Synthetic Fixture Creation ==="
    $bytes = New-Object byte[] 24
    [System.Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($bytes)
    $env:PG_TEST_EMAIL = "p18-smoke@invalid.example"
    $env:PG_TEST_PASSWORD = [Convert]::ToBase64String($bytes)

    # 1a. [Role: privacyguard] Fail closed if tenant exists; otherwise create synthetic tenant
    $tenantSql = @'
BEGIN;
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM public.tenants WHERE id = 'ten_p18_smoke' OR slug = 'p18-smoke') THEN
        RAISE EXCEPTION 'FAIL_CLOSED: ten_p18_smoke or slug p18-smoke already exists. Refusing to reuse or overwrite.';
    END IF;
    INSERT INTO public.tenants (id, name, slug, plan, status, created_at)
    VALUES (
        'ten_p18_smoke',
        'Phase 18 Smoke Tenant',
        'p18-smoke',
        'enterprise',
        'active',
        to_char(now() AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"+00:00"')
    );
    RAISE NOTICE 'TENANT_CREATED=true';
END $$;
COMMIT;
'@
    $tenantSql | docker compose exec -T postgres psql -U privacyguard -d privacyguard -v ON_ERROR_STOP=1
    if ($LASTEXITCODE -ne 0) { throw "Tenant creation aborted or failed." }
    $tenantCreated = $true

    # 1b. [Role: privacyguard_app] Create synthetic viewer user under forced RLS + verify auth_lookup_user_by_email
    $userPy = @'
import os
from backend.auth import hash_password
from backend.db import get_conn, utc_now_iso

email = "p18-smoke@invalid.example"
pw = os.environ.get("PG_TEST_PASSWORD", "").strip()
if not pw:
    raise SystemExit("FAIL_CLOSED: PG_TEST_PASSWORD missing")

with get_conn() as conn:
    prior = conn.execute("SELECT * FROM public.auth_lookup_user_by_email(?)", (email,)).fetchall()
    if prior:
        raise SystemExit("FAIL_CLOSED: synthetic email already exists; refusing to reuse or overwrite.")

with get_conn(tenant_id="ten_p18_smoke") as conn:
    existing = conn.execute("SELECT id FROM public.users WHERE id = ?", ("usr_p18_smoke",)).fetchone()
    if existing:
        raise SystemExit("FAIL_CLOSED: usr_p18_smoke already exists; refusing to reuse or overwrite.")
    conn.execute(
        """INSERT INTO public.users
           (id, tenant_id, email, full_name, password_hash, role, status, created_at)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
        ("usr_p18_smoke", "ten_p18_smoke", email, "Phase 18 Smoke User", hash_password(pw), "viewer", "active", utc_now_iso()),
    )
    print("USER_CREATED=true")

with get_conn() as conn:
    rows = conn.execute("SELECT * FROM public.auth_lookup_user_by_email(?)", (email,)).fetchall()
    assert len(rows) == 1, f"Expected 1 row, got {len(rows)}"
    r = rows[0]
    assert r["id"] == "usr_p18_smoke"
    assert r["tenant_id"] == "ten_p18_smoke"
    assert r["status"] == "active"
    assert r["tenant_status"] == "active"
    assert r["role"] == "viewer"
    print("AUTH_LOOKUP_UNIQUE_ACTIVE_OK=true")
'@
    $userPy | docker compose exec -T -e PG_TEST_PASSWORD backend python -
    if ($LASTEXITCODE -ne 0) {
        Write-Host "PARTIAL_FIXTURE_WARNING: ten_p18_smoke was created but user creation failed." -ForegroundColor Yellow
        Write-Host "Manual recovery (only if no dependent rows exist):" -ForegroundColor Yellow
        Write-Host "  docker compose exec -T postgres psql -U privacyguard -d privacyguard -v ON_ERROR_STOP=1 -c `"BEGIN; DELETE FROM public.tenants WHERE id = 'ten_p18_smoke' AND slug = 'p18-smoke'; COMMIT;`"" -ForegroundColor Yellow
        throw "User creation or lookup verification failed."
    }
    $userCreated = $true

    Write-Host "=== STAGE 2: Live HTTP Auth & JWT Revocation Verification ==="
    $env:P18_RUN_STARTED_AT = (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ss+00:00")
    & "$PSScriptRoot\verify_phase18_auth.ps1" -BaseUrl $BaseUrl
    if ($LASTEXITCODE -ne 0) { throw "verify_phase18_auth.ps1 failed." }
    $verificationPassed = $true

    Write-Host "=== STAGE 3: Audit Evidence Inspection ==="
    $parsedTs = [DateTimeOffset]::MinValue
    if ([string]::IsNullOrWhiteSpace($env:P18_RUN_STARTED_AT) -or -not [DateTimeOffset]::TryParse($env:P18_RUN_STARTED_AT, [ref]$parsedTs)) {
        throw "FAIL_CLOSED: P18_RUN_STARTED_AT is missing or invalid."
    }
    $auditCheckSql = @"
SELECT action, outcome, resource_type, resource_id, actor_role, created_at
FROM public.audit_logs
WHERE tenant_id = 'ten_p18_smoke'
  AND actor_email = 'p18-smoke@invalid.example'
  AND actor_role = 'viewer'
  AND resource_type = 'user'
  AND resource_id = 'usr_p18_smoke'
  AND action IN ('auth.login', 'auth.logout')
  AND outcome = 'success'
  AND created_at::timestamptz >= '$($env:P18_RUN_STARTED_AT)'::timestamptz
ORDER BY created_at ASC;
"@
    $auditCheckSql | docker compose exec -T postgres psql -U privacyguard -d privacyguard -v ON_ERROR_STOP=1

    $auditCountSql = @"
DO \$\$
DECLARE v_cnt INT;
BEGIN
    SELECT COUNT(*) INTO v_cnt
    FROM public.audit_logs
    WHERE tenant_id = 'ten_p18_smoke'
      AND actor_email = 'p18-smoke@invalid.example'
      AND actor_role = 'viewer'
      AND resource_type = 'user'
      AND resource_id = 'usr_p18_smoke'
      AND action IN ('auth.login', 'auth.logout')
      AND outcome = 'success'
      AND created_at::timestamptz >= '$($env:P18_RUN_STARTED_AT)'::timestamptz;
    IF v_cnt <> 2 THEN
        RAISE EXCEPTION 'FAIL_CLOSED: Expected exactly 2 synthetic audit rows, found %', v_cnt;
    END IF;
    RAISE NOTICE 'AUDIT_EXACT_COUNT_OK=2';
END \$\$;
"@
    $auditCountSql = $auditCountSql.Replace('\$\$', '$$')
    $auditCountSql | docker compose exec -T postgres psql -U privacyguard -d privacyguard -v ON_ERROR_STOP=1
    if ($LASTEXITCODE -ne 0) { throw "Unexpected audit row count; aborting cleanup." }

    Write-Host "=== STAGE 4: Safe Selective Cleanup ==="
    $cleanupSql = @"
BEGIN;
DELETE FROM public.audit_logs
 WHERE tenant_id = 'ten_p18_smoke'
   AND actor_email = 'p18-smoke@invalid.example'
   AND actor_role = 'viewer'
   AND resource_type = 'user'
   AND resource_id = 'usr_p18_smoke'
   AND action IN ('auth.login', 'auth.logout')
   AND outcome = 'success'
   AND created_at::timestamptz >= '$($env:P18_RUN_STARTED_AT)'::timestamptz;
DELETE FROM public.users
 WHERE id = 'usr_p18_smoke'
   AND tenant_id = 'ten_p18_smoke'
   AND email = 'p18-smoke@invalid.example';
DELETE FROM public.tenants
 WHERE id = 'ten_p18_smoke'
   AND slug = 'p18-smoke';
COMMIT;
"@
    $cleanupSql | docker compose exec -T postgres psql -U privacyguard -d privacyguard -v ON_ERROR_STOP=1
    if ($LASTEXITCODE -ne 0) { throw "Cleanup transaction rolled back; inspect synthetic records manually." }

    Write-Host "=== STAGE 5: Post-Verification Health & Absence Check ==="
    $absentSql = @"
SELECT
  (SELECT COUNT(*) FROM public.tenants WHERE id = 'ten_p18_smoke') AS remaining_tenants,
  (SELECT COUNT(*) FROM public.users WHERE id = 'usr_p18_smoke') AS remaining_users;
"@
    $absentSql | docker compose exec -T postgres psql -U privacyguard -d privacyguard -v ON_ERROR_STOP=1
    $postReady = Invoke-RestMethod -Uri "$BaseUrl/api/health/ready" -TimeoutSec 5
    Write-Host ("POST_READY status={0} db={1}:{2} rl={3}:{4}" -f $postReady.status, $postReady.database.engine, $postReady.database.status, $postReady.rate_limiter.backend, $postReady.rate_limiter.status)
    Write-Host "PHASE_18_FINAL_LIVE_AUTH_CLOSURE=OK"
} finally {
    if ($verificationPassed -or (-not $tenantCreated -and -not $userCreated)) {
        Remove-Item Env:PG_TEST_EMAIL, Env:PG_TEST_PASSWORD, Env:P18_RUN_STARTED_AT -ErrorAction SilentlyContinue
    }
    Pop-Location
}
