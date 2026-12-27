# PrivacyGuard AI — Final Release Live Host Validation Script
# Runs Stages 1-5 non-destructively against the live Docker Compose stack.
# Never prints passwords, JWTs, API keys, database URLs, or raw secrets.

param(
    [string]$BaseUrl = "http://127.0.0.1:8001"
)

$ErrorActionPreference = "Stop"

$BaseUrl = $BaseUrl.Trim().TrimEnd("/")
$parsedUri = $null
if (-not [System.Uri]::TryCreate($BaseUrl, [System.UriKind]::Absolute, [ref]$parsedUri) -or
    ($parsedUri.Scheme -notin @("http", "https"))) {
    throw "Invalid -BaseUrl '$BaseUrl'. Expected an absolute http:// or https:// URL without credentials."
}
if (-not [string]::IsNullOrEmpty($parsedUri.UserInfo)) {
    throw "-BaseUrl must not contain embedded credentials."
}
$targetPort = $parsedUri.Port

$repoRoot = Split-Path -Parent $PSScriptRoot
Push-Location $repoRoot
try {
    Write-Host "1/6 Checking host port $targetPort ownership (BaseUrl=$BaseUrl)..."
    $listeners = Get-NetTCPConnection -LocalPort $targetPort -State Listen -ErrorAction SilentlyContinue
    foreach ($l in $listeners) {
        $proc = Get-Process -Id $l.OwningProcess -ErrorAction SilentlyContinue
        Write-Host ("PORT_{0}_LISTENER addr={1} pid={2} name={3}" -f $targetPort, $l.LocalAddress, $l.OwningProcess, $proc.ProcessName)
    }

    Write-Host "2/6 Verifying /api/health/live and /api/health/ready identity..."
    $live = Invoke-RestMethod -Uri "$BaseUrl/api/health/live" -TimeoutSec 5
    $ready = Invoke-RestMethod -Uri "$BaseUrl/api/health/ready" -TimeoutSec 5
    Write-Host ("LIVE status={0} env={1} service={2}" -f $live.status, $live.environment, $live.service)
    Write-Host ("READY status={0} env={1} service={2} db={3}:{4} rl={5}:{6} fail_closed={7} provider={8}:{9}" -f `
        $ready.status, $ready.environment, $ready.service, $ready.database.engine, $ready.database.status, `
        $ready.rate_limiter.backend, $ready.rate_limiter.status, $ready.rate_limiter.fail_closed, `
        $ready.provider.name, $ready.provider.mode)

    if ($live.service -ne "privacyguard-ai-gateway" -or $live.status -ne "alive") {
        throw "Unexpected liveness identity on ${BaseUrl}: service=$($live.service) status=$($live.status)."
    }
    if ($ready.service -ne "privacyguard-ai-gateway" -or $ready.status -ne "ready") {
        throw "Unexpected readiness state on ${BaseUrl}: service=$($ready.service) status=$($ready.status)."
    }
    if ($ready.database.engine -ne "postgresql" -or $ready.database.status -ne "healthy") {
        throw "Expected healthy postgresql on ${BaseUrl}, got $($ready.database.engine):$($ready.database.status)."
    }
    if ($ready.rate_limiter.backend -ne "redis" -or $ready.rate_limiter.status -ne "healthy") {
        throw "Expected healthy redis rate limiter on ${BaseUrl}, got $($ready.rate_limiter.backend):$($ready.rate_limiter.status)."
    }
    if ($ready.rate_limiter.fail_closed -ne $true) {
        throw "Expected rate_limiter.fail_closed=true on ${BaseUrl}, got $($ready.rate_limiter.fail_closed)."
    }

    Write-Host "3/6 Inspecting auth_lookup_user_by_email owner, search_path, and grants..."
    $sqlCheck = @"
SELECT p.proname,
       pg_get_userbyid(p.proowner) AS owner,
       r.rolsuper AS owner_is_super,
       r.rolbypassrls AS owner_bypassrls,
       p.prosecdef AS is_security_definer,
       p.proconfig AS fn_config
FROM pg_proc p
JOIN pg_namespace n ON n.oid = p.pronamespace
JOIN pg_roles r ON r.oid = p.proowner
WHERE n.nspname = 'public' AND p.proname = 'auth_lookup_user_by_email';
"@
    $sqlCheck | docker compose exec -T postgres psql -U privacyguard -d privacyguard -v ON_ERROR_STOP=1

    Write-Host "4/6 Testing live Redis JWT revocation store (isolated probe key)..."
    $revPy = @'
import os, sys, uuid
import redis
from backend.token_revocation import RedisRevocationStore, token_revocation_id

redis_url = os.getenv("REDIS_URL", "").strip()
if not redis_url:
    print("REDIS_URL_MISSING")
    sys.exit(1)
c = redis.Redis.from_url(redis_url, decode_responses=True)
store = RedisRevocationStore(c)
probe_id = token_revocation_id({"jti": "probe-" + uuid.uuid4().hex}, "dummy-raw-token")
try:
    assert store.is_revoked(probe_id) is False
    store.revoke(probe_id, 30)
    assert store.is_revoked(probe_id) is True
    ttl = c.ttl("pg:revoked:" + probe_id)
    assert 0 < ttl <= 30, ttl
    print("LIVE_REDIS_REVOCATION_OK=true ttl=" + str(ttl))
finally:
    c.delete("pg:revoked:" + probe_id)
    store.close()
'@
    $revPy | docker compose exec -T backend python -
    if ($LASTEXITCODE -ne 0) { throw "Live Redis revocation probe failed." }

    Write-Host "5/6 Verifying Phase 13.2.1 runtime + live PostgreSQL RLS..."
    & "$PSScriptRoot\verify_phase13_2_1_live.ps1" -BaseUrl $BaseUrl
    if ($LASTEXITCODE -ne 0) { throw "verify_phase13_2_1_live.ps1 failed." }

    Write-Host "6/6 Checking HTTP security headers and correlation ID..."
    $hdrResp = Invoke-WebRequest -Uri "$BaseUrl/api/health" -Headers @{"X-Request-ID"="release-val-001"} -UseBasicParsing -TimeoutSec 5
    foreach ($h in @("X-Request-ID", "X-Content-Type-Options", "X-Frame-Options", "Referrer-Policy", "Permissions-Policy")) {
        Write-Host ("HEADER {0}={1}" -f $h, $hdrResp.Headers[$h])
    }

    Write-Host "FINAL_RELEASE_LIVE_VALIDATION=OK"
} finally {
    Pop-Location
}
