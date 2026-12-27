# PrivacyGuard AI — Phase 13.2.1 Live Behavioural Verification
# Runs Stages 1-5 against the live Docker Compose stack WITHOUT resetting passwords,
# modifying .env, deleting volumes, flushing Redis, or printing secrets.

param(
    [string]$BaseUrl = "http://127.0.0.1:8001"
)

$ErrorActionPreference = "Stop"
$BaseUrl = $BaseUrl.Trim().TrimEnd("/")

$repoRoot = Split-Path -Parent $PSScriptRoot
Push-Location $repoRoot
try {

Write-Host "0/5 Checking Docker Compose 'backend' service state..."
docker info *> $null
if ($LASTEXITCODE -ne 0) {
    throw "Docker is not available or not running. Start Docker Desktop and retry."
}
$backendId = docker compose ps -a -q backend
if ([string]::IsNullOrWhiteSpace($backendId)) {
    Write-Host "BACKEND_STATE=missing" -ForegroundColor Yellow
    Write-Host "Recovery: docker compose up -d backend" -ForegroundColor Yellow
    throw "Compose service 'backend' has no container in project at $repoRoot."
}
$backendState = docker inspect --format "{{.State.Status}}" $backendId
$backendHealth = docker inspect --format "{{if .State.Health}}{{.State.Health.Status}}{{else}}none{{end}}" $backendId
Write-Host "BACKEND_STATE=$backendState BACKEND_HEALTH=$backendHealth"
if ($backendState -ne "running") {
    Write-Host "Service 'backend' is not running (state: $backendState)." -ForegroundColor Yellow
    Write-Host "Inspect logs: docker compose logs --tail=50 backend" -ForegroundColor Yellow
    Write-Host "Safe start:   docker compose up -d backend" -ForegroundColor Yellow
    throw "Cannot execute Stage 1 because service 'backend' is '$backendState'."
}
if ($backendHealth -eq "unhealthy") {
    Write-Host "Inspect logs: docker compose logs --tail=50 backend" -ForegroundColor Yellow
    throw "Service 'backend' is running but unhealthy."
}

Write-Host "1/5 Verifying backend runtime identity & active rate limiter (sanitized)..."
$stage1Py = @'
import os
import sys
from backend.database import resolve_database_config
from backend.db import get_conn
from backend.rate_limit import build_rate_limiter

env = os.getenv("PRIVACYGUARD_ENV", "development").strip().lower()
db_cfg = resolve_database_config()
limiter = build_rate_limiter(env=env)
try:
    print("RUNTIME_ENV=" + env)
    print("LIMITER_BACKEND=" + limiter.backend_name)
    print("REDIS_PING=" + str(limiter.ping()).lower())
    print("DB_BACKEND=" + db_cfg.backend)
    with get_conn() as conn:
        row = conn.execute("SELECT current_database() AS db, current_user AS usr").fetchone()
        print("DB_IDENTITY_USER=" + str(row["usr"]))
        print("DB_IDENTITY_DB=" + str(row["db"]))
        if db_cfg.backend == "postgresql" and row["usr"] != "privacyguard_app":
            print("STAGE1_OK=false (unexpected db user)")
            sys.exit(2)
    if not limiter.ping():
        print("STAGE1_OK=false (redis ping failed)")
        sys.exit(1)
    print("STAGE1_OK=true")
finally:
    limiter.close()
'@
$stage1Py | docker compose exec -T backend python -
if ($LASTEXITCODE -ne 0) {
    throw "Stage 1 failed (exit $LASTEXITCODE)."
}

Write-Host "2/5 Verifying distributed Redis counters & atomic concurrency (isolated probe keys)..."
$stage3Py = @'
import concurrent.futures
import os
import sys
import uuid
import redis
from backend.rate_limit import RedisRateLimiter, build_rate_limit_key

redis_url = os.getenv("REDIS_URL", "").strip()
if not redis_url:
    print("STAGE3_OK=false (REDIS_URL missing)")
    sys.exit(1)

ns = "pg:rl:probe:" + uuid.uuid4().hex[:8]
c_a = redis.Redis.from_url(redis_url, decode_responses=True)
c_b = redis.Redis.from_url(redis_url, decode_responses=True)
lim_a = RedisRateLimiter(c_a)
lim_b = RedisRateLimiter(c_b)
created_keys = []
try:
    k_shared = build_rate_limit_key("probe_shared", client_ip="192.0.2.1", namespace=ns)
    k_other = build_rate_limit_key("probe_shared", client_ip="192.0.2.2", namespace=ns)
    created_keys.extend([k_shared, k_other])

    r1 = lim_a.check(k_shared, 5, 60)
    r2 = lim_b.check(k_shared, 5, 60)
    assert r1.allowed and r1.remaining == 4, r1
    assert r2.allowed and r2.remaining == 3, r2

    # Separate identity must not share counter
    ro = lim_a.check(k_other, 5, 60)
    assert ro.allowed and ro.remaining == 4, ro

    # Concurrent increments across two independent connections
    k_conc = build_rate_limit_key("probe_conc", client_ip="192.0.2.3", namespace=ns)
    created_keys.append(k_conc)
    def _hit(i):
        return (lim_a if i % 2 == 0 else lim_b).check(k_conc, 10, 60).allowed
    with concurrent.futures.ThreadPoolExecutor(max_workers=8) as ex:
        results = list(ex.map(_hit, range(14)))
    assert sum(1 for x in results if x) == 10, results
    assert sum(1 for x in results if not x) == 4, results

    ttl = c_a.pttl(k_conc)
    assert ttl > 0, ttl
    print("REDIS_SHARED_COUNTER_OK=true")
    print("REDIS_CONCURRENT_ATOMIC_OK=true allowed=10 blocked=4")
    print("REDIS_IDENTITY_ISOLATION_OK=true")
    print("REDIS_TTL_MS_POSITIVE=true")

    # Fault-injection fail-closed check (no in-memory fallback)
    class _BrokenRedis:
        def eval(self, *args, **kwargs):
            raise ConnectionError("simulated outage")
        def ping(self):
            return False
    broken = RedisRateLimiter(_BrokenRedis())
    failed_closed = False
    try:
        broken.check(k_shared, 5, 60)
    except ConnectionError:
        failed_closed = True
    assert failed_closed, "RedisRateLimiter did not fail closed"
    print("FAIL_CLOSED_OUTAGE_OK=true")
    print("STAGE3_4_OK=true")
finally:
    for k in created_keys:
        try:
            c_a.delete(k)
        except Exception:
            pass
    lim_a.close()
    lim_b.close()
'@
$stage3Py | docker compose exec -T backend python -
if ($LASTEXITCODE -ne 0) {
    throw "Stage 3/4 failed (exit $LASTEXITCODE)."
}

Write-Host "3/5 Probing HTTP /api/auth/login rate limit (429 + headers) and /api/health exemption..."
$got429 = $false
$retryAfter = $null
$limitHeader = $null
for ($i = 1; $i -le 15; $i++) {
    try {
        $resp = Invoke-WebRequest -Uri "$BaseUrl/api/auth/login" `
          -Method Post -ContentType "application/json" `
          -Body '{"email":"rl-probe@invalid.example","password":"not-a-real-password"}' `
          -UseBasicParsing -TimeoutSec 5 -ErrorAction Stop
    } catch {
        $httpResp = $_.Exception.Response
        if ($null -eq $httpResp) { throw }
        $code = [int]$httpResp.StatusCode
        if ($code -eq 429) {
            $got429 = $true
            $retryAfter = $httpResp.Headers["Retry-After"]
            $limitHeader = $httpResp.Headers["X-RateLimit-Limit"]
            break
        }
    }
}
if (-not $got429) {
    throw "Expected HTTP 429 from /api/auth/login within 15 requests, but did not receive 429."
}
Write-Host "HTTP_AUTH_429_OK=true Retry-After=$retryAfter X-RateLimit-Limit=$limitHeader"

$health = Invoke-RestMethod -Uri "$BaseUrl/api/health" -TimeoutSec 5
Write-Host "HTTP_HEALTH_EXEMPT_STATUS=$($health.status)"

Write-Host "4/5 Running existing live PostgreSQL RLS suite (no password reset)..."
& "$PSScriptRoot\run_live_rls_tests.ps1"
if ($LASTEXITCODE -ne 0) {
    throw "Live PostgreSQL RLS suite failed (exit $LASTEXITCODE)."
}

Write-Host "5/5 PHASE_13_2_1_LIVE_VERIFICATION=OK"
} finally {
    Pop-Location
}
