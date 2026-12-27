# PrivacyGuard AI — Phase 13.2 Host Runtime Verification
# Verifies Docker Compose service health, PostgreSQL, Redis, backend, and frontend.
# Safe & read-only: never resets credentials, modifies .env, deletes volumes, or flushes Redis.

$ErrorActionPreference = "Stop"

Write-Host "1/5 Checking Docker availability..."
docker info *> $null
if ($LASTEXITCODE -ne 0) {
    throw "Docker is not available or not running."
}

Write-Host "2/5 Checking Compose service states..."
docker compose ps
if ($LASTEXITCODE -ne 0) {
    throw "Failed to inspect Compose services."
}

Write-Host "3/5 Verifying Redis PING inside redis container..."
$redisPing = docker compose exec -T redis redis-cli ping
if ($redisPing.Trim() -ne "PONG") {
    throw "Redis PING failed (got: $redisPing)."
}
Write-Host "REDIS_PING=PONG"

Write-Host "4/5 Verifying PostgreSQL readiness inside postgres container..."
docker compose exec -T postgres pg_isready -U privacyguard | Out-Null
if ($LASTEXITCODE -ne 0) {
    throw "PostgreSQL pg_isready failed."
}
Write-Host "POSTGRES_READY=true"

Write-Host "5/5 Probing backend /api/health and frontend HTTP..."
$backendHealth = Invoke-RestMethod -Uri "http://127.0.0.1:8000/api/health" -TimeoutSec 5
Write-Host "BACKEND_HEALTH=$($backendHealth.status)"
$frontendResp = Invoke-WebRequest -Uri "http://127.0.0.1:5173/" -UseBasicParsing -TimeoutSec 5
Write-Host "FRONTEND_HTTP=$($frontendResp.StatusCode)"

Write-Host "PHASE_13_2_HOST_CHECK=OK"
