# PrivacyGuard AI — Phase 18 Live Auth & JWT Revocation HTTP Verification
# Uses environment-supplied synthetic credentials (never hardcoded, never printed).
# Usage:
#   $env:PG_TEST_EMAIL = "synthetic-user@example.com"
#   $env:PG_TEST_PASSWORD = "<synthetic-password>"
#   .\scripts\verify_phase18_auth.ps1

param(
    [string]$BaseUrl = "http://127.0.0.1:8001"
)

$ErrorActionPreference = "Stop"
$BaseUrl = $BaseUrl.Trim().TrimEnd("/")

$email = $env:PG_TEST_EMAIL
$password = $env:PG_TEST_PASSWORD
if ([string]::IsNullOrWhiteSpace($email) -or [string]::IsNullOrWhiteSpace($password)) {
    throw "Set PG_TEST_EMAIL and PG_TEST_PASSWORD environment variables for a synthetic test account."
}

Write-Host "1/5 Verifying invalid login returns 401..."
$invalidBody = @{ email = $email; password = "invalid-phase18-check" } | ConvertTo-Json
try {
    Invoke-WebRequest -Uri "$BaseUrl/api/auth/login" -Method Post -ContentType "application/json" -Body $invalidBody -UseBasicParsing -ErrorAction Stop | Out-Null
    throw "Expected HTTP 401 for invalid password."
} catch {
    $code = [int]$_.Exception.Response.StatusCode
    if ($code -ne 401) { throw "Expected 401, got $code." }
    Write-Host "INVALID_LOGIN_401_OK=true"
}

Write-Host "2/5 Verifying valid login returns token (token value never printed)..."
$validBody = @{ email = $email; password = $password } | ConvertTo-Json
$loginResp = Invoke-RestMethod -Uri "$BaseUrl/api/auth/login" -Method Post -ContentType "application/json" -Body $validBody -TimeoutSec 10
if (-not $loginResp.access_token) { throw "Missing access_token in login response." }
$headers = @{ Authorization = "Bearer $($loginResp.access_token)" }
Write-Host ("VALID_LOGIN_OK=true role={0} tenant={1}" -f $loginResp.user.role, $loginResp.user.tenant_slug)

Write-Host "3/5 Verifying /api/auth/me with active session..."
$meResp = Invoke-RestMethod -Uri "$BaseUrl/api/auth/me" -Headers $headers -TimeoutSec 10
if ($meResp.user.email -ne $email) { throw "Unexpected user identity returned by /api/auth/me." }
Write-Host "AUTH_ME_OK=true"

Write-Host "4/5 Verifying POST /api/auth/logout revokes session..."
$logoutResp = Invoke-RestMethod -Uri "$BaseUrl/api/auth/logout" -Method Post -Headers $headers -TimeoutSec 10
if ($logoutResp.revoked -ne $true) { throw "Expected revoked=true from logout." }
Write-Host "LOGOUT_REVOKED_OK=true"

Write-Host "5/5 Verifying revoked token is rejected with 401..."
try {
    Invoke-WebRequest -Uri "$BaseUrl/api/auth/me" -Headers $headers -UseBasicParsing -ErrorAction Stop | Out-Null
    throw "Expected HTTP 401 for revoked token."
} catch {
    $code = [int]$_.Exception.Response.StatusCode
    if ($code -ne 401) { throw "Expected 401 for revoked token, got $code." }
    Write-Host "REVOKED_TOKEN_401_OK=true"
}

Write-Host "PHASE_18_LIVE_AUTH_AND_REVOCATION=OK"
