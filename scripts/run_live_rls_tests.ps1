# PrivacyGuard AI — Automated Safe Live PostgreSQL RLS Test Runner (Phase 13.1.3)
# Single-command invocation:
#   .\scripts\run_live_rls_tests.ps1
#
# Optional modes:
#   .\scripts\run_live_rls_tests.ps1 -Diagnose            # Auth + transport check only
#   .\scripts\run_live_rls_tests.ps1 -ResetTempPasswords  # Opt-in CSPRNG reset before run

param(
    [switch]$Diagnose,
    [switch]$ResetTempPasswords
)

$ErrorActionPreference = "Stop"

function New-StrongTempPassword {
    param([int]$ByteLength = 24)
    $bytes = New-Object byte[] $ByteLength
    $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
    try {
        $rng.GetBytes($bytes)
    } finally {
        $rng.Dispose()
    }
    return [Convert]::ToBase64String($bytes).Replace("+", "-").Replace("/", "_").TrimEnd("=")
}

function Invoke-PyStdinAuthCheck {
    param(
        [Parameter(Mandatory = $true)][string]$Label,
        [Parameter(Mandatory = $true)][string]$EnvKey,
        [Parameter(Mandatory = $true)][string]$User
    )
    $py = @'
import os
import sys
import psycopg

label = os.environ["PG_CHECK_LABEL"]
env_key = os.environ["PG_CHECK_ENV_KEY"]
user = os.environ["PG_CHECK_USER"]
pw = os.environ.get(env_key, "")
print(label + "_CONTAINER_ENV_PRESENT=" + str(bool(pw)).lower())
if not pw:
    print(label + "_AUTH=FAIL (missing env)")
    sys.exit(1)
try:
    conn = psycopg.connect(
        host="postgres",
        port=5432,
        dbname="privacyguard_rls_test",
        user=user,
        password=pw,
    )
    db, usr = conn.execute("SELECT current_database(), current_user").fetchone()
    conn.close()
    ok = (db == "privacyguard_rls_test" and "test" in db.lower() and db != "privacyguard")
    print(label + "_AUTH=" + ("OK" if ok else "FAIL") + " db=" + str(db) + " user=" + str(usr))
    sys.exit(0 if ok else 2)
except Exception:
    print(label + "_AUTH=FAIL")
    sys.exit(1)
'@
    $py | docker compose run --rm -T --no-deps `
      -e $EnvKey `
      -e "PG_CHECK_LABEL=$Label" `
      -e "PG_CHECK_ENV_KEY=$EnvKey" `
      -e "PG_CHECK_USER=$User" `
      --entrypoint python backend -
    return ($LASTEXITCODE -eq 0)
}

function Reset-RolePassword {
    param(
        [Parameter(Mandatory = $true)][string]$RoleName,
        [Parameter(Mandatory = $true)][string]$EnvKey
    )
    if ($RoleName -notin @("privacyguard", "privacyguard_app")) {
        throw "Refusing to reset unexpected role: $RoleName"
    }
    # PostgreSQL 16 psql \getenv reads the secret directly from container env (no sh wrapper,
    # no CLI args, no PowerShell quote stripping, no heredoc CRLF issues), and :'pw' safely SQL-escapes it.
    $sql = "\getenv pw $EnvKey`nALTER ROLE $RoleName WITH PASSWORD :'pw';`n"
    $sql | docker compose exec -T -e $EnvKey postgres psql -v ON_ERROR_STOP=1 -U privacyguard -d privacyguard_rls_test | Out-Null
    if ($LASTEXITCODE -ne 0) {
        throw "Failed to update temporary password for role '$RoleName' (exit $LASTEXITCODE)."
    }
}

$hadAdminPw = Test-Path Env:PG_ADMIN_PW
$origAdminPw = if ($hadAdminPw) { $env:PG_ADMIN_PW } else { $null }
$hadAppPw = Test-Path Env:PG_APP_PW
$origAppPw = if ($hadAppPw) { $env:PG_APP_PW } else { $null }
$hadComposeAppPw = Test-Path Env:POSTGRES_APP_PASSWORD
$origComposeAppPw = if ($hadComposeAppPw) { $env:POSTGRES_APP_PASSWORD } else { $null }
$setComposeAppPwPlaceholder = $false

$adminSec = $null
$appSec   = $null
$adminBstr = [IntPtr]::Zero
$appBstr   = [IntPtr]::Zero
$resetRoles = New-Object System.Collections.Generic.List[string]

try {
    # Satisfy Compose interpolation for docker-compose.yml without overwriting a real value
    if (-not $hadComposeAppPw -or [string]::IsNullOrEmpty($env:POSTGRES_APP_PASSWORD)) {
        $env:POSTGRES_APP_PASSWORD = "compose-parse-placeholder"
        $setComposeAppPwPlaceholder = $true
    }

    Write-Host "1/6 Checking Docker and PostgreSQL service health..."
    docker info *> $null
    if ($LASTEXITCODE -ne 0) {
        throw "Docker is not available or not running. Start Docker Desktop and retry."
    }
    $pgContainer = docker compose ps -q postgres
    if ([string]::IsNullOrWhiteSpace($pgContainer)) {
        throw "PostgreSQL Compose service 'postgres' is not running. Start it with 'docker compose up -d postgres'."
    }
    $pgHealth = docker inspect --format "{{if .State.Health}}{{.State.Health.Status}}{{else}}{{.State.Status}}{{end}}" $pgContainer
    if ($pgHealth -notin @("healthy", "running")) {
        throw "PostgreSQL container is not healthy (status: $pgHealth)."
    }
    Write-Host "DOCKER_OK=true POSTGRES_HEALTH=$pgHealth"

    # Collect credentials securely unless -ResetTempPasswords is explicitly requested
    if ($ResetTempPasswords) {
        Write-Host ""
        Write-Host "WARNING: PostgreSQL role passwords are CLUSTER-WIDE." -ForegroundColor Yellow
        Write-Host "Resetting 'privacyguard' and 'privacyguard_app' affects EVERY database using them." -ForegroundColor Yellow
        $confirm = Read-Host "Type YES to confirm cluster-wide temporary password reset"
        if ($confirm -cne "YES") {
            Write-Host "Aborted by user. No passwords were changed."
            exit 0
        }
        $env:PG_ADMIN_PW = New-StrongTempPassword
        $env:PG_APP_PW   = New-StrongTempPassword
        Reset-RolePassword -RoleName "privacyguard" -EnvKey "PG_ADMIN_PW"
        $resetRoles.Add("privacyguard")
        Reset-RolePassword -RoleName "privacyguard_app" -EnvKey "PG_APP_PW"
        $resetRoles.Add("privacyguard_app")
        Write-Host "TEMP_PASSWORDS_APPLIED=privacyguard,privacyguard_app"
    } else {
        # Prefer durable untracked .env URLs created by scripts/reset_pg_credentials.ps1
        # (no manual re-typing of CSPRNG passwords, no secret printing).
        $dotEnvPath = Join-Path (Get-Location) ".env"
        if ([string]::IsNullOrEmpty($env:PG_ADMIN_PW) -or [string]::IsNullOrEmpty($env:PG_APP_PW)) {
            if (Test-Path $dotEnvPath) {
                $migUrl = $null
                $appUrl = $null
                foreach ($line in [System.IO.File]::ReadAllLines($dotEnvPath)) {
                    if ($line -match "^\s*MIGRATION_DATABASE_URL\s*=\s*(.+?)\s*$") {
                        $migUrl = $Matches[1].Trim('"').Trim("'")
                    } elseif ($line -match "^\s*DATABASE_URL\s*=\s*(.+?)\s*$") {
                        $appUrl = $Matches[1].Trim('"').Trim("'")
                    }
                }
                if ([string]::IsNullOrEmpty($env:PG_ADMIN_PW) -and $migUrl) {
                    try {
                        $migUri = [System.Uri]$migUrl
                        if ($migUri.UserInfo -match "^([^:]+):(.+)$" -and $Matches[1] -eq "privacyguard") {
                            $env:PG_ADMIN_PW = [System.Uri]::UnescapeDataString($Matches[2])
                        }
                    } catch { }
                }
                if ([string]::IsNullOrEmpty($env:PG_APP_PW) -and $appUrl) {
                    try {
                        $appUri = [System.Uri]$appUrl
                        if ($appUri.UserInfo -match "^([^:]+):(.+)$" -and $Matches[1] -eq "privacyguard_app") {
                            $env:PG_APP_PW = [System.Uri]::UnescapeDataString($Matches[2])
                        }
                    } catch { }
                }
                Remove-Variable migUrl, appUrl, migUri, appUri -ErrorAction SilentlyContinue
            }
        }

        if (-not [string]::IsNullOrEmpty($env:PG_ADMIN_PW) -and -not [string]::IsNullOrEmpty($env:PG_APP_PW)) {
            Write-Host "CREDENTIAL_SOURCE=ENV_OR_DOTENV"
        } else {
            $adminSec = Read-Host "Admin password (privacyguard)" -AsSecureString
            $appSec   = Read-Host "App password (privacyguard_app)" -AsSecureString
            $adminBstr = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($adminSec)
            $appBstr   = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($appSec)
            $env:PG_ADMIN_PW = [Runtime.InteropServices.Marshal]::PtrToStringBSTR($adminBstr)
            $env:PG_APP_PW   = [Runtime.InteropServices.Marshal]::PtrToStringBSTR($appBstr)
            Write-Host "CREDENTIAL_SOURCE=SECURE_PROMPT"
        }

        if ([string]::IsNullOrEmpty($env:PG_ADMIN_PW)) {
            throw "Admin password cannot be empty."
        }
        if ([string]::IsNullOrEmpty($env:PG_APP_PW)) {
            throw "App password cannot be empty."
        }
        Write-Host "ADMIN_ENV_PRESENT=true"
        Write-Host "APP_ENV_PRESENT=true"
    }

    Write-Host "2/6 Validating TCP authentication against privacyguard_rls_test..."
    $adminOk = Invoke-PyStdinAuthCheck -Label "ADMIN" -EnvKey "PG_ADMIN_PW" -User "privacyguard"
    $appOk   = Invoke-PyStdinAuthCheck -Label "APP"   -EnvKey "PG_APP_PW"   -User "privacyguard_app"

    if ($Diagnose) {
        if ($adminOk -and $appOk) {
            Write-Host "DIAGNOSE_COMPLETE=OK"
            exit 0
        }
        throw "DIAGNOSE_COMPLETE=FAIL (adminOk=$adminOk, appOk=$appOk)"
    }

    # Offer targeted cluster-wide temp password reset ONLY for roles that failed auth
    if (-not $adminOk -or -not $appOk) {
        $failedRoles = @()
        if (-not $adminOk) { $failedRoles += "privacyguard" }
        if (-not $appOk)   { $failedRoles += "privacyguard_app" }
        Write-Host ""
        Write-Host "WARNING: Authentication failed for: $($failedRoles -join ', ')" -ForegroundColor Yellow
        Write-Host "PostgreSQL role passwords are CLUSTER-WIDE and affect EVERY database using those roles." -ForegroundColor Yellow
        Write-Host "Existing role attributes, grants, databases, and RLS policies will NOT be modified." -ForegroundColor Yellow
        Write-Host "Original password hashes cannot be read from PostgreSQL, so temporary passwords" -ForegroundColor Yellow
        Write-Host "cannot be automatically reverted to the previous unknown password." -ForegroundColor Yellow
        $confirm = Read-Host "Type YES to set CSPRNG temporary password(s) for ($($failedRoles -join ', ')) and continue"
        if ($confirm -cne "YES") {
            throw "Authentication failed and password reset was not approved. Stopping."
        }
        if (-not $adminOk) {
            $env:PG_ADMIN_PW = New-StrongTempPassword
            Reset-RolePassword -RoleName "privacyguard" -EnvKey "PG_ADMIN_PW"
            $resetRoles.Add("privacyguard")
            $adminOk = Invoke-PyStdinAuthCheck -Label "ADMIN" -EnvKey "PG_ADMIN_PW" -User "privacyguard"
            if (-not $adminOk) { throw "Admin TCP auth still failed after temporary password reset." }
        }
        if (-not $appOk) {
            $env:PG_APP_PW = New-StrongTempPassword
            Reset-RolePassword -RoleName "privacyguard_app" -EnvKey "PG_APP_PW"
            $resetRoles.Add("privacyguard_app")
            $appOk = Invoke-PyStdinAuthCheck -Label "APP" -EnvKey "PG_APP_PW" -User "privacyguard_app"
            if (-not $appOk) { throw "App TCP auth still failed after temporary password reset." }
        }
    }
    Write-Host "TEST_DATABASE_GUARD_OK"

    Write-Host "3/6 Running live PostgreSQL RLS tests..."
    docker compose run --rm --no-deps `
      -v "${PWD}/tests:/app/tests:ro" `
      -e PYTHONPATH=/app `
      -e PG_ADMIN_PW -e PG_APP_PW `
      -e PRIVACYGUARD_PG_ADMIN_TEST_URL= `
      -e PRIVACYGUARD_PG_TEST_URL= `
      -e PRIVACYGUARD_PG_HOST=postgres `
      -e PRIVACYGUARD_PG_PORT=5432 `
      -e PRIVACYGUARD_PG_DB=privacyguard_rls_test `
      -e PRIVACYGUARD_PG_ADMIN_USER=privacyguard `
      -e PRIVACYGUARD_PG_APP_USER=privacyguard_app `
      --entrypoint python backend -m pytest tests/test_phase13_1_3_live_postgres.py -v
    $liveExit = $LASTEXITCODE
    if ($liveExit -ne 0) {
        throw "Live RLS pytest failed (exit $liveExit)."
    }

    Write-Host "4/6 Running offline Phase 13.1.3 database tests..."
    docker compose run --rm --no-deps `
      -v "${PWD}/tests:/app/tests:ro" `
      -e PYTHONPATH=/app `
      --entrypoint python backend -m pytest tests/test_phase13_1_3_database.py -v
    $offlineExit = $LASTEXITCODE
    if ($offlineExit -ne 0) {
        throw "Offline DB pytest failed (exit $offlineExit)."
    }

    Write-Host "5/6 Verifying database security (read-only)..."
    $verifyPy = @'
import os
import sys
import psycopg

pw = os.environ.get("PG_ADMIN_PW", "")
if not pw:
    print("VERIFY_SECURITY=FAIL (missing PG_ADMIN_PW)")
    sys.exit(1)

conn = psycopg.connect(
    host="postgres",
    port=5432,
    dbname="privacyguard_rls_test",
    user="privacyguard",
    password=pw,
)
try:
    cur = conn.cursor()
    db = cur.execute("SELECT current_database()").fetchone()[0]
    if db != "privacyguard_rls_test":
        print("DB_GUARD=FAIL db=" + str(db))
        sys.exit(2)

    role = cur.execute(
        "SELECT rolcanlogin, rolsuper, rolbypassrls, rolcreatedb, rolcreaterole "
        "FROM pg_roles WHERE rolname = 'privacyguard_app'"
    ).fetchone()
    assert role == (True, False, False, False, False), "Unexpected app role flags: " + str(role)

    schema_usage, schema_create = cur.execute(
        "SELECT has_schema_privilege('privacyguard_app', 'public', 'USAGE'), "
        "has_schema_privilege('privacyguard_app', 'public', 'CREATE')"
    ).fetchone()
    assert schema_usage is True and schema_create is False, "Unexpected public schema privileges"

    alembic_privs = cur.execute(
        "SELECT has_table_privilege('privacyguard_app', 'public.alembic_version', 'SELECT'), "
        "has_table_privilege('privacyguard_app', 'public.alembic_version', 'INSERT'), "
        "has_table_privilege('privacyguard_app', 'public.alembic_version', 'UPDATE'), "
        "has_table_privilege('privacyguard_app', 'public.alembic_version', 'DELETE')"
    ).fetchone()
    assert alembic_privs == (False, False, False, False), "App role has privileges on alembic_version"

    tenants_privs = cur.execute(
        "SELECT has_table_privilege('privacyguard_app', 'public.tenants', 'SELECT'), "
        "has_table_privilege('privacyguard_app', 'public.tenants', 'INSERT'), "
        "has_table_privilege('privacyguard_app', 'public.tenants', 'UPDATE'), "
        "has_table_privilege('privacyguard_app', 'public.tenants', 'DELETE')"
    ).fetchone()
    assert tenants_privs == (True, False, False, False), "App role must be SELECT-only on tenants"

    rls_count = cur.execute(
        "SELECT count(*) FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace "
        "WHERE n.nspname = 'public' AND c.relkind = 'r' AND c.relrowsecurity AND c.relforcerowsecurity"
    ).fetchone()[0]
    assert rls_count == 19, "Expected 19 tables with RLS + FORCE RLS, got " + str(rls_count)

    policy_count = cur.execute(
        "SELECT count(*) FROM pg_policies WHERE schemaname = 'public'"
    ).fetchone()[0]
    assert policy_count == 19, "Expected 19 RLS policies, got " + str(policy_count)

    seq_priv_count = cur.execute(
        "SELECT count(*) FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace "
        "WHERE n.nspname = 'public' AND c.relkind = 'S' AND ("
        "has_sequence_privilege('privacyguard_app', c.oid, 'USAGE') OR "
        "has_sequence_privilege('privacyguard_app', c.oid, 'SELECT') OR "
        "has_sequence_privilege('privacyguard_app', c.oid, 'UPDATE'))"
    ).fetchone()[0]
    assert seq_priv_count == 0, "Expected 0 sequence privileges for privacyguard_app"

    print("SECURITY_VERIFY_OK db=" + db + " rls_tables=" + str(rls_count) + " policies=" + str(policy_count))
finally:
    conn.close()
'@
    $verifyPy | docker compose run --rm -T --no-deps `
      -e PG_ADMIN_PW `
      --entrypoint python backend -
    if ($LASTEXITCODE -ne 0) {
        throw "Read-only security verification failed (exit $LASTEXITCODE)."
    }

    Write-Host "6/6 Complete."
    if ($resetRoles.Count -gt 0) {
        Write-Host ""
        Write-Host "NOTE: Temporary CSPRNG passwords were set for cluster-wide role(s): $($resetRoles -join ', ')." -ForegroundColor Yellow
        Write-Host "Previous password hashes cannot be restored automatically; update them via psql \\password if needed." -ForegroundColor Yellow
    } else {
        Write-Host "No role passwords were changed."
    }
} finally {
    if ($adminBstr -ne [IntPtr]::Zero) { [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($adminBstr) }
    if ($appBstr -ne [IntPtr]::Zero)   { [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($appBstr) }
    if ($hadAdminPw) {
        $env:PG_ADMIN_PW = $origAdminPw
    } else {
        Remove-Item Env:PG_ADMIN_PW -ErrorAction SilentlyContinue
    }
    if ($hadAppPw) {
        $env:PG_APP_PW = $origAppPw
    } else {
        Remove-Item Env:PG_APP_PW -ErrorAction SilentlyContinue
    }
    if ($setComposeAppPwPlaceholder) {
        if ($hadComposeAppPw) {
            $env:POSTGRES_APP_PASSWORD = $origComposeAppPw
        } else {
            Remove-Item Env:POSTGRES_APP_PASSWORD -ErrorAction SilentlyContinue
        }
    }
    Remove-Variable adminSec, appSec -ErrorAction SilentlyContinue
}
