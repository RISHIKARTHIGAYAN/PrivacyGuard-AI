# PrivacyGuard AI — Verify Least-Privilege Auth Lookup Function Security
# Non-destructive read-only verification script. Never prints credentials, tokens, or password hashes.

$ErrorActionPreference = "Stop"

$repoRoot = Split-Path -Parent $PSScriptRoot
Push-Location $repoRoot
try {
    Write-Host "1/2 Verifying auth_lookup_user_by_email owner, role attributes, grants, and forced RLS..."
    $sql = @'
DO $$
DECLARE
    v_owner TEXT;
    v_super BOOLEAN;
    v_login BOOLEAN;
    v_createdb BOOLEAN;
    v_createrole BOOLEAN;
    v_inherit BOOLEAN;
    v_bypassrls BOOLEAN;
    v_secdef BOOLEAN;
    v_config TEXT[];
    v_public_exec BOOLEAN;
    v_app_exec BOOLEAN;
    v_app_member BOOLEAN;
    v_owner_writes INT;
    v_rls_count INT;
BEGIN
    SELECT pg_get_userbyid(p.proowner), r.rolsuper, r.rolcanlogin, r.rolcreatedb,
           r.rolcreaterole, r.rolinherit, r.rolbypassrls, p.prosecdef, p.proconfig
    INTO v_owner, v_super, v_login, v_createdb, v_createrole, v_inherit, v_bypassrls, v_secdef, v_config
    FROM pg_proc p
    JOIN pg_namespace n ON n.oid = p.pronamespace
    JOIN pg_roles r ON r.oid = p.proowner
    WHERE n.nspname = 'public' AND p.proname = 'auth_lookup_user_by_email';

    IF NOT FOUND THEN
        RAISE EXCEPTION 'auth_lookup_user_by_email not found';
    END IF;

    RAISE NOTICE 'FN_OWNER=% SUPER=% LOGIN=% CREATEDB=% CREATEROLE=% INHERIT=% BYPASSRLS=% SECDEF=% CONFIG=%',
        v_owner, v_super, v_login, v_createdb, v_createrole, v_inherit, v_bypassrls, v_secdef, v_config;

    IF v_super THEN
        RAISE EXCEPTION 'FAIL: Function owner % is a SUPERUSER', v_owner;
    END IF;
    IF v_login THEN
        RAISE EXCEPTION 'FAIL: Function owner % has LOGIN enabled', v_owner;
    END IF;
    IF v_createdb OR v_createrole OR v_inherit THEN
        RAISE EXCEPTION 'FAIL: Function owner % has excessive role attributes', v_owner;
    END IF;
    IF v_owner <> 'privacyguard_auth_lookup' THEN
        RAISE EXCEPTION 'FAIL: Unexpected function owner %', v_owner;
    END IF;
    IF NOT v_secdef THEN
        RAISE EXCEPTION 'FAIL: Function is not SECURITY DEFINER';
    END IF;
    IF v_config IS NULL OR NOT ('search_path=pg_catalog, public' = ANY(v_config)) THEN
        RAISE EXCEPTION 'FAIL: search_path not fixed to pg_catalog, public';
    END IF;

    SELECT has_function_privilege('public', 'public.auth_lookup_user_by_email(text)', 'EXECUTE') INTO v_public_exec;
    SELECT has_function_privilege('privacyguard_app', 'public.auth_lookup_user_by_email(text)', 'EXECUTE') INTO v_app_exec;
    SELECT pg_has_role('privacyguard_app', 'privacyguard_auth_lookup', 'MEMBER') INTO v_app_member;

    RAISE NOTICE 'PUBLIC_EXEC=% APP_EXEC=% APP_MEMBER_OF_OWNER=%', v_public_exec, v_app_exec, v_app_member;

    IF v_public_exec THEN
        RAISE EXCEPTION 'FAIL: PUBLIC can execute auth_lookup_user_by_email';
    END IF;
    IF NOT v_app_exec THEN
        RAISE EXCEPTION 'FAIL: privacyguard_app cannot execute auth_lookup_user_by_email';
    END IF;
    IF v_app_member THEN
        RAISE EXCEPTION 'FAIL: privacyguard_app is a member of privacyguard_auth_lookup';
    END IF;

    SELECT COUNT(*) INTO v_owner_writes
    FROM information_schema.role_table_grants
    WHERE grantee = 'privacyguard_auth_lookup'
      AND privilege_type IN ('INSERT', 'UPDATE', 'DELETE', 'TRUNCATE', 'REFERENCES', 'TRIGGER');

    IF v_owner_writes > 0 THEN
        RAISE EXCEPTION 'FAIL: privacyguard_auth_lookup has % write/mutation table grants', v_owner_writes;
    END IF;

    SELECT COUNT(*) INTO v_rls_count
    FROM pg_class c
    JOIN pg_namespace n ON n.oid = c.relnamespace
    WHERE n.nspname = 'public'
      AND c.relrowsecurity
      AND c.relforcerowsecurity;

    RAISE NOTICE 'FORCED_RLS_TABLES=%', v_rls_count;
    IF v_rls_count < 19 THEN
        RAISE EXCEPTION 'FAIL: Expected at least 19 forced-RLS tables, found %', v_rls_count;
    END IF;

    RAISE NOTICE 'AUTH_LOOKUP_SECURITY_VERIFY_OK=true';
END $$;
'@
    $sql | docker compose exec -T postgres psql -U privacyguard -d privacyguard -v ON_ERROR_STOP=1
    if ($LASTEXITCODE -ne 0) { throw "Auth lookup security verification failed." }

    Write-Host "2/2 Verifying restricted app role lookup returns 0 rows for nonexistent email (no secret output)..."
    $probePy = @'
from backend.db import get_conn
with get_conn() as conn:
    rows = conn.execute("SELECT * FROM public.auth_lookup_user_by_email(?)", ("nonexistent-security-probe@invalid.example",)).fetchall()
    assert len(rows) == 0, len(rows)
    print("RESTRICTED_APP_UNKNOWN_EMAIL_LOOKUP_OK=true")
'@
    $probePy | docker compose exec -T backend python -
    if ($LASTEXITCODE -ne 0) { throw "Restricted role lookup probe failed." }

    Write-Host "AUTH_LOOKUP_SECURITY_VERIFICATION=OK"
} finally {
    Pop-Location
}
