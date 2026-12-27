-- PrivacyGuard AI — Migration 004: Least-Privilege Owner for Pre-Auth Lookup Function
--
-- Objective:
--   Eliminate PostgreSQL SUPERUSER ownership of public.auth_lookup_user_by_email(text)
--   by transferring ownership to a dedicated NOLOGIN, NOSUPERUSER role with the
--   absolute minimum column-level SELECT grants.
--
-- Why BYPASSRLS is required on privacyguard_auth_lookup (and NOT SUPERUSER):
--   - All 19 tenant-owned tables (including public.users) enforce ENABLE + FORCE
--     ROW LEVEL SECURITY using current_setting('app.tenant_id', true).
--   - Pre-authentication login (POST /api/auth/login) has no verified tenant_id yet.
--   - In PostgreSQL, FORCE ROW LEVEL SECURITY applies even to the table owner unless
--     the role holds BYPASSRLS.
--   - A dedicated NOLOGIN, NOSUPERUSER, NOCREATEDB, NOCREATEROLE, NOINHERIT role
--     with BYPASSRLS and column-level SELECT ONLY cannot log in, cannot mutate data,
--     cannot create objects, cannot manage roles, and cannot be assumed via SET ROLE
--     by privacyguard_app.
--
-- Rollback (non-destructive; preserves roles and data):
--   ALTER FUNCTION public.auth_lookup_user_by_email(text) OWNER TO privacyguard;

BEGIN;

-- 1. Create or enforce least-privilege attributes on dedicated function-owner role.
DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'privacyguard_auth_lookup') THEN
        CREATE ROLE privacyguard_auth_lookup
            NOLOGIN
            NOSUPERUSER
            NOCREATEDB
            NOCREATEROLE
            NOINHERIT
            NOREPLICATION
            BYPASSRLS;
    ELSE
        ALTER ROLE privacyguard_auth_lookup
            NOLOGIN
            NOSUPERUSER
            NOCREATEDB
            NOCREATEROLE
            NOINHERIT
            NOREPLICATION
            BYPASSRLS;
    END IF;
END $$;

-- 2. Verify privacyguard_app is NOT a member of privacyguard_auth_lookup (fail closed).
DO $$
BEGIN
    IF pg_has_role('privacyguard_app', 'privacyguard_auth_lookup', 'MEMBER') THEN
        RAISE EXCEPTION 'Security violation: privacyguard_app must NOT be a member of privacyguard_auth_lookup';
    END IF;
END $$;

-- 3. Grant minimal schema usage + column-level SELECT only (zero write/CREATE grants).
REVOKE ALL ON SCHEMA public FROM privacyguard_auth_lookup;
GRANT USAGE ON SCHEMA public TO privacyguard_auth_lookup;

REVOKE ALL ON TABLE public.users FROM privacyguard_auth_lookup;
GRANT SELECT (id, tenant_id, email, full_name, password_hash, role, status)
    ON TABLE public.users TO privacyguard_auth_lookup;

REVOKE ALL ON TABLE public.tenants FROM privacyguard_auth_lookup;
GRANT SELECT (id, name, slug, status)
    ON TABLE public.tenants TO privacyguard_auth_lookup;

-- 4. Verify function exists with SECURITY DEFINER before transferring ownership.
DO $$
DECLARE
    v_secdef BOOLEAN;
BEGIN
    SELECT p.prosecdef
    INTO v_secdef
    FROM pg_proc p
    JOIN pg_namespace n ON n.oid = p.pronamespace
    WHERE n.nspname = 'public' AND p.proname = 'auth_lookup_user_by_email';

    IF NOT FOUND THEN
        RAISE EXCEPTION 'Required function public.auth_lookup_user_by_email(text) is missing. Apply 003_auth_lookup_function.sql first.';
    END IF;
    IF NOT v_secdef THEN
        RAISE EXCEPTION 'Function public.auth_lookup_user_by_email(text) must be SECURITY DEFINER.';
    END IF;
END $$;

-- 5. Transfer ownership and lock down EXECUTE privileges.
ALTER FUNCTION public.auth_lookup_user_by_email(text) OWNER TO privacyguard_auth_lookup;
REVOKE ALL ON FUNCTION public.auth_lookup_user_by_email(text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.auth_lookup_user_by_email(text) TO privacyguard_app;

-- 6. Post-condition assertion (fail closed if any invariant is violated).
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
BEGIN
    SELECT pg_get_userbyid(p.proowner), r.rolsuper, r.rolcanlogin, r.rolcreatedb,
           r.rolcreaterole, r.rolinherit, r.rolbypassrls, p.prosecdef, p.proconfig
    INTO v_owner, v_super, v_login, v_createdb, v_createrole, v_inherit, v_bypassrls, v_secdef, v_config
    FROM pg_proc p
    JOIN pg_namespace n ON n.oid = p.pronamespace
    JOIN pg_roles r ON r.oid = p.proowner
    WHERE n.nspname = 'public' AND p.proname = 'auth_lookup_user_by_email';

    IF v_owner <> 'privacyguard_auth_lookup' THEN
        RAISE EXCEPTION 'Expected owner privacyguard_auth_lookup, got %', v_owner;
    END IF;
    IF v_super OR v_login OR v_createdb OR v_createrole OR v_inherit THEN
        RAISE EXCEPTION 'Owner role privacyguard_auth_lookup has forbidden attributes (super=%, login=%, createdb=%, createrole=%, inherit=%)',
            v_super, v_login, v_createdb, v_createrole, v_inherit;
    END IF;
    IF NOT v_bypassrls THEN
        RAISE EXCEPTION 'Owner role privacyguard_auth_lookup must have BYPASSRLS for pre-auth forced-RLS lookup.';
    END IF;
    IF NOT v_secdef THEN
        RAISE EXCEPTION 'Function must remain SECURITY DEFINER.';
    END IF;
    IF v_config IS NULL OR NOT ('search_path=pg_catalog, public' = ANY(v_config)) THEN
        RAISE EXCEPTION 'Function search_path must remain fixed to pg_catalog, public.';
    END IF;
END $$;

COMMIT;
