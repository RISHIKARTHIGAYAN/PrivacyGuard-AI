-- PrivacyGuard AI — Phase 14.1 / Release Validation Pre-Auth Lookup Function
--
-- Purpose:
--   Allows POST /api/auth/login to look up a user record by case-insensitive email
--   while keeping ENABLE + FORCE ROW LEVEL SECURITY strictly active on public.users
--   (and all other 18 tenant-owned tables).
--
-- Security properties:
--   - SECURITY DEFINER owned by the migration role (never privacyguard_app).
--   - Fixed safe search_path (pg_catalog, public) prevents search_path hijacking.
--   - No dynamic SQL; exact case-insensitive trimmed email match.
--   - Returns up to 2 rows (LIMIT 2) so the application fails closed on ambiguous
--     case-insensitive duplicates instead of picking an arbitrary tenant.
--   - Returns minimum fields required for password verification, tenant status
--     check, and JWT minting.
--   - Password verification stays strictly in Python (constant-time PBKDF2 compare).
--   - REVOKE ALL FROM PUBLIC; EXECUTE granted solely to privacyguard_app.
--
-- Note on FORCE ROW LEVEL SECURITY:
--   The owning migration role must have SUPERUSER or BYPASSRLS (default Docker
--   postgres:16-alpine POSTGRES_USER is SUPERUSER). Verify role attributes on host
--   with scripts/validate_release_live.ps1.
--
-- Rollback:
--   DROP FUNCTION IF EXISTS public.auth_lookup_user_by_email(text);

BEGIN;

DROP FUNCTION IF EXISTS public.auth_lookup_user_by_email(text);

CREATE FUNCTION public.auth_lookup_user_by_email(p_email text)
RETURNS TABLE (
    id text,
    tenant_id text,
    email text,
    full_name text,
    password_hash text,
    role text,
    status text,
    tenant_name text,
    tenant_slug text,
    tenant_status text
)
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path = pg_catalog, public
AS $$
    SELECT
        u.id,
        u.tenant_id,
        u.email,
        u.full_name,
        u.password_hash,
        u.role,
        u.status,
        t.name AS tenant_name,
        t.slug AS tenant_slug,
        t.status AS tenant_status
    FROM public.users u
    JOIN public.tenants t ON t.id = u.tenant_id
    WHERE lower(u.email) = lower(btrim(p_email))
    LIMIT 2;
$$;

REVOKE ALL ON FUNCTION public.auth_lookup_user_by_email(text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.auth_lookup_user_by_email(text) TO privacyguard_app;

COMMIT;
