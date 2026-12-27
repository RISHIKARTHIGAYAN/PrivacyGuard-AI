-- PrivacyGuard AI — Phase 13.1.3 Database-Specific Least-Privilege Grants
-- Scope: CURRENT DATABASE ONLY. Apply to privacyguard_rls_test for live RLS tests.
-- Do NOT apply to primary 'privacyguard' database until explicitly approved.
-- Note: Zero SERIAL/IDENTITY sequences exist in SCHEMA_SQL (all PKs are TEXT IDs).

BEGIN;

REVOKE CREATE ON SCHEMA public FROM privacyguard_app;
GRANT USAGE ON SCHEMA public TO privacyguard_app;

-- Explicitly deny runtime access to Alembic migration metadata
DO $$
BEGIN
    IF to_regclass('public.alembic_version') IS NOT NULL THEN
        EXECUTE 'REVOKE ALL ON TABLE public.alembic_version FROM privacyguard_app';
    END IF;
END $$;

-- Tenants table: read-only for runtime identity
DO $$
BEGIN
    IF to_regclass('public.tenants') IS NULL THEN
        RAISE EXCEPTION 'Required table public.tenants is missing';
    END IF;
    EXECUTE 'REVOKE ALL ON TABLE public.tenants FROM privacyguard_app';
    EXECUTE 'GRANT SELECT ON TABLE public.tenants TO privacyguard_app';
END $$;

-- Fail-closed check + explicit DML grants on all 19 RLS-protected tenant-owned tables
DO $$
DECLARE
    tbl TEXT;
    rls_on BOOLEAN;
    force_on BOOLEAN;
    tenant_tables TEXT[] := ARRAY[
        'users',
        'ai_requests',
        'privacy_detections',
        'threats',
        'agents',
        'policies',
        'policy_versions',
        'policy_decisions',
        'providers',
        'audit_logs',
        'tenant_settings',
        'customers',
        'orders',
        'support_tickets',
        'agent_sessions',
        'agent_messages',
        'tool_calls',
        'approval_requests',
        'approval_idempotency'
    ];
BEGIN
    FOREACH tbl IN ARRAY tenant_tables LOOP
        SELECT c.relrowsecurity, c.relforcerowsecurity
        INTO rls_on, force_on
        FROM pg_class c
        JOIN pg_namespace n ON n.oid = c.relnamespace
        WHERE n.nspname = 'public' AND c.relname = tbl;

        IF NOT FOUND THEN
            RAISE EXCEPTION 'Required tenant-owned table public.% is missing', tbl;
        END IF;
        IF NOT rls_on OR NOT force_on THEN
            RAISE EXCEPTION 'Table public.% must have both ENABLE and FORCE ROW LEVEL SECURITY before granting privileges', tbl;
        END IF;

        EXECUTE format('REVOKE ALL ON TABLE public.%I FROM privacyguard_app', tbl);
        EXECUTE format('GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE public.%I TO privacyguard_app', tbl);
    END LOOP;
END $$;

COMMIT;
