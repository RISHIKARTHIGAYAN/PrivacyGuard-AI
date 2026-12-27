-- PrivacyGuard AI — Phase 13.1.3 Restricted Application Role Provisioning
-- Idempotent, least-privilege, ZERO embedded passwords.
--
-- Usage (run as administrative role 'privacyguard'):
--   Get-Content backend/migrations/002_create_restricted_app_role.sql |
--     docker compose exec -T postgres psql -U privacyguard -d privacyguard -v ON_ERROR_STOP=1
-- Then set the password interactively (never in SQL or shell history):
--   docker compose exec postgres psql -U privacyguard -d privacyguard -c "\password privacyguard_app"

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'privacyguard_app') THEN
        CREATE ROLE privacyguard_app LOGIN NOSUPERUSER NOBYPASSRLS NOCREATEROLE NOCREATEDB;
    END IF;
END $$;

ALTER ROLE privacyguard_app LOGIN NOSUPERUSER NOBYPASSRLS NOCREATEROLE NOCREATEDB;

-- Minimum schema access (no CREATE privilege on public)
REVOKE CREATE ON SCHEMA public FROM privacyguard_app;
GRANT USAGE ON SCHEMA public TO privacyguard_app;

-- Explicitly deny runtime access to Alembic migration metadata
DO $$
BEGIN
    IF to_regclass('public.alembic_version') IS NOT NULL THEN
        EXECUTE 'REVOKE ALL ON TABLE public.alembic_version FROM privacyguard_app';
    END IF;
END $$;

-- Tenants table: read-only for runtime identity (provisioning/seeding belongs to migration role)
DO $$
BEGIN
    IF to_regclass('public.tenants') IS NOT NULL THEN
        EXECUTE 'REVOKE ALL ON TABLE public.tenants FROM privacyguard_app';
        EXECUTE 'GRANT SELECT ON TABLE public.tenants TO privacyguard_app';
    END IF;
END $$;

-- Least-privilege DML grants explicitly on the 19 RLS-protected tenant-owned tables only
DO $$
DECLARE
    tbl TEXT;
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
        IF to_regclass(format('public.%I', tbl)) IS NOT NULL THEN
            EXECUTE format('REVOKE ALL ON TABLE public.%I FROM privacyguard_app', tbl);
            EXECUTE format('GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE public.%I TO privacyguard_app', tbl);
        END IF;
    END LOOP;
END $$;
