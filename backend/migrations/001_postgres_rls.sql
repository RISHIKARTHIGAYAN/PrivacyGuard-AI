-- PrivacyGuard AI — Phase 13.1.3 PostgreSQL Row-Level Security (RLS) Policy Script
-- Apply with a migration role AFTER creating tables via Alembic/schema migration.
-- Application connections MUST use a restricted role (no SUPERUSER, no BYPASSRLS)
-- and set transaction-local context: SELECT set_config('app.tenant_id', '<tenant_id>', true);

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
            EXECUTE format('ALTER TABLE public.%I ENABLE ROW LEVEL SECURITY', tbl);
            EXECUTE format('ALTER TABLE public.%I FORCE ROW LEVEL SECURITY', tbl);
            EXECUTE format('DROP POLICY IF EXISTS tenant_isolation_%I ON public.%I', tbl, tbl);
            EXECUTE format(
                'CREATE POLICY tenant_isolation_%I ON public.%I '
                'USING (tenant_id = current_setting(''app.tenant_id'', true)) '
                'WITH CHECK (tenant_id = current_setting(''app.tenant_id'', true))',
                tbl,
                tbl
            );
        END IF;
    END LOOP;
END $$;
