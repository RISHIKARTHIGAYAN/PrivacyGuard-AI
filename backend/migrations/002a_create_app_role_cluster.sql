-- PrivacyGuard AI — Phase 13.1.3 Cluster-Level Restricted Role Provisioning
-- Scope: CLUSTER-WIDE (pg_roles only). Does NOT modify any database schema or table grants.
-- Does NOT set or overwrite the role password. Set password interactively via \password.

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'privacyguard_app') THEN
        CREATE ROLE privacyguard_app LOGIN NOSUPERUSER NOBYPASSRLS NOCREATEROLE NOCREATEDB;
    END IF;
END $$;

ALTER ROLE privacyguard_app LOGIN NOSUPERUSER NOBYPASSRLS NOCREATEROLE NOCREATEDB;
