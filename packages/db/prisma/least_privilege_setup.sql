-- ==============================================================================
-- Least-Privilege PostgreSQL Role Setup for PipelineGuard
-- Run as a PostgreSQL superuser (e.g. `postgres`) once when provisioning.
-- Replace CHANGE_ME_APP_PASSWORD with a strong generated password before running.
-- ==============================================================================

DO $$
BEGIN
  IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'pipelineguard_app') THEN
    CREATE ROLE pipelineguard_app LOGIN PASSWORD 'CHANGE_ME_APP_PASSWORD' NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT;
  END IF;
END
$$;

GRANT CONNECT ON DATABASE pipelineguard TO pipelineguard_app;
GRANT USAGE ON SCHEMA public TO pipelineguard_app;

-- Standard operational permissions on application tables
GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO pipelineguard_app;
GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO pipelineguard_app;

-- Restrict AuditLog to append-only (no UPDATE, DELETE, or TRUNCATE)
REVOKE UPDATE, DELETE, TRUNCATE ON TABLE "AuditLog" FROM pipelineguard_app;

-- Ensure future tables created by migrations get operational grants automatically
ALTER DEFAULT PRIVILEGES IN SCHEMA public
  GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO pipelineguard_app;
ALTER DEFAULT PRIVILEGES IN SCHEMA public
  GRANT USAGE, SELECT ON SEQUENCES TO pipelineguard_app;
