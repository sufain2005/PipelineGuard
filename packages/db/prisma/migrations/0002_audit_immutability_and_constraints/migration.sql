-- Enforce append-only immutability on AuditLog
CREATE OR REPLACE FUNCTION prevent_audit_log_mutation()
RETURNS TRIGGER AS $$
BEGIN
  RAISE EXCEPTION 'AuditLog is append-only; UPDATE and DELETE operations are prohibited.';
END;
$$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS trg_audit_log_immutable ON "AuditLog";
CREATE TRIGGER trg_audit_log_immutable
  BEFORE UPDATE OR DELETE ON "AuditLog"
  FOR EACH ROW
  EXECUTE FUNCTION prevent_audit_log_mutation();

-- Additional domain integrity CHECK constraints
ALTER TABLE "Organisation"
  ADD CONSTRAINT chk_org_retention_days CHECK ("retentionDays" > 0),
  ADD CONSTRAINT chk_org_max_daily_scans CHECK ("maxDailyScans" > 0);

ALTER TABLE "DurableJob"
  ADD CONSTRAINT chk_job_attempts CHECK ("attempts" >= 0),
  ADD CONSTRAINT chk_job_max_attempts CHECK ("maxAttempts" > 0);

ALTER TABLE "PolicyVersion"
  ADD CONSTRAINT chk_policy_version_positive CHECK ("version" > 0);
