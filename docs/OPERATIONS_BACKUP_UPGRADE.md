# Operations, Backup, Restore, Rollback & Upgrade Guide

## 1. Local & Production Backup (PostgreSQL)

Always back up your database before applying migrations or upgrades:

```powershell
# Logical compressed backup
& "C:\Program Files\PostgreSQL\18\bin\pg_dump.exe" -U postgres -h localhost -Fc -d pipelineguard -f pipelineguard_backup.dump
```

Keep an encrypted copy of `.env` (`ENCRYPTION_KEY_V1`, `BETTER_AUTH_SECRET`) in your password manager — without `ENCRYPTION_KEY_V1`, stored integration secrets cannot be decrypted after a restore.

---

## 2. Tested Restoration Procedure

Restore into a clean target database and verify row counts + audit log integrity:

```powershell
& "C:\Program Files\PostgreSQL\18\bin\createdb.exe" -U postgres -h localhost pipelineguard_restore_test
& "C:\Program Files\PostgreSQL\18\bin\pg_restore.exe" -U postgres -h localhost -d pipelineguard_restore_test pipelineguard_backup.dump
```

After restoring:
1. Run `npm run db:generate`.
2. Point a test `.env` at `pipelineguard_restore_test` and visit `/health` and `/audit` to confirm DB readiness and audit entries.

---

## 3. Manual Rollback & Migration Compatibility

PipelineGuard **does not perform automatic production rollbacks** by default, because rolling back application binaries after an additive/destructive database migration can corrupt live data.

### Safe Upgrade Checklist
1. Take a `pg_dump` backup.
2. Prefer **expand-and-contract** schema migrations (add nullable columns first; never drop columns while old app instances are running).
3. Run `npm run db:migrate` before rolling out new `apps/web` and `apps/worker` builds.
4. To manually roll back a deployment:
   - Stop `apps/web` and `apps/worker`.
   - Deploy the previous verified release tag/artifact.
   - Only restore the pre-upgrade `pg_dump` if a schema change was incompatible (never blindly run `DROP` on live data).
5. Record the manual rollback outcome in `/releases` (`ROLLED_BACK_MANUAL`).

---

## 4. Secret Rotation

- **Master Encryption Key (`ENCRYPTION_KEY_V1` -> `ENCRYPTION_KEY_V2`):**
  1. Add `ENCRYPTION_KEY_V2=<new-64-hex>` to `.env` while keeping `ENCRYPTION_KEY_V1`.
  2. Set `ACTIVE_ENCRYPTION_KEY_VERSION="v2"`.
  3. Existing `v1` integration secrets continue decrypting seamlessly; saving an integration re-encrypts it under `v2`.
- **`CI_INGEST_HMAC_SECRET` / `GITHUB_WEBHOOK_SECRET`:** Update `.env` and GitHub Actions repository secrets together during a maintenance window.
