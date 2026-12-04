-- Stage 6: Persist policy evaluation inputs and release emergency override / evidence bundle hash
ALTER TABLE "PolicyEvaluation"
  ADD COLUMN IF NOT EXISTS "inputsJson" JSONB;

ALTER TABLE "ReleaseEvidence"
  ADD COLUMN IF NOT EXISTS "isOverride" BOOLEAN NOT NULL DEFAULT false,
  ADD COLUMN IF NOT EXISTS "overrideReason" TEXT,
  ADD COLUMN IF NOT EXISTS "overrideExpiresAt" TIMESTAMP(3),
  ADD COLUMN IF NOT EXISTS "overrideById" TEXT,
  ADD COLUMN IF NOT EXISTS "evidenceBundleHash" TEXT;
