-- Stage 5: Add IN_PROGRESS finding status and suppression metadata
ALTER TYPE "FindingStatus" ADD VALUE IF NOT EXISTS 'IN_PROGRESS';

ALTER TABLE "Finding"
  ADD COLUMN IF NOT EXISTS "suppressionReason" TEXT,
  ADD COLUMN IF NOT EXISTS "suppressionExpiresAt" TIMESTAMP(3);
