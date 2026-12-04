-- Add Better Auth v1.7 twoFactor lockout & verification columns
ALTER TABLE "twoFactor"
  ADD COLUMN IF NOT EXISTS "verified" BOOLEAN DEFAULT true,
  ADD COLUMN IF NOT EXISTS "failedVerificationCount" INTEGER DEFAULT 0,
  ADD COLUMN IF NOT EXISTS "lockedUntil" TIMESTAMP(3);
