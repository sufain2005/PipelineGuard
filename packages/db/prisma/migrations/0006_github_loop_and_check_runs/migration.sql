-- Stage 4: Add async GitHub webhook job/statuses and Check Run metadata on ScanRun
ALTER TYPE "JobType" ADD VALUE IF NOT EXISTS 'PROCESS_GITHUB_WEBHOOK';
ALTER TYPE "WebhookStatus" ADD VALUE IF NOT EXISTS 'QUEUED';
ALTER TYPE "WebhookStatus" ADD VALUE IF NOT EXISTS 'FAILED';

ALTER TABLE "ScanRun"
  ADD COLUMN IF NOT EXISTS "githubCheckRunId" TEXT,
  ADD COLUMN IF NOT EXISTS "githubCheckRunUrl" TEXT,
  ADD COLUMN IF NOT EXISTS "githubCheckConclusion" TEXT,
  ADD COLUMN IF NOT EXISTS "githubCheckPublishedAt" TIMESTAMP(3);
