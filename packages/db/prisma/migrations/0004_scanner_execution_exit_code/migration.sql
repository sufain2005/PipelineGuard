-- Record scanner CLI exit code and isolation mode (DOCKER_ISOLATED vs LOCAL_SANDBOXED)
ALTER TABLE "ScannerExecution"
  ADD COLUMN IF NOT EXISTS "exitCode" INTEGER,
  ADD COLUMN IF NOT EXISTS "executionMode" TEXT;
