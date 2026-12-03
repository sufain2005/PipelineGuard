import { NextRequest } from 'next/server';
import { appendAuditLog, prisma, type Prisma } from '@pipelineguard/db';
import { validateJsonReportStructure, verifyHmacSha256Signature } from '@pipelineguard/security';
import { z } from 'zod';
import { checkRateLimit } from '@/lib/rate-limit';

const VerifiedCiIngestSchema = z.object({
  repositoryFullName: z.string().regex(/^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+$/),
  commitSha: z.string().regex(/^[0-9a-fA-F]{40}$/, 'Verified CI requires full 40-char commit SHA'),
  branch: z.string().min(1).max(120),
  pullRequestNumber: z.number().int().positive().nullable().optional(),
  workflowRunId: z.string().min(1).max(64),
  workflowName: z.string().min(1).max(120).default('GitHub Actions Scan'),
  reports: z
    .array(
      z.object({
        format: z.enum([
          'GITLEAKS_JSON',
          'SARIF',
          'TRIVY_JSON',
          'CYCLONEDX_JSON',
          'DART_ANALYZE_JSON',
          'DART_PUB_OUTDATED_JSON',
        ]),
        scannerHint: z
          .enum(['GITLEAKS', 'SEMGREP', 'TRIVY', 'DART_ANALYZE', 'DART_PUB', 'CYCLONEDX'])
          .optional(),
        content: z.unknown(),
      }),
    )
    .min(1)
    .max(10),
});

/**
 * Trusted CI ingestion endpoint.
 * Requires valid HMAC-SHA256 signature (`X-PipelineGuard-Signature`) using CI_INGEST_HMAC_SECRET.
 * Binds results to verified repository, commit SHA, PR number, and workflowRunId.
 */
export async function POST(req: NextRequest) {
  const rl = checkRateLimit(`ci-ingest:${req.headers.get('x-forwarded-for') ?? 'local'}`, 60, 60_000);
  if (!rl.allowed) {
    return Response.json({ error: 'CI ingestion rate limit exceeded' }, { status: 429 });
  }

  const secret = process.env.CI_INGEST_HMAC_SECRET;
  if (!secret || secret.startsWith('CHANGE_ME')) {
    return Response.json({ error: 'CI_INGEST_HMAC_SECRET is not configured on server.' }, { status: 503 });
  }

  const rawBody = await req.text();
  const sig = req.headers.get('x-pipelineguard-signature');
  if (!verifyHmacSha256Signature(rawBody, sig, secret)) {
    return Response.json({ error: 'Invalid or missing X-PipelineGuard-Signature.' }, { status: 401 });
  }

  let bodyJson: unknown;
  try {
    bodyJson = validateJsonReportStructure(rawBody, { maxBytes: 10 * 1024 * 1024, maxDepth: 40 });
  } catch (err) {
    return Response.json(
      { error: err instanceof Error ? err.message : 'Invalid JSON payload' },
      { status: 400 },
    );
  }

  const parsed = VerifiedCiIngestSchema.safeParse(bodyJson);
  if (!parsed.success) {
    return Response.json({ error: 'Invalid CI ingest payload', details: parsed.error.flatten() }, { status: 400 });
  }

  const data = parsed.data;
  const repo = await prisma.repositoryConnection.findFirst({
    where: { fullName: data.repositoryFullName },
    include: { organisation: true },
  });

  if (!repo) {
    return Response.json(
      { error: `Repository "${data.repositoryFullName}" is not explicitly connected in PipelineGuard.` },
      { status: 404 },
    );
  }

  // Quota & backpressure protection
  const since24h = new Date(Date.now() - 86_400_000);
  const dailyCount = await prisma.scanRun.count({
    where: { organisationId: repo.organisationId, createdAt: { gte: since24h } },
  });
  if (dailyCount >= repo.organisation.maxDailyScans) {
    return Response.json(
      { error: 'Organisation daily scan quota exceeded; retry later.' },
      { status: 429 },
    );
  }

  const idempotencyKey = `ci:${repo.id}:${data.workflowRunId}:${data.commitSha}`;
  const existingJob = await prisma.durableJob.findUnique({ where: { idempotencyKey } });
  if (existingJob) {
    return Response.json({ status: 'duplicate_ignored', idempotencyKey }, { status: 200 });
  }

  const scanRun = await prisma.scanRun.create({
    data: {
      organisationId: repo.organisationId,
      projectId: repo.projectId,
      repositoryId: repo.id,
      commitSha: data.commitSha,
      branch: data.branch,
      pullRequestNumber: data.pullRequestNumber ?? null,
      provenance: 'VERIFIED_CI',
      workflowRunId: data.workflowRunId,
      workflowName: data.workflowName,
      status: 'QUEUED',
      policyStatus: 'INCOMPLETE',
      isDemo: false,
    },
  });

  await prisma.durableJob.create({
    data: {
      organisationId: repo.organisationId,
      type: 'INGEST_REPORT',
      idempotencyKey,
      payloadJson: {
        scanRunId: scanRun.id,
        repositoryId: repo.id,
        repositoryFullName: repo.fullName,
        commitSha: data.commitSha,
        branch: data.branch,
        pullRequestNumber: data.pullRequestNumber ?? null,
        provenance: 'VERIFIED_CI',
        isDemo: false,
        reports: data.reports,
      } as Prisma.InputJsonValue,
    },
  });

  await appendAuditLog({
    organisationId: repo.organisationId,
    action: 'VERIFIED_CI_SCAN_QUEUED',
    targetType: 'ScanRun',
    targetId: scanRun.id,
    metadata: {
      repository: repo.fullName,
      commitSha: data.commitSha,
      workflowRunId: data.workflowRunId,
    },
  });

  return Response.json({ scanRunId: scanRun.id, provenance: 'VERIFIED_CI', status: 'QUEUED' }, { status: 202 });
}
