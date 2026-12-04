import { NextRequest } from 'next/server';
import { appendAuditLog, prisma, type Prisma } from '@pipelineguard/db';
import {
  validateJsonReportStructure,
  verifyGitHubOidcToken,
  verifyHmacSha256Signature,
} from '@pipelineguard/security';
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
          'ACTIONLINT_JSON',
        ]),
        scannerHint: z
          .enum(['GITLEAKS', 'SEMGREP', 'TRIVY', 'ZIZMOR', 'ACTIONLINT', 'DART_ANALYZE', 'DART_PUB', 'CYCLONEDX'])
          .optional(),
        content: z.unknown(),
      }),
    )
    .min(1)
    .max(10),
});

/**
 * Trusted CI ingestion endpoint.
 * Authenticates callers via either:
 * 1) Signed GitHub Actions OIDC JWT (`Authorization: Bearer <token>` matching repo/sha/runId), OR
 * 2) Shared HMAC-SHA256 signature (`X-PipelineGuard-Signature`) using CI_INGEST_HMAC_SECRET.
 */
export async function POST(req: NextRequest) {
  const rl = checkRateLimit(`ci-ingest:${req.headers.get('x-forwarded-for') ?? 'local'}`, 60, 60_000);
  if (!rl.allowed) {
    return Response.json({ error: 'CI ingestion rate limit exceeded' }, { status: 429 });
  }

  const rawBody = await req.text();
  const authHeader = req.headers.get('authorization');
  const hmacSig = req.headers.get('x-pipelineguard-signature');
  const secret = process.env.CI_INGEST_HMAC_SECRET;

  let authMethod: 'GITHUB_OIDC' | 'HMAC' | null = null;
  let oidcClaims: Awaited<ReturnType<typeof verifyGitHubOidcToken>> | null = null;

  if (authHeader?.toLowerCase().startsWith('bearer ')) {
    const token = authHeader.slice(7).trim();
    const expectedAudience =
      process.env.GITHUB_OIDC_AUDIENCE || process.env.NEXT_PUBLIC_APP_URL || 'pipelineguard';
    try {
      oidcClaims = await verifyGitHubOidcToken(token, expectedAudience);
      authMethod = 'GITHUB_OIDC';
    } catch (err) {
      return Response.json(
        { error: err instanceof Error ? err.message : 'Invalid GitHub OIDC token' },
        { status: 401 },
      );
    }
  } else if (hmacSig) {
    if (!secret || secret.startsWith('CHANGE_ME')) {
      return Response.json({ error: 'CI_INGEST_HMAC_SECRET is not configured on server.' }, { status: 503 });
    }
    if (!verifyHmacSha256Signature(rawBody, hmacSig, secret)) {
      return Response.json({ error: 'Invalid X-PipelineGuard-Signature.' }, { status: 401 });
    }
    authMethod = 'HMAC';
  } else {
    return Response.json(
      { error: 'Missing Authorization Bearer OIDC token or X-PipelineGuard-Signature.' },
      { status: 401 },
    );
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

  // Bind verified OIDC identity strictly to payload fields so one repo cannot spoof another
  if (authMethod === 'GITHUB_OIDC' && oidcClaims) {
    if (
      oidcClaims.repository.toLowerCase() !== data.repositoryFullName.toLowerCase() ||
      oidcClaims.sha.toLowerCase() !== data.commitSha.toLowerCase() ||
      oidcClaims.runId !== data.workflowRunId
    ) {
      return Response.json(
        { error: 'OIDC token claims (repository, sha, run_id) do not match ingested payload.' },
        { status: 403 },
      );
    }
  }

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
      authMethod,
    },
  });

  return Response.json({ status: 'queued', scanRunId: scanRun.id, authMethod }, { status: 202 });
}
