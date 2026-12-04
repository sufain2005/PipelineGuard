import { randomUUID } from 'node:crypto';
import { NextRequest } from 'next/server';
import { appendAuditLog, prisma, type Prisma } from '@pipelineguard/db';
import {
  ReportValidationError,
  validateJsonReportStructure,
  validateReportSchemaByFormat,
} from '@pipelineguard/security';
import { z } from 'zod';
import { checkRateLimit } from '@/lib/rate-limit';
import { authErrorResponse, requireOrgPermission } from '@/lib/rbac';

const DemoImportSchema = z.object({
  repositoryId: z.string().min(1),
  commitSha: z.string().regex(/^[0-9a-fA-F]{7,40}$/).default('0000000demo'),
  branch: z.string().min(1).max(120).default('main'),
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
  reportJson: z.string().min(2).max(5 * 1024 * 1024),
});

/**
 * Authenticated manual / demo report upload.
 * Always forces `provenance: 'DEMO_IMPORT'` and `isDemo: true` so uploaded files
 * can NEVER impersonate a trusted VERIFIED_CI check.
 */
export async function POST(req: NextRequest) {
  try {
    const ctx = await requireOrgPermission('scan:trigger_demo');
    const rl = checkRateLimit(`demo-import:${ctx.organisation.id}`, 20, 60_000);
    if (!rl.allowed) {
      return Response.json({ error: 'Rate limit exceeded for demo report imports.' }, { status: 429 });
    }

    const body = await req.json();
    const parsed = DemoImportSchema.safeParse(body);
    if (!parsed.success) {
      return Response.json({ error: 'Invalid demo import payload', details: parsed.error.flatten() }, { status: 400 });
    }

    const { repositoryId, commitSha, branch, format, scannerHint, reportJson } = parsed.data;

    // Validate JSON structure, nesting depth, and strict format schema before queuing
    let validatedContent: unknown;
    try {
      validatedContent = validateJsonReportStructure(reportJson);
      validateReportSchemaByFormat(format, validatedContent);
    } catch (err) {
      if (err instanceof ReportValidationError) {
        return Response.json({ error: err.message }, { status: 400 });
      }
      throw err;
    }

    const repo = await prisma.repositoryConnection.findFirst({
      where: { id: repositoryId, organisationId: ctx.organisation.id },
    });
    if (!repo) {
      return Response.json({ error: 'Repository not found in active organisation.' }, { status: 404 });
    }

    const scanRun = await prisma.scanRun.create({
      data: {
        organisationId: ctx.organisation.id,
        projectId: repo.projectId,
        repositoryId: repo.id,
        commitSha,
        branch,
        provenance: 'DEMO_IMPORT',
        workflowName: `Demo Manual Import (${format})`,
        status: 'QUEUED',
        policyStatus: 'INCOMPLETE',
        isDemo: true,
      },
    });

    await prisma.durableJob.create({
      data: {
        organisationId: ctx.organisation.id,
        type: 'INGEST_REPORT',
        idempotencyKey: `demo-ingest:${scanRun.id}:${randomUUID()}`,
        payloadJson: {
          scanRunId: scanRun.id,
          repositoryId: repo.id,
          repositoryFullName: repo.fullName,
          commitSha,
          branch,
          provenance: 'DEMO_IMPORT',
          isDemo: true,
          reports: [
            {
              format,
              scannerHint,
              content: validatedContent,
            },
          ],
        } as Prisma.InputJsonValue,
      },
    });

    await appendAuditLog({
      organisationId: ctx.organisation.id,
      actorUserId: ctx.user.id,
      actorEmail: ctx.user.email,
      actorRole: ctx.effectiveRole,
      action: 'DEMO_REPORT_IMPORTED',
      targetType: 'ScanRun',
      targetId: scanRun.id,
      metadata: { repository: repo.fullName, format, provenance: 'DEMO_IMPORT' },
    });

    return Response.json(
      {
        scanRunId: scanRun.id,
        provenance: 'DEMO_IMPORT',
        note: 'Queued for worker processing. Demo imports are clearly marked and cannot pass production enforcement gates.',
      },
      { status: 202 },
    );
  } catch (err) {
    return authErrorResponse(err);
  }
}
