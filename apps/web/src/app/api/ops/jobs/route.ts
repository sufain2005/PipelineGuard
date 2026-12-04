import { NextRequest } from 'next/server';
import { appendAuditLog, prisma } from '@pipelineguard/db';
import { z } from 'zod';
import { authErrorResponse, requireOrgPermission } from '@/lib/rbac';

const OpsActionSchema = z.object({
  action: z.enum(['RETRY_JOB', 'RUN_RETENTION_PREVIEW', 'RUN_RETENTION_SWEEP', 'EXPORT_AUDIT_JSON']),
  jobId: z.string().optional(),
});

export async function POST(req: NextRequest) {
  try {
    const body = await req.json();
    const parsed = OpsActionSchema.safeParse(body);
    if (!parsed.success) {
      return Response.json({ error: 'Invalid ops request' }, { status: 400 });
    }

    if (parsed.data.action === 'EXPORT_AUDIT_JSON') {
      const ctx = await requireOrgPermission('audit:export');
      const logs = await prisma.auditLog.findMany({
        where: { organisationId: ctx.organisation.id },
        orderBy: { createdAt: 'desc' },
        take: 1000,
      });
      await appendAuditLog({
        organisationId: ctx.organisation.id,
        actorUserId: ctx.user.id,
        actorEmail: ctx.user.email,
        actorRole: ctx.effectiveRole,
        action: 'AUDIT_LOG_EXPORTED',
        targetType: 'Organisation',
        targetId: ctx.organisation.id,
        metadata: { count: logs.length },
      });
      return Response.json({ exportedAt: new Date().toISOString(), count: logs.length, logs });
    }

    const ctx = await requireOrgPermission('ops:retry_job');

    if (parsed.data.action === 'RETRY_JOB') {
      if (!parsed.data.jobId) {
        return Response.json({ error: 'jobId is required' }, { status: 400 });
      }
      const job = await prisma.durableJob.findFirst({
        where: { id: parsed.data.jobId, organisationId: ctx.organisation.id },
      });
      if (!job) {
        return Response.json({ error: 'Job not found in active organisation.' }, { status: 404 });
      }

      const updated = await prisma.durableJob.update({
        where: { id: job.id },
        data: {
          status: 'QUEUED',
          attempts: 0,
          runAfter: new Date(),
          lastError: null,
          lockedAt: null,
          lockedBy: null,
        },
      });

      await appendAuditLog({
        organisationId: ctx.organisation.id,
        actorUserId: ctx.user.id,
        actorEmail: ctx.user.email,
        actorRole: ctx.effectiveRole,
        action: 'DURABLE_JOB_RETRIED',
        targetType: 'DurableJob',
        targetId: job.id,
        metadata: { type: job.type },
      });

      return Response.json({ job: updated });
    }

    if (parsed.data.action === 'RUN_RETENTION_SWEEP') {
      const retCtx = await requireOrgPermission('retention:manage');
      const cutoff = new Date(Date.now() - retCtx.organisation.retentionDays * 86_400_000);
      const deleted = await prisma.scanRun.deleteMany({
        where: { organisationId: retCtx.organisation.id, createdAt: { lt: cutoff } },
      });
      await appendAuditLog({
        organisationId: retCtx.organisation.id,
        actorUserId: retCtx.user.id,
        actorEmail: retCtx.user.email,
        actorRole: retCtx.effectiveRole,
        action: 'RETENTION_SWEEP_EXECUTED',
        targetType: 'Organisation',
        targetId: retCtx.organisation.id,
        metadata: {
          retentionDays: retCtx.organisation.retentionDays,
          cutoffIso: cutoff.toISOString(),
          deletedScans: deleted.count,
        },
      });
      return Response.json({
        retentionDays: retCtx.organisation.retentionDays,
        cutoffIso: cutoff.toISOString(),
        deletedScans: deleted.count,
      });
    }

    // RUN_RETENTION_PREVIEW
    const cutoff = new Date(Date.now() - ctx.organisation.retentionDays * 86_400_000);
    const expiredScans = await prisma.scanRun.count({
      where: { organisationId: ctx.organisation.id, createdAt: { lt: cutoff } },
    });
    return Response.json({
      retentionDays: ctx.organisation.retentionDays,
      cutoffIso: cutoff.toISOString(),
      eligibleScanRunsForPurge: expiredScans,
    });
  } catch (err) {
    return authErrorResponse(err);
  }
}
