import { NextRequest } from 'next/server';
import { appendAuditLog, prisma, type Prisma } from '@pipelineguard/db';
import { z } from 'zod';
import { authErrorResponse, requireOrgPermission } from '@/lib/rbac';

const CreateBaselineSchema = z.object({
  projectId: z.string().min(1),
  name: z.string().min(2).max(120),
  fingerprints: z.array(z.string().min(1)).max(5000),
  notes: z.string().max(500).optional(),
});

export async function POST(req: NextRequest) {
  try {
    const body = await req.json();
    const parsed = CreateBaselineSchema.safeParse(body);
    if (!parsed.success) {
      return Response.json({ error: 'Invalid baseline payload' }, { status: 400 });
    }

    const ctx = await requireOrgPermission('baseline:approve', { projectId: parsed.data.projectId });

    const baseline = await prisma.$transaction(async (tx) => {
      await tx.approvedBaseline.updateMany({
        where: { organisationId: ctx.organisation.id, projectId: parsed.data.projectId, isActive: true },
        data: { isActive: false },
      });

      const created = await tx.approvedBaseline.create({
        data: {
          organisationId: ctx.organisation.id,
          projectId: parsed.data.projectId,
          name: parsed.data.name,
          approvedById: ctx.user.id,
          fingerprintsJson: parsed.data.fingerprints as Prisma.InputJsonValue,
          notes: parsed.data.notes ?? null,
          isActive: true,
        },
      });

      await appendAuditLog(
        {
          organisationId: ctx.organisation.id,
          actorUserId: ctx.user.id,
          actorEmail: ctx.user.email,
          actorRole: ctx.effectiveRole,
          action: 'BASELINE_APPROVED',
          targetType: 'ApprovedBaseline',
          targetId: created.id,
          metadata: { projectId: parsed.data.projectId, count: parsed.data.fingerprints.length },
        },
        tx,
      );

      return created;
    });

    return Response.json({ baseline }, { status: 201 });
  } catch (err) {
    return authErrorResponse(err);
  }
}
