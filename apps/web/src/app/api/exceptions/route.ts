import { NextRequest } from 'next/server';
import { appendAuditLog, prisma } from '@pipelineguard/db';
import { RequestExceptionInputSchema } from '@pipelineguard/shared';
import { z } from 'zod';
import { authErrorResponse, requireOrgPermission } from '@/lib/rbac';

const CreateExceptionPayload = RequestExceptionInputSchema.extend({
  projectId: z.string().min(1),
});

const DecisionSchema = z.object({
  exceptionId: z.string().min(1),
  decision: z.enum(['APPROVED', 'REJECTED', 'REVOKED']),
});

export async function POST(req: NextRequest) {
  try {
    const body = await req.json();
    const parsed = CreateExceptionPayload.safeParse(body);
    if (!parsed.success) {
      return Response.json({ error: 'Invalid exception request', details: parsed.error.flatten() }, { status: 400 });
    }

    const ctx = await requireOrgPermission('exception:request', {
      projectId: parsed.data.projectId,
    });

    const expiresAt = new Date(parsed.data.expiresAt);
    if (expiresAt.getTime() <= Date.now()) {
      return Response.json({ error: 'Exception expiry must be in the future.' }, { status: 400 });
    }

    const created = await prisma.securityException.create({
      data: {
        organisationId: ctx.organisation.id,
        projectId: parsed.data.projectId,
        findingId: parsed.data.findingId ?? null,
        ruleId: parsed.data.ruleId ?? null,
        scope: parsed.data.scope,
        scopeValue: parsed.data.scopeValue,
        reason: parsed.data.reason,
        status: 'PENDING',
        requestedById: ctx.user.id,
        expiresAt,
      },
    });

    await appendAuditLog({
      organisationId: ctx.organisation.id,
      actorUserId: ctx.user.id,
      actorEmail: ctx.user.email,
      actorRole: ctx.effectiveRole,
      action: 'EXCEPTION_REQUESTED',
      targetType: 'SecurityException',
      targetId: created.id,
      metadata: { scope: parsed.data.scope, expiresAt: expiresAt.toISOString() },
    });

    return Response.json({ exception: created }, { status: 201 });
  } catch (err) {
    return authErrorResponse(err);
  }
}

export async function PATCH(req: NextRequest) {
  try {
    const ctx = await requireOrgPermission('exception:approve');
    const body = await req.json();
    const parsed = DecisionSchema.safeParse(body);
    if (!parsed.success) {
      return Response.json({ error: 'Invalid decision payload' }, { status: 400 });
    }

    const existing = await prisma.securityException.findFirst({
      where: { id: parsed.data.exceptionId, organisationId: ctx.organisation.id },
    });
    if (!existing) {
      return Response.json({ error: 'Exception not found in active organisation.' }, { status: 404 });
    }

    const updated = await prisma.securityException.update({
      where: { id: existing.id },
      data: {
        status: parsed.data.decision,
        approvedById: ctx.user.id,
        approvedAt: new Date(),
      },
    });

    await appendAuditLog({
      organisationId: ctx.organisation.id,
      actorUserId: ctx.user.id,
      actorEmail: ctx.user.email,
      actorRole: ctx.effectiveRole,
      action: `EXCEPTION_${parsed.data.decision}`,
      targetType: 'SecurityException',
      targetId: updated.id,
      metadata: { scope: updated.scope, scopeValue: updated.scopeValue },
    });

    return Response.json({ exception: updated });
  } catch (err) {
    return authErrorResponse(err);
  }
}
