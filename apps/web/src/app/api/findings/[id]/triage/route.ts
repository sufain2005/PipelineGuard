import { NextRequest } from 'next/server';
import { appendAuditLog, prisma } from '@pipelineguard/db';
import { buildReviewablePatchSuggestion } from '@pipelineguard/security';
import { TriageFindingInputSchema } from '@pipelineguard/shared';
import { z } from 'zod';
import { authErrorResponse, requireOrgPermission } from '@/lib/rbac';

const PatchActionSchema = z.object({
  action: z.enum(['PROPOSE', 'APPROVE', 'REJECT']),
  patchId: z.string().optional(),
});

export async function PATCH(
  req: NextRequest,
  context: { params: Promise<{ id: string }> },
) {
  try {
    const { id } = await context.params;
    const body = await req.json();
    const parsed = TriageFindingInputSchema.safeParse(body);
    if (!parsed.success) {
      return Response.json({ error: 'Invalid triage payload', details: parsed.error.flatten() }, { status: 400 });
    }

    const ctx = await requireOrgPermission('finding:triage');
    const finding = await prisma.finding.findFirst({
      where: { id, organisationId: ctx.organisation.id },
    });
    if (!finding) {
      return Response.json({ error: 'Finding not found in active organisation.' }, { status: 404 });
    }

    const { status, assigneeId, dueDate, comment, suppressionReason, suppressionExpiresAt } = parsed.data;

    const isSuppression = status === 'ACCEPTED_RISK' || status === 'FALSE_POSITIVE';
    if (isSuppression) {
      await requireOrgPermission('exception:approve');
    }

    const effectiveReason = (suppressionReason ?? comment ?? '').trim();
    const expiryDate = suppressionExpiresAt ? new Date(suppressionExpiresAt) : null;
    if (isSuppression) {
      if (effectiveReason.length < 10 || !expiryDate || Number.isNaN(expiryDate.getTime()) || expiryDate.getTime() <= Date.now()) {
        return Response.json(
          {
            error:
              'Suppressions (ACCEPTED_RISK / FALSE_POSITIVE) require a written reason (at least 10 characters) and a future expiry date.',
          },
          { status: 400 },
        );
      }
    }

    if (assigneeId) {
      const member = await prisma.organisationMember.findUnique({
        where: { organisationId_userId: { organisationId: ctx.organisation.id, userId: assigneeId } },
      });
      if (!member) {
        return Response.json({ error: 'Assignee must belong to this organisation.' }, { status: 400 });
      }
    }

    const lifecycleMap: Record<string, 'OPEN' | 'IN_PROGRESS' | 'RESOLVED' | 'REOPENED' | 'ACCEPTED_RISK' | 'FALSE_POSITIVE'> = {
      OPEN: 'OPEN',
      IN_PROGRESS: 'IN_PROGRESS',
      RESOLVED: 'RESOLVED',
      REOPENED: 'REOPENED',
      ACCEPTED_RISK: 'ACCEPTED_RISK',
      FALSE_POSITIVE: 'FALSE_POSITIVE',
    };

    const updated = await prisma.$transaction(async (tx) => {
      const next = await tx.finding.update({
        where: { id: finding.id },
        data: {
          ...(status
            ? {
                status: lifecycleMap[status],
                lifecycleState:
                  status === 'ACCEPTED_RISK'
                    ? 'ACCEPTED_RISK'
                    : status === 'FALSE_POSITIVE'
                      ? 'FALSE_POSITIVE'
                      : status === 'RESOLVED'
                        ? 'RESOLVED'
                        : status === 'REOPENED'
                          ? 'REOPENED'
                          : 'EXISTING',
                resolvedAt: status === 'RESOLVED' ? new Date() : null,
                suppressionReason: isSuppression ? effectiveReason : null,
                suppressionExpiresAt: isSuppression ? expiryDate : null,
              }
            : {}),
          ...(assigneeId !== undefined ? { assigneeId } : {}),
          ...(dueDate !== undefined ? { dueDate: dueDate ? new Date(dueDate) : null } : {}),
        },
      });

      if (isSuppression && expiryDate) {
        await tx.securityException.create({
          data: {
            organisationId: ctx.organisation.id,
            projectId: finding.projectId,
            findingId: finding.id,
            ruleId: finding.ruleId,
            scope: 'FINDING',
            scopeValue: finding.id,
            reason: effectiveReason,
            status: 'APPROVED',
            requestedById: ctx.user.id,
            approvedById: ctx.user.id,
            approvedAt: new Date(),
            expiresAt: expiryDate,
          },
        });
      }

      const commentBody = comment || (isSuppression ? `Suppressed (${status}): ${effectiveReason}` : '');
      if (commentBody) {
        await tx.findingComment.create({
          data: {
            findingId: finding.id,
            authorId: ctx.user.id,
            body: commentBody,
          },
        });
      }

      await appendAuditLog(
        {
          organisationId: ctx.organisation.id,
          actorUserId: ctx.user.id,
          actorEmail: ctx.user.email,
          actorRole: ctx.effectiveRole,
          action: 'FINDING_TRIAGED',
          targetType: 'Finding',
          targetId: finding.id,
          metadata: {
            status: status ?? finding.status,
            assigneeId,
            hasComment: Boolean(commentBody),
            suppressionExpiresAt: isSuppression ? expiryDate?.toISOString() : undefined,
          },
        },
        tx,
      );

      return next;
    });

    return Response.json({ finding: updated });
  } catch (err) {
    return authErrorResponse(err);
  }
}

export async function POST(
  req: NextRequest,
  context: { params: Promise<{ id: string }> },
) {
  try {
    const { id } = await context.params;
    const body = await req.json();
    const parsed = PatchActionSchema.safeParse(body);
    if (!parsed.success) {
      return Response.json({ error: 'Invalid patch action' }, { status: 400 });
    }

    const permission =
      parsed.data.action === 'PROPOSE' ? 'finding:patch_propose' : 'finding:patch_approve';
    const ctx = await requireOrgPermission(permission);

    const finding = await prisma.finding.findFirst({
      where: { id, organisationId: ctx.organisation.id },
    });
    if (!finding) {
      return Response.json({ error: 'Finding not found in active organisation.' }, { status: 404 });
    }

    if (parsed.data.action === 'PROPOSE') {
      const suggestion = buildReviewablePatchSuggestion(finding.id, {
        category: finding.category,
        filePath: finding.filePath,
        packageName: finding.packageName,
        packageVersion: finding.packageVersion,
        fixedVersion: finding.fixedVersion,
        ruleId: finding.ruleId,
      });

      const patch = await prisma.remediationPatch.create({
        data: {
          findingId: finding.id,
          proposedById: ctx.user.id,
          branchName: suggestion.branchName,
          diffText: suggestion.diffText,
          testStatus: 'PENDING',
          approvalStatus: 'PENDING_REVIEW',
        },
      });

      await appendAuditLog({
        organisationId: ctx.organisation.id,
        actorUserId: ctx.user.id,
        actorEmail: ctx.user.email,
        actorRole: ctx.effectiveRole,
        action: 'REMEDIATION_PATCH_PROPOSED',
        targetType: 'RemediationPatch',
        targetId: patch.id,
        metadata: { findingId: finding.id, branchName: suggestion.branchName },
      });

      return Response.json({ patch, safetyNotice: suggestion.safetyNotice }, { status: 201 });
    }

    if (!parsed.data.patchId) {
      return Response.json({ error: 'patchId is required for APPROVE or REJECT' }, { status: 400 });
    }

    const patch = await prisma.remediationPatch.update({
      where: { id: parsed.data.patchId },
      data: {
        approvalStatus: parsed.data.action === 'APPROVE' ? 'APPROVED' : 'REJECTED',
        approvedById: ctx.user.id,
      },
    });

    await appendAuditLog({
      organisationId: ctx.organisation.id,
      actorUserId: ctx.user.id,
      actorEmail: ctx.user.email,
      actorRole: ctx.effectiveRole,
      action: `REMEDIATION_PATCH_${parsed.data.action}D`,
      targetType: 'RemediationPatch',
      targetId: patch.id,
      metadata: { findingId: finding.id },
    });

    return Response.json({ patch });
  } catch (err) {
    return authErrorResponse(err);
  }
}
