import { NextRequest } from 'next/server';
import { appendAuditLog, prisma, type Prisma } from '@pipelineguard/db';
import { parsePolicyYaml } from '@pipelineguard/security';
import { z } from 'zod';
import { authErrorResponse, requireOrgPermission } from '@/lib/rbac';

const CreatePolicySchema = z.object({
  projectId: z.string().nullable().optional(),
  yamlContent: z.string().min(10).max(20_000),
  activateImmediately: z.boolean().default(true),
});

export async function GET() {
  try {
    const ctx = await requireOrgPermission('dashboard:view');
    const [policies, baselines, exceptions] = await Promise.all([
      prisma.policyVersion.findMany({
        where: { organisationId: ctx.organisation.id },
        orderBy: [{ createdAt: 'desc' }],
        take: 25,
      }),
      prisma.approvedBaseline.findMany({
        where: { organisationId: ctx.organisation.id },
        orderBy: { createdAt: 'desc' },
        take: 20,
      }),
      prisma.securityException.findMany({
        where: { organisationId: ctx.organisation.id },
        orderBy: { createdAt: 'desc' },
        take: 50,
      }),
    ]);

    return Response.json({ policies, baselines, exceptions });
  } catch (err) {
    return authErrorResponse(err);
  }
}

export async function POST(req: NextRequest) {
  try {
    const body = await req.json();
    const parsed = CreatePolicySchema.safeParse(body);
    if (!parsed.success) {
      return Response.json({ error: 'Invalid policy payload', details: parsed.error.flatten() }, { status: 400 });
    }

    const permission = parsed.data.activateImmediately ? 'policy:approve' : 'policy:edit';
    const ctx = await requireOrgPermission(permission, {
      projectId: parsed.data.projectId ?? undefined,
    });

    let config;
    try {
      config = parsePolicyYaml(parsed.data.yamlContent);
    } catch (err) {
      return Response.json(
        { error: err instanceof Error ? err.message : 'Invalid policy YAML syntax or schema' },
        { status: 400 },
      );
    }

    const created = await prisma.$transaction(async (tx) => {
      const latest = await tx.policyVersion.findFirst({
        where: {
          organisationId: ctx.organisation.id,
          projectId: parsed.data.projectId ?? null,
        },
        orderBy: { version: 'desc' },
        select: { version: true },
      });

      const nextVersion = (latest?.version ?? 0) + 1;

      if (parsed.data.activateImmediately) {
        await tx.policyVersion.updateMany({
          where: {
            organisationId: ctx.organisation.id,
            projectId: parsed.data.projectId ?? null,
            isActive: true,
          },
          data: { isActive: false },
        });
      }

      const policy = await tx.policyVersion.create({
        data: {
          organisationId: ctx.organisation.id,
          projectId: parsed.data.projectId ?? null,
          version: nextVersion,
          name: config.name,
          yamlContent: parsed.data.yamlContent,
          parsedConfigJson: config as unknown as Prisma.InputJsonValue,
          isApproved: parsed.data.activateImmediately,
          isActive: parsed.data.activateImmediately,
          createdById: ctx.user.id,
          approvedById: parsed.data.activateImmediately ? ctx.user.id : null,
          approvedAt: parsed.data.activateImmediately ? new Date() : null,
        },
      });

      await appendAuditLog(
        {
          organisationId: ctx.organisation.id,
          actorUserId: ctx.user.id,
          actorEmail: ctx.user.email,
          actorRole: ctx.effectiveRole,
          action: 'POLICY_VERSION_CREATED',
          targetType: 'PolicyVersion',
          targetId: policy.id,
          metadata: { version: nextVersion, name: config.name, activated: parsed.data.activateImmediately },
        },
        tx,
      );

      return policy;
    });

    return Response.json({ policy: created }, { status: 201 });
  } catch (err) {
    return authErrorResponse(err);
  }
}
