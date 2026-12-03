import { NextRequest } from 'next/server';
import { appendAuditLog, prisma } from '@pipelineguard/db';
import { CreateProjectInputSchema } from '@pipelineguard/shared';
import { authErrorResponse, requireOrgPermission } from '@/lib/rbac';

export async function GET() {
  try {
    const ctx = await requireOrgPermission('dashboard:view');
    const projects = await prisma.project.findMany({
      where: { organisationId: ctx.organisation.id },
      include: {
        repositories: true,
        _count: {
          select: {
            findings: { where: { status: { in: ['OPEN', 'REOPENED'] } } },
            scanRuns: true,
          },
        },
      },
      orderBy: { createdAt: 'desc' },
    });

    return Response.json({
      organisation: { id: ctx.organisation.id, name: ctx.organisation.name, slug: ctx.organisation.slug },
      role: ctx.effectiveRole,
      projects,
    });
  } catch (err) {
    return authErrorResponse(err);
  }
}

export async function POST(req: NextRequest) {
  try {
    const ctx = await requireOrgPermission('project:manage');
    const body = await req.json();
    const parsed = CreateProjectInputSchema.safeParse(body);
    if (!parsed.success) {
      return Response.json(
        { error: 'Validation failed', details: parsed.error.flatten() },
        { status: 400 },
      );
    }

    const { name, slug, ecosystem, description, defaultBranch, repoFullName } = parsed.data;

    const project = await prisma.$transaction(async (tx) => {
      const created = await tx.project.create({
        data: {
          organisationId: ctx.organisation.id,
          name,
          slug,
          ecosystem,
          description: description ?? null,
          defaultBranch,
          isDemo: false,
        },
      });

      if (repoFullName) {
        await tx.repositoryConnection.create({
          data: {
            organisationId: ctx.organisation.id,
            projectId: created.id,
            provider: 'GITHUB',
            fullName: repoFullName,
            defaultBranch,
            isDemo: false,
          },
        });
      }

      await appendAuditLog(
        {
          organisationId: ctx.organisation.id,
          actorUserId: ctx.user.id,
          actorEmail: ctx.user.email,
          actorRole: ctx.effectiveRole,
          action: 'PROJECT_CREATED',
          targetType: 'Project',
          targetId: created.id,
          metadata: { slug, ecosystem, repoFullName: repoFullName ?? null },
        },
        tx,
      );

      return created;
    });

    return Response.json({ project }, { status: 201 });
  } catch (err) {
    return authErrorResponse(err);
  }
}
