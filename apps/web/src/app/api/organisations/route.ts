import { NextRequest } from 'next/server';
import { appendAuditLog, prisma } from '@pipelineguard/db';
import { z } from 'zod';
import { getOptionalSession } from '@/lib/rbac';

const CreateOrgSchema = z.object({
  name: z.string().trim().min(2).max(80),
  slug: z
    .string()
    .trim()
    .min(2)
    .max(64)
    .regex(/^[a-z0-9-]+$/, 'Slug must be lowercase letters, numbers, and hyphens'),
});

export async function POST(req: NextRequest) {
  const session = await getOptionalSession();
  if (!session?.user) {
    return Response.json({ error: 'Authentication required.' }, { status: 401 });
  }

  const body = await req.json().catch(() => null);
  const parsed = CreateOrgSchema.safeParse(body);
  if (!parsed.success) {
    return Response.json(
      { error: 'Invalid organisation name or slug.', details: parsed.error.flatten() },
      { status: 400 },
    );
  }

  const existing = await prisma.organisation.findUnique({ where: { slug: parsed.data.slug } });
  if (existing) {
    return Response.json({ error: 'An organisation with that slug already exists.' }, { status: 409 });
  }

  const org = await prisma.$transaction(async (tx) => {
    const created = await tx.organisation.create({
      data: {
        name: parsed.data.name,
        slug: parsed.data.slug,
        requireAdminMfa: true,
      },
    });

    await tx.organisationMember.create({
      data: {
        organisationId: created.id,
        userId: session.user.id,
        role: 'ORG_ADMIN',
      },
    });

    await appendAuditLog(
      {
        organisationId: created.id,
        actorUserId: session.user.id,
        actorEmail: session.user.email,
        actorRole: 'ORG_ADMIN',
        action: 'ORGANISATION_CREATED',
        targetType: 'Organisation',
        targetId: created.id,
        metadata: { slug: created.slug },
      },
      tx,
    );

    return created;
  });

  return Response.json({ organisation: org }, { status: 201 });
}
