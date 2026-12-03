import { cookies } from 'next/headers';
import { prisma, type Organisation, type Role } from '@pipelineguard/db';
import { getOptionalSession } from './rbac';

export interface PageContext {
  status: 'OK' | 'UNAUTHENTICATED' | 'NO_ORG' | 'DB_UNAVAILABLE';
  user?: {
    id: string;
    name: string;
    email: string;
    twoFactorEnabled: boolean;
  };
  organisation?: Organisation;
  role?: Role;
  organisations: Array<{ id: string; name: string; slug: string; role: Role }>;
  errorMessage?: string;
}

export async function getPageContext(): Promise<PageContext> {
  try {
    await prisma.$queryRaw`SELECT 1`;
  } catch (err) {
    return {
      status: 'DB_UNAVAILABLE',
      organisations: [],
      errorMessage: err instanceof Error ? err.message : 'PostgreSQL is unreachable.',
    };
  }

  const session = await getOptionalSession();
  if (!session?.user) {
    return { status: 'UNAUTHENTICATED', organisations: [] };
  }

  const memberships = await prisma.organisationMember.findMany({
    where: { userId: session.user.id },
    include: { organisation: true },
    orderBy: { createdAt: 'asc' },
  });

  if (memberships.length === 0) {
    return {
      status: 'NO_ORG',
      user: {
        id: session.user.id,
        name: session.user.name,
        email: session.user.email,
        twoFactorEnabled: Boolean((session.user as { twoFactorEnabled?: boolean }).twoFactorEnabled),
      },
      organisations: [],
    };
  }

  const cookieStore = await cookies();
  const preferredOrgId = cookieStore.get('pg_org_id')?.value;
  const active = (preferredOrgId ? memberships.find((m) => m.organisationId === preferredOrgId) : null) ?? memberships[0]!;

  return {
    status: 'OK',
    user: {
      id: session.user.id,
      name: session.user.name,
      email: session.user.email,
      twoFactorEnabled: Boolean((session.user as { twoFactorEnabled?: boolean }).twoFactorEnabled),
    },
    organisation: active.organisation,
    role: active.role,
    organisations: memberships.map((m) => ({
      id: m.organisation.id,
      name: m.organisation.name,
      slug: m.organisation.slug,
      role: m.role,
    })),
  };
}
