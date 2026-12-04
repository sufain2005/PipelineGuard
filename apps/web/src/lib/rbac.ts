import { cookies, headers } from 'next/headers';
import { prisma, type Organisation, type Role } from '@pipelineguard/db';
import { hasPermission, logSafe, resolveEffectiveRole, type Permission } from '@pipelineguard/shared';
import { auth } from './auth';

export class AuthzError extends Error {
  status: number;
  code: string;

  constructor(status: number, code: string, message: string) {
    super(message);
    this.status = status;
    this.code = code;
  }
}

export interface AuthContext {
  user: {
    id: string;
    email: string;
    name: string;
    twoFactorEnabled: boolean;
  };
  organisation: Organisation;
  orgRole: Role;
  effectiveRole: Role;
}

const PRIVILEGED_ADMIN_PERMISSIONS = new Set<Permission>([
  'integration:manage',
  'member:manage',
  'retention:manage',
  'ops:retry_job',
]);

export async function getOptionalSession() {
  try {
    const hdrs = await headers();
    const session = await auth.api.getSession({ headers: hdrs });
    return session;
  } catch {
    return null;
  }
}

/**
 * Resolves the authenticated user's active organisation & verifies membership and permission.
 * Enforces cross-organisation tenant isolation on every backend call.
 */
export async function requireOrgPermission(
  permission: Permission,
  options?: {
    organisationId?: string;
    projectId?: string;
    skipAdminMfaCheck?: boolean;
  },
): Promise<AuthContext> {
  const hdrs = await headers();
  const session = await auth.api.getSession({ headers: hdrs });
  if (!session?.user) {
    throw new AuthzError(401, 'UNAUTHENTICATED', 'Authentication is required.');
  }

  const cookieStore = await cookies();
  const requestedOrgId =
    options?.organisationId ??
    hdrs.get('x-organisation-id') ??
    cookieStore.get('pg_org_id')?.value ??
    undefined;

  const memberships = await prisma.organisationMember.findMany({
    where: { userId: session.user.id },
    include: { organisation: true },
    orderBy: { createdAt: 'asc' },
  });

  if (memberships.length === 0) {
    throw new AuthzError(403, 'NO_ORGANISATION', 'User does not belong to any organisation.');
  }

  const activeMembership = requestedOrgId
    ? memberships.find((m) => m.organisationId === requestedOrgId)
    : memberships[0];

  if (!activeMembership) {
    throw new AuthzError(
      403,
      'CROSS_TENANT_FORBIDDEN',
      'Access denied: you are not a member of the requested organisation.',
    );
  }

  let effectiveRole: Role = activeMembership.role;

  if (options?.projectId) {
    const project = await prisma.project.findFirst({
      where: {
        id: options.projectId,
        organisationId: activeMembership.organisationId,
      },
      include: {
        members: {
          where: { userId: session.user.id },
          take: 1,
        },
      },
    });
    if (!project) {
      if (!hasPermission(activeMembership.role, permission)) {
        throw new AuthzError(
          403,
          'PERMISSION_DENIED',
          `Role ${activeMembership.role} lacks permission "${permission}".`,
        );
      }
      throw new AuthzError(
        404,
        'PROJECT_NOT_FOUND',
        'Project not found in your active organisation.',
      );
    }
    const override = project.members[0]?.roleOverride ?? null;
    effectiveRole = resolveEffectiveRole(activeMembership.role, override);
  }

  if (!hasPermission(effectiveRole, permission)) {
    throw new AuthzError(
      403,
      'PERMISSION_DENIED',
      `Role ${effectiveRole} lacks permission "${permission}".`,
    );
  }

  const twoFactorEnabled = Boolean((session.user as { twoFactorEnabled?: boolean }).twoFactorEnabled);
  if (
    !options?.skipAdminMfaCheck &&
    activeMembership.organisation.requireAdminMfa &&
    effectiveRole === 'ORG_ADMIN' &&
    PRIVILEGED_ADMIN_PERMISSIONS.has(permission) &&
    !twoFactorEnabled
  ) {
    throw new AuthzError(
      403,
      'MFA_ENROLLMENT_REQUIRED',
      'Organisation Admins must enable TOTP two-factor authentication before performing privileged administrative actions.',
    );
  }

  return {
    user: {
      id: session.user.id,
      email: session.user.email,
      name: session.user.name,
      twoFactorEnabled,
    },
    organisation: activeMembership.organisation,
    orgRole: activeMembership.role,
    effectiveRole,
  };
}

export function authErrorResponse(err: unknown, requestId?: string) {
  if (err instanceof AuthzError) {
    return Response.json(
      { error: err.message, code: err.code, ...(requestId ? { requestId } : {}) },
      { status: err.status },
    );
  }
  logSafe('error', 'Unhandled API error', {
    requestId: requestId ?? 'unknown',
    error: err instanceof Error ? err.message : 'Unexpected server error',
  });
  return Response.json(
    { error: 'Internal server error', ...(requestId ? { requestId } : {}) },
    { status: 500 },
  );
}
