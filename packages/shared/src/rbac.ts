export const ROLES = [
  'ORG_ADMIN',
  'MAINTAINER',
  'ANALYST',
  'VIEWER',
] as const;

export type Role = (typeof ROLES)[number];

export const PERMISSIONS = [
  'dashboard:view',
  'audit:view',
  'audit:export',
  'project:manage',
  'repository:manage',
  'scan:trigger_demo',
  'scan:rerun_eval',
  'finding:triage',
  'finding:comment',
  'finding:patch_propose',
  'finding:patch_approve',
  'exception:request',
  'exception:approve',
  'policy:edit',
  'policy:approve',
  'baseline:approve',
  'release:approve',
  'integration:manage',
  'member:manage',
  'retention:manage',
  'ops:retry_job',
] as const;

export type Permission = (typeof PERMISSIONS)[number];

/**
 * Explicit RBAC permission matrix enforced on every backend route and Server Action.
 * Viewer: read-only operational views (no audit log access).
 * Analyst: read + audit + triage + demo scan import + exception requests.
 * Maintainer: Analyst + project/repo management, policy/baseline/exception/release approvals.
 * Org Admin: Maintainer + integrations, secrets, org members, MFA policy, retention/deletion, job ops.
 */
export const ROLE_PERMISSIONS: Record<Role, ReadonlySet<Permission>> = {
  VIEWER: new Set<Permission>([
    'dashboard:view',
  ]),
  ANALYST: new Set<Permission>([
    'dashboard:view',
    'audit:view',
    'scan:trigger_demo',
    'scan:rerun_eval',
    'finding:triage',
    'finding:comment',
    'finding:patch_propose',
    'exception:request',
  ]),
  MAINTAINER: new Set<Permission>([
    'dashboard:view',
    'audit:view',
    'project:manage',
    'repository:manage',
    'scan:trigger_demo',
    'scan:rerun_eval',
    'finding:triage',
    'finding:comment',
    'finding:patch_propose',
    'finding:patch_approve',
    'exception:request',
    'exception:approve',
    'policy:edit',
    'policy:approve',
    'baseline:approve',
    'release:approve',
  ]),
  ORG_ADMIN: new Set<Permission>(PERMISSIONS),
};

export function hasPermission(role: Role | null | undefined, permission: Permission): boolean {
  if (!role) return false;
  return ROLE_PERMISSIONS[role]?.has(permission) ?? false;
}

export function getPermissionsForRole(role: Role): Permission[] {
  return Array.from(ROLE_PERMISSIONS[role] ?? []);
}

export const ROLE_RANK: Record<Role, number> = {
  VIEWER: 1,
  ANALYST: 2,
  MAINTAINER: 3,
  ORG_ADMIN: 4,
};

/**
 * Resolves effective role when a project-level override exists.
 * Org Admins always retain ORG_ADMIN privileges across org projects;
 * otherwise project override applies if present.
 */
export function resolveEffectiveRole(orgRole: Role, projectRoleOverride?: Role | null): Role {
  if (orgRole === 'ORG_ADMIN') return 'ORG_ADMIN';
  if (projectRoleOverride) return projectRoleOverride;
  return orgRole;
}
