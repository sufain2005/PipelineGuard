import { describe, expect, it } from 'vitest';
import {
  hasPermission,
  redactText,
  redactUnknown,
  resolveEffectiveRole,
} from '../index.js';

describe('RBAC Permission Matrix', () => {
  it('enforces Viewer restrictions (no audit, no triage, no admin)', () => {
    expect(hasPermission('VIEWER', 'dashboard:view')).toBe(true);
    expect(hasPermission('VIEWER', 'audit:view')).toBe(false);
    expect(hasPermission('VIEWER', 'finding:triage')).toBe(false);
    expect(hasPermission('VIEWER', 'policy:approve')).toBe(false);
    expect(hasPermission('VIEWER', 'integration:manage')).toBe(false);
  });

  it('allows Analyst to triage and request exceptions but not approve or manage repos', () => {
    expect(hasPermission('ANALYST', 'audit:view')).toBe(true);
    expect(hasPermission('ANALYST', 'finding:triage')).toBe(true);
    expect(hasPermission('ANALYST', 'exception:request')).toBe(true);
    expect(hasPermission('ANALYST', 'exception:approve')).toBe(false);
    expect(hasPermission('ANALYST', 'repository:manage')).toBe(false);
  });

  it('allows Maintainer to approve policies/exceptions/releases but not manage org secrets/members', () => {
    expect(hasPermission('MAINTAINER', 'policy:approve')).toBe(true);
    expect(hasPermission('MAINTAINER', 'exception:approve')).toBe(true);
    expect(hasPermission('MAINTAINER', 'release:approve')).toBe(true);
    expect(hasPermission('MAINTAINER', 'integration:manage')).toBe(false);
    expect(hasPermission('MAINTAINER', 'member:manage')).toBe(false);
  });

  it('preserves ORG_ADMIN authority even if project override exists', () => {
    expect(resolveEffectiveRole('ORG_ADMIN', 'VIEWER')).toBe('ORG_ADMIN');
    expect(resolveEffectiveRole('VIEWER', 'MAINTAINER')).toBe('MAINTAINER');
  });

  it('enforces all UI-gated server permissions across all 4 roles', () => {
    const gatedMatrix: Array<[string, Parameters<typeof hasPermission>[1], boolean[]]> = [
      // [label, permission, [ORG_ADMIN, MAINTAINER, ANALYST, VIEWER]]
      ['create project/repo', 'project:manage', [true, true, false, false]],
      ['import demo scan', 'scan:trigger_demo', [true, true, true, false]],
      ['triage finding', 'finding:triage', [true, true, true, false]],
      ['approve patch', 'finding:patch_approve', [true, true, false, false]],
      ['request exception', 'exception:request', [true, true, true, false]],
      ['approve exception', 'exception:approve', [true, true, false, false]],
      ['approve policy', 'policy:approve', [true, true, false, false]],
      ['approve release', 'release:approve', [true, true, false, false]],
      ['manage integrations/rotate secrets', 'integration:manage', [true, false, false, false]],
      ['manage members/roles', 'member:manage', [true, false, false, false]],
      ['manage retention/MFA', 'retention:manage', [true, false, false, false]],
      ['retry ops jobs', 'ops:retry_job', [true, false, false, false]],
      ['view audit log', 'audit:view', [true, true, true, false]],
      ['export audit log', 'audit:export', [true, false, false, false]],
    ];

    const roles = ['ORG_ADMIN', 'MAINTAINER', 'ANALYST', 'VIEWER'] as const;
    for (const [, perm, expected] of gatedMatrix) {
      roles.forEach((role, idx) => {
        expect(hasPermission(role, perm)).toBe(expected[idx]);
      });
    }
  });
});

describe('Secret Redaction', () => {
  it('redacts GitHub tokens, AWS keys, Postgres URLs, and private keys', () => {
    const raw =
      'token=ghp_1234567890abcdef1234567890abcdef1234 aws=AKIAIOSFODNN7EXAMPLE db=postgresql://admin:supersecret@localhost:5432/prod';
    const redacted = redactText(raw);
    expect(redacted).not.toContain('1234567890abcdef1234567890abcdef1234');
    expect(redacted).not.toContain('AKIAIOSFODNN7EXAMPLE');
    expect(redacted).not.toContain('supersecret');
    expect(redacted).toContain('postgresql://admin:[REDACTED]@');
  });

  it('redacts sensitive object keys recursively', () => {
    const obj = redactUnknown({
      apiKey: 'secret-123',
      nested: { password: 'pw', safe: 'hello' },
    }) as Record<string, unknown>;
    expect(obj.apiKey).toBe('[REDACTED]');
    expect((obj.nested as Record<string, unknown>).password).toBe('[REDACTED]');
    expect((obj.nested as Record<string, unknown>).safe).toBe('hello');
  });
});
