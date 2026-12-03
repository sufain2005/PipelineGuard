import { prisma } from '@pipelineguard/db';
import { hasPermission } from '@pipelineguard/shared';
import { AppShell } from '@/components/AppShell';
import { getPageContext } from '@/lib/page-context';
import { PolicyEditorClient } from './PolicyEditorClient';

export const dynamic = 'force-dynamic';

const DEFAULT_YAML = `version: 1
name: Standard Strict Policy
failOnNewSeverities:
  - CRITICAL
  - HIGH
failOnSecrets: true
maxAcceptedFindingAgeDays: 30
requiredScanners:
  - GITLEAKS
  - TRIVY
allowDemoReportsForEnforcement: false
requireFixAvailableToFailDeps: false
flaggedLicenses:
  - GPL-3.0
  - AGPL-3.0
`;

export default async function PoliciesPage() {
  const ctx = await getPageContext();
  if (ctx.status !== 'OK' || !ctx.organisation) {
    return (
      <AppShell ctx={ctx} title="Policies & Exceptions">
        <div />
      </AppShell>
    );
  }

  const [projects, policies, exceptions] = await Promise.all([
    prisma.project.findMany({
      where: { organisationId: ctx.organisation.id },
      select: { id: true, name: true },
    }),
    prisma.policyVersion.findMany({
      where: { organisationId: ctx.organisation.id },
      orderBy: { createdAt: 'desc' },
      take: 10,
    }),
    prisma.securityException.findMany({
      where: { organisationId: ctx.organisation.id },
      orderBy: { createdAt: 'desc' },
      take: 25,
    }),
  ]);

  const activePolicy = policies.find((p) => p.isActive) ?? policies[0];

  return (
    <AppShell
      ctx={ctx}
      title="Policies & Exceptions"
      subtitle="Versioned Policy-as-Code rules, approved baselines, and time-bounded exceptions."
    >
      <div className="space-y-6">
        <PolicyEditorClient
          projects={projects}
          initialYaml={activePolicy?.yamlContent ?? DEFAULT_YAML}
          exceptions={exceptions.map((e) => ({
            id: e.id,
            scope: e.scope,
            scopeValue: e.scopeValue,
            reason: e.reason,
            status: e.status,
            expiresAtIso: e.expiresAt.toISOString(),
          }))}
          canEditPolicy={hasPermission(ctx.role, 'policy:approve')}
          canRequestException={hasPermission(ctx.role, 'exception:request')}
          canApproveException={hasPermission(ctx.role, 'exception:approve')}
        />

        <section className="rounded-xl border border-slate-800 bg-slate-900/60 p-5">
          <h2 className="text-base font-semibold text-white">Policy Version History</h2>
          <div className="mt-3 space-y-2 text-xs">
            {policies.map((p) => (
              <div
                key={p.id}
                className="flex flex-wrap items-center justify-between rounded-lg border border-slate-800 bg-slate-950/70 px-3 py-2"
              >
                <div>
                  <span className="font-semibold text-white">v{p.version} — {p.name}</span>
                </div>
                <span className={p.isActive ? 'font-semibold text-emerald-300' : 'text-slate-400'}>
                  {p.isActive ? 'ACTIVE & APPROVED' : 'Archived'}
                </span>
              </div>
            ))}
          </div>
        </section>
      </div>
    </AppShell>
  );
}
