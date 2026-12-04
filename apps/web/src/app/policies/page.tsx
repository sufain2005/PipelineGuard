import Link from 'next/link';
import { prisma } from '@pipelineguard/db';
import { hasPermission } from '@pipelineguard/shared';
import { AppShell } from '@/components/AppShell';
import { PolicyOutcomeBadge } from '@/components/StatusBadges';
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
      <AppShell ctx={ctx} title="Policies & Evaluations">
        <div />
      </AppShell>
    );
  }

  const [projects, policies, exceptions, evaluations] = await Promise.all([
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
    prisma.policyEvaluation.findMany({
      where: { scanRun: { organisationId: ctx.organisation.id } },
      include: {
        policyVersion: true,
        scanRun: { include: { repository: true } },
      },
      orderBy: { evaluatedAt: 'desc' },
      take: 15,
    }),
  ]);

  const activePolicy = policies.find((p) => p.isActive) ?? policies[0];
  const nowMs = Date.now();
  const activeExceptions = exceptions.filter(
    (e) => e.status === 'APPROVED' && e.expiresAt.getTime() > nowMs,
  );

  return (
    <AppShell
      ctx={ctx}
      title="Policies & Evaluations"
      subtitle="Versioned Policy-as-Code rules, rule-by-rule evaluation history, and approved exceptions."
    >
      <div className="space-y-8">
        <div className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-slate-800 bg-slate-900/60 px-4 py-3 text-xs text-slate-300">
          <span>
            Active Approved Exceptions: <strong className="text-sky-300">{activeExceptions.length}</strong>
          </span>
          <Link href="/exceptions" className="font-semibold text-sky-400 hover:underline">
            Manage Exceptions &amp; Expiries on Dedicated Page →
          </Link>
        </div>

        {/* Policy Evaluation View */}
        <section>
          <h2 className="mb-3 text-lg font-semibold text-white">Recent Policy Evaluations</h2>
          {evaluations.length === 0 ? (
            <div className="rounded-xl border border-slate-800 bg-slate-900/60 p-6 text-sm text-slate-400">
              No policy evaluations recorded yet.
            </div>
          ) : (
            <div className="space-y-3">
              {evaluations.map((ev) => {
                const rules = Array.isArray(ev.ruleResultsJson)
                  ? (ev.ruleResultsJson as Array<{ rule: string; outcome: string; message: string }>)
                  : [];
                const failedRules = rules.filter((r) => r.outcome !== 'PASS');
                return (
                  <div key={ev.id} className="rounded-xl border border-slate-800 bg-slate-900/75 p-4 text-xs">
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <div>
                        <Link
                          href={`/scans/${ev.scanRunId}`}
                          className="font-semibold text-sky-300 hover:underline"
                        >
                          {ev.scanRun.repository.fullName} ({ev.scanRun.commitSha.slice(0, 8)})
                        </Link>{' '}
                        · Policy <strong>v{ev.policyVersion.version}</strong> ({ev.policyVersion.name})
                      </div>
                      <PolicyOutcomeBadge outcome={ev.outcome} />
                    </div>
                    <p className="mt-1.5 text-slate-300">{ev.summary}</p>
                    {ev.inputsJson && (
                      <p className="mt-1 font-mono text-[11px] text-slate-400">
                        Recorded Inputs: {JSON.stringify(ev.inputsJson)}
                      </p>
                    )}
                    {failedRules.length > 0 && (
                      <div className="mt-2 space-y-1">
                        {failedRules.map((fr, idx) => (
                          <div
                            key={`${fr.rule}-${idx}`}
                            className="flex flex-wrap items-center justify-between gap-2 rounded bg-slate-950 px-2.5 py-1.5"
                          >
                            <span className="font-mono text-rose-200">{fr.rule}</span>
                            <span className="text-slate-300">{fr.message}</span>
                            <PolicyOutcomeBadge outcome={fr.outcome} />
                          </div>
                        ))}
                      </div>
                    )}
                  </div>
                );
              })}
            </div>
          )}
        </section>

        <PolicyEditorClient
          projects={projects}
          initialYaml={activePolicy?.yamlContent ?? DEFAULT_YAML}
          exceptions={exceptions.map((e) => ({
            id: e.id,
            scope: e.scope,
            scopeValue: e.scopeValue,
            reason: e.reason,
            status:
              e.status === 'APPROVED' && e.expiresAt.getTime() <= nowMs ? 'EXPIRED' : e.status,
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
