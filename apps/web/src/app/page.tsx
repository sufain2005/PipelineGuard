import Link from 'next/link';
import { prisma } from '@pipelineguard/db';
import { AppShell } from '@/components/AppShell';
import { DemoBadge, PolicyOutcomeBadge, ProvenanceBadge } from '@/components/StatusBadges';
import { getPageContext } from '@/lib/page-context';

export const dynamic = 'force-dynamic';

export default async function OverviewPage() {
  const ctx = await getPageContext();

  if (ctx.status !== 'OK' || !ctx.organisation) {
    return (
      <AppShell
        ctx={ctx}
        title="Security Overview"
        subtitle="Real-time DevSecOps posture across your connected repositories"
      >
        <div />
      </AppShell>
    );
  }

  const orgId = ctx.organisation.id;

  const [
    projectCount,
    repoCount,
    openCriticalHigh,
    openTotal,
    totalScans,
    verifiedPassingScans,
    demoScansCount,
    activeExceptions,
    recentScans,
    notifications,
  ] = await Promise.all([
    prisma.project.count({ where: { organisationId: orgId } }),
    prisma.repositoryConnection.count({ where: { organisationId: orgId } }),
    prisma.finding.count({
      where: {
        organisationId: orgId,
        status: { in: ['OPEN', 'REOPENED'] },
        severity: { in: ['CRITICAL', 'HIGH'] },
        isSecurityFinding: true,
      },
    }),
    prisma.finding.count({
      where: { organisationId: orgId, status: { in: ['OPEN', 'REOPENED'] } },
    }),
    prisma.scanRun.count({ where: { organisationId: orgId } }),
    prisma.scanRun.count({
      where: {
        organisationId: orgId,
        provenance: 'VERIFIED_CI',
        policyStatus: 'PASS',
        isDemo: false,
      },
    }),
    prisma.scanRun.count({ where: { organisationId: orgId, isDemo: true } }),
    prisma.securityException.count({
      where: { organisationId: orgId, status: 'APPROVED', expiresAt: { gt: new Date() } },
    }),
    prisma.scanRun.findMany({
      where: { organisationId: orgId },
      include: { repository: true },
      orderBy: { createdAt: 'desc' },
      take: 6,
    }),
    prisma.notificationEvent.findMany({
      where: { organisationId: orgId },
      orderBy: { createdAt: 'desc' },
      take: 5,
    }),
  ]);

  return (
    <AppShell
      ctx={ctx}
      title="Security Overview"
      subtitle="All metrics below are computed directly from stored PostgreSQL records."
    >
      {demoScansCount > 0 && (
        <div className="mb-6 flex flex-wrap items-center justify-between gap-3 rounded-xl border border-amber-500/40 bg-amber-950/25 px-4 py-3 text-sm text-amber-100">
          <div className="flex items-center gap-2">
            <DemoBadge isDemo />
            <span>
              This workspace currently includes synthetic demo records ({demoScansCount} demo scan
              run(s)). Demo imports never satisfy production enforcement gates.
            </span>
          </div>
          <Link href="/projects" className="text-xs font-semibold text-amber-300 hover:underline">
            Connect real repository →
          </Link>
        </div>
      )}

      <section aria-label="Key posture metrics" className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
        <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-4">
          <p className="text-xs font-medium uppercase tracking-wide text-slate-400">
            Connected Projects &amp; Repos
          </p>
          <p className="mt-2 text-3xl font-bold text-white">
            {projectCount} <span className="text-base font-normal text-slate-400">/ {repoCount} repos</span>
          </p>
        </div>

        <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-4">
          <p className="text-xs font-medium uppercase tracking-wide text-slate-400">
            Open High / Critical Security
          </p>
          <p className="mt-2 text-3xl font-bold text-rose-300">{openCriticalHigh}</p>
          <p className="mt-1 text-xs text-slate-400">{openTotal} total open items (incl. lint)</p>
        </div>

        <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-4">
          <p className="text-xs font-medium uppercase tracking-wide text-slate-400">
            Verified Passing CI Runs
          </p>
          <p className="mt-2 text-3xl font-bold text-emerald-300">{verifiedPassingScans}</p>
          <p className="mt-1 text-xs text-slate-400">{totalScans} total scan runs stored</p>
        </div>

        <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-4">
          <p className="text-xs font-medium uppercase tracking-wide text-slate-400">
            Active Expiring Exceptions
          </p>
          <p className="mt-2 text-3xl font-bold text-sky-300">{activeExceptions}</p>
          <p className="mt-1 text-xs text-slate-400">Auto-expired on policy evaluation</p>
        </div>
      </section>

      <div className="mt-8 grid gap-6 lg:grid-cols-3">
        <section className="lg:col-span-2">
          <div className="mb-3 flex items-center justify-between">
            <h2 className="text-lg font-semibold text-white">Recent Scan Runs</h2>
            <Link href="/scans" className="text-xs font-medium text-sky-400 hover:underline">
              View all scans →
            </Link>
          </div>
          {recentScans.length === 0 ? (
            <div className="rounded-xl border border-slate-800 bg-slate-900/60 p-6 text-sm text-slate-400">
              No scan runs recorded yet. Import a demo report or connect a GitHub Actions workflow.
            </div>
          ) : (
            <div className="pg-table-region" tabIndex={0} role="region" aria-label="Recent scan runs">
              <table className="pg-table pg-table-responsive">
                <thead>
                  <tr>
                    <th scope="col">Repository</th>
                    <th scope="col">Branch / Commit</th>
                    <th scope="col">Provenance</th>
                    <th scope="col">Policy</th>
                  </tr>
                </thead>
                <tbody>
                  {recentScans.map((run) => (
                    <tr key={run.id}>
                      <th scope="row" className="font-medium text-white">
                        {run.repository.fullName}
                        <div className="mt-1">
                          <DemoBadge isDemo={run.isDemo} />
                        </div>
                      </th>
                      <td data-label="Branch / Commit" className="text-slate-300">
                        <div>{run.branch}</div>
                        <code className="text-xs text-slate-400">{run.commitSha.slice(0, 10)}</code>
                      </td>
                      <td data-label="Provenance">
                        <ProvenanceBadge provenance={run.provenance} />
                      </td>
                      <td data-label="Policy">
                        <PolicyOutcomeBadge outcome={run.policyStatus} />
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </section>

        <section className="space-y-4">
          <h2 className="text-lg font-semibold text-white">Security Alerts &amp; Beginner Guide</h2>
          <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-4">
            <h3 className="text-sm font-semibold text-sky-300">How to get started</h3>
            <ol className="mt-2 list-inside list-decimal space-y-1.5 text-xs text-slate-300">
              <li>
                Connect your JS/TS or Flutter repo in <Link href="/projects" className="text-sky-400 underline">Projects</Link>.
              </li>
              <li>
                Copy a hardened workflow from <code className="text-slate-200">templates/github-actions/</code>.
              </li>
              <li>
                Review findings &amp; triage in <Link href="/findings" className="text-sky-400 underline">Findings</Link>.
              </li>
              <li>
                Bind passing commits to artifact digests in <Link href="/releases" className="text-sky-400 underline">Releases</Link>.
              </li>
            </ol>
          </div>

          <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-4">
            <h3 className="text-sm font-semibold text-white">Recent Notifications</h3>
            {notifications.length === 0 ? (
              <p className="mt-2 text-xs text-slate-400">No recent policy or scanner failure alerts.</p>
            ) : (
              <ul className="mt-2 space-y-2">
                {notifications.map((n) => (
                  <li key={n.id} className="rounded-lg border border-slate-800 bg-slate-950/70 p-2.5 text-xs">
                    <div className="font-semibold text-slate-200">{n.title}</div>
                    <p className="mt-0.5 text-slate-400">{n.body}</p>
                  </li>
                ))}
              </ul>
            )}
          </div>
        </section>
      </div>
    </AppShell>
  );
}
