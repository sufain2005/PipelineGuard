import Link from 'next/link';
import { redirect } from 'next/navigation';
import { prisma } from '@pipelineguard/db';
import { AppShell } from '@/components/AppShell';
import { DemoBadge, PolicyOutcomeBadge, ProvenanceBadge } from '@/components/StatusBadges';
import { getPageContext } from '@/lib/page-context';

export const dynamic = 'force-dynamic';

export default async function OverviewPage() {
  const ctx = await getPageContext();

  if (ctx.status === 'UNAUTHENTICATED') {
    redirect('/auth');
  }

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

  // Keep live metrics strictly separated from isDemo: true records
  const [
    liveProjectCount,
    liveRepoCount,
    liveOpenCriticalHigh,
    liveOpenTotal,
    liveVerifiedPassingScans,
    liveTotalScans,
    demoScansCount,
    demoFindingsCount,
    activeExceptions,
    repositories,
    recentScans,
    notifications,
  ] = await Promise.all([
    prisma.project.count({ where: { organisationId: orgId, isDemo: false } }),
    prisma.repositoryConnection.count({ where: { organisationId: orgId, isDemo: false } }),
    prisma.finding.count({
      where: {
        organisationId: orgId,
        isDemo: false,
        status: { in: ['OPEN', 'IN_PROGRESS', 'REOPENED'] },
        severity: { in: ['CRITICAL', 'HIGH'] },
        isSecurityFinding: true,
      },
    }),
    prisma.finding.count({
      where: { organisationId: orgId, isDemo: false, status: { in: ['OPEN', 'IN_PROGRESS', 'REOPENED'] } },
    }),
    prisma.scanRun.count({
      where: {
        organisationId: orgId,
        isDemo: false,
        provenance: 'VERIFIED_CI',
        policyStatus: 'PASS',
      },
    }),
    prisma.scanRun.count({ where: { organisationId: orgId, isDemo: false } }),
    prisma.scanRun.count({ where: { organisationId: orgId, isDemo: true } }),
    prisma.finding.count({
      where: { organisationId: orgId, isDemo: true, status: { in: ['OPEN', 'IN_PROGRESS', 'REOPENED'] } },
    }),
    prisma.securityException.count({
      where: { organisationId: orgId, status: 'APPROVED', expiresAt: { gt: new Date() } },
    }),
    prisma.repositoryConnection.findMany({
      where: { organisationId: orgId },
      include: {
        project: { select: { name: true, ecosystem: true } },
        scanRuns: {
          orderBy: { createdAt: 'desc' },
          take: 5,
        },
      },
      orderBy: [{ isDemo: 'asc' }, { fullName: 'asc' }],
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
      subtitle="Live production posture is kept strictly separate from synthetic DEMO records."
    >
      {(demoScansCount > 0 || demoFindingsCount > 0) && (
        <div className="mb-6 flex flex-wrap items-center justify-between gap-3 rounded-xl border border-amber-500/40 bg-amber-950/25 px-4 py-3 text-sm text-amber-100">
          <div className="flex flex-wrap items-center gap-2">
            <DemoBadge isDemo />
            <span>
              Seeded sandbox records present ({demoScansCount} demo scan(s), {demoFindingsCount} demo
              open item(s)). Demo data is <strong>excluded</strong> from Live Metrics below and can
              never pass production gates.
            </span>
          </div>
          <Link href="/repositories" className="text-xs font-semibold text-amber-300 hover:underline">
            Connect real repository →
          </Link>
        </div>
      )}

      {/* Live Metrics Only (isDemo: false) */}
      <section aria-label="Live posture metrics" className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
        <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-4">
          <p className="text-xs font-medium uppercase tracking-wide text-slate-400">
            Live Projects &amp; Repos
          </p>
          <p className="mt-2 text-3xl font-bold text-white">
            {liveProjectCount}{' '}
            <span className="text-base font-normal text-slate-400">/ {liveRepoCount} repos</span>
          </p>
        </div>

        <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-4">
          <p className="text-xs font-medium uppercase tracking-wide text-slate-400">
            Live Open High / Critical
          </p>
          <p className="mt-2 text-3xl font-bold text-rose-300">{liveOpenCriticalHigh}</p>
          <p className="mt-1 text-xs text-slate-400">{liveOpenTotal} total live open items</p>
        </div>

        <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-4">
          <p className="text-xs font-medium uppercase tracking-wide text-slate-400">
            Verified Passing CI Runs
          </p>
          <p className="mt-2 text-3xl font-bold text-emerald-300">{liveVerifiedPassingScans}</p>
          <p className="mt-1 text-xs text-slate-400">{liveTotalScans} total live scan runs</p>
        </div>

        <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-4">
          <p className="text-xs font-medium uppercase tracking-wide text-slate-400">
            Active Exceptions
          </p>
          <p className="mt-2 text-3xl font-bold text-sky-300">{activeExceptions}</p>
          <p className="mt-1 text-xs text-slate-400">
            <Link href="/exceptions" className="text-sky-400 hover:underline">
              Review exceptions →
            </Link>
          </p>
        </div>
      </section>

      {/* Repository Readiness (Never marks unscanned repos as clean) */}
      <section className="mt-8">
        <div className="mb-3 flex items-center justify-between">
          <h2 className="text-lg font-semibold text-white">Repository Gate Status</h2>
          <Link href="/repositories" className="text-xs font-medium text-sky-400 hover:underline">
            Manage repositories →
          </Link>
        </div>

        {repositories.length === 0 ? (
          <div className="rounded-xl border border-slate-800 bg-slate-900/60 p-6 text-sm text-slate-400">
            No repositories connected yet. Connect one on the Repositories page.
          </div>
        ) : (
          <div className="pg-table-region" tabIndex={0} role="region" aria-label="Repository gate status">
            <table className="pg-table pg-table-responsive">
              <thead>
                <tr>
                  <th scope="col">Repository</th>
                  <th scope="col">Ecosystem</th>
                  <th scope="col">Latest Comparable Scan</th>
                  <th scope="col">Gate State</th>
                </tr>
              </thead>
              <tbody>
                {repositories.map((repo) => {
                  const latestComparable = repo.scanRuns.find(
                    (s) => s.status === 'SUCCEEDED' && s.branch === repo.defaultBranch,
                  );
                  const anyLatest = repo.scanRuns[0];
                  const state = latestComparable
                    ? latestComparable.policyStatus
                    : anyLatest
                      ? anyLatest.policyStatus
                      : 'NOT_SCANNED';

                  return (
                    <tr key={repo.id}>
                      <th scope="row" className="font-medium text-white">
                        <span className="font-mono">{repo.fullName}</span>
                        <div className="mt-1 flex items-center gap-2">
                          <DemoBadge isDemo={repo.isDemo} />
                          <span className="text-xs font-normal text-slate-400">{repo.project.name}</span>
                        </div>
                      </th>
                      <td data-label="Ecosystem" className="text-xs text-sky-300">
                        {repo.project.ecosystem}
                      </td>
                      <td data-label="Latest Comparable Scan" className="text-xs text-slate-300">
                        {latestComparable ? (
                          <Link href={`/scans/${latestComparable.id}`} className="text-sky-400 hover:underline">
                            {latestComparable.commitSha.slice(0, 10)} ({latestComparable.provenance})
                          </Link>
                        ) : anyLatest ? (
                          <Link href={`/scans/${anyLatest.id}`} className="text-amber-300 hover:underline">
                            No {repo.defaultBranch} scan · latest: {anyLatest.branch}
                          </Link>
                        ) : (
                          <span className="text-slate-400">No scans recorded yet</span>
                        )}
                      </td>
                      <td data-label="Gate State">
                        <PolicyOutcomeBadge outcome={state} />
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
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
                        <Link href={`/scans/${run.id}`} className="text-sky-300 hover:underline">
                          {run.repository.fullName}
                        </Link>
                        <div className="mt-1">
                          <DemoBadge isDemo={run.isDemo} />
                        </div>
                      </th>
                      <td data-label="Branch / Commit" className="text-xs text-slate-300">
                        <div>{run.branch}</div>
                        <code className="text-slate-400">{run.commitSha.slice(0, 10)}</code>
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
          <h2 className="text-lg font-semibold text-white">Alerts &amp; Quick Start</h2>
          <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-4">
            <h3 className="text-sm font-semibold text-sky-300">How to use PipelineGuard</h3>
            <ol className="mt-2 list-inside list-decimal space-y-1.5 text-xs text-slate-300">
              <li>
                Add your repo in <Link href="/repositories" className="text-sky-400 underline">Repositories</Link>.
              </li>
              <li>
                Inspect scans in <Link href="/scans" className="text-sky-400 underline">Scan Runs</Link> or test a demo report.
              </li>
              <li>
                Triage issues in <Link href="/findings" className="text-sky-400 underline">Findings</Link> and manage expiries in{' '}
                <Link href="/exceptions" className="text-sky-400 underline">Exceptions</Link>.
              </li>
              <li>
                Verify commit + digest in <Link href="/releases" className="text-sky-400 underline">Releases</Link>.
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
