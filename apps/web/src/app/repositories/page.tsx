import Link from 'next/link';
import { prisma } from '@pipelineguard/db';
import { hasPermission } from '@pipelineguard/shared';
import { AppShell } from '@/components/AppShell';
import { DemoBadge, PolicyOutcomeBadge } from '@/components/StatusBadges';
import { getPageContext } from '@/lib/page-context';
import { CreateProjectForm } from '../projects/CreateProjectForm';

export const dynamic = 'force-dynamic';

export default async function RepositoriesPage() {
  const ctx = await getPageContext();
  if (ctx.status !== 'OK' || !ctx.organisation) {
    return (
      <AppShell ctx={ctx} title="Repositories">
        <div />
      </AppShell>
    );
  }

  const projects = await prisma.project.findMany({
    where: { organisationId: ctx.organisation.id },
    include: {
      repositories: {
        include: {
          installation: true,
          scanRuns: {
            where: { status: 'SUCCEEDED' },
            orderBy: { completedAt: 'desc' },
            take: 1,
          },
        },
      },
      _count: {
        select: {
          findings: { where: { status: { in: ['OPEN', 'REOPENED'] } } },
          scanRuns: true,
        },
      },
    },
    orderBy: { createdAt: 'desc' },
  });

  const canManage = hasPermission(ctx.role, 'project:manage');

  return (
    <AppShell
      ctx={ctx}
      title="Repositories"
      subtitle="Connected JS/TS and Flutter/Dart repositories, GitHub access verification, and scan readiness."
    >
      <div className="space-y-6">
        <CreateProjectForm canManage={canManage} />

        <section className="rounded-xl border border-slate-800 bg-slate-900/60 p-4 text-xs text-slate-300">
          <h2 className="font-semibold text-white">Documented Scanner Coverage &amp; Known Gaps</h2>
          <div className="mt-2 grid gap-4 md:grid-cols-2">
            <div>
              <p className="font-semibold text-sky-300">JavaScript / TypeScript (Node.js, Next.js)</p>
              <p className="mt-1 text-slate-400">
                Covered by Gitleaks (MIT, secrets), Semgrep CE (LGPL-2.1, intra-file SAST), and Trivy
                (Apache 2.0, npm CVEs, Dockerfiles/IaC, CycloneDX SBOM &amp; license inventory). Gap:
                Semgrep CE does not perform cross-file taint tracking.
              </p>
            </div>
            <div>
              <p className="font-semibold text-emerald-300">Flutter / Dart</p>
              <p className="mt-1 text-slate-400">
                Covered by Gitleaks (secrets), Trivy (<code className="text-slate-200">pubspec.lock</code>{' '}
                CVEs + SBOM), <code className="text-slate-200">dart analyze</code> (classified as{' '}
                <code className="text-slate-200">LINT_ANALYSIS</code> separately from security), and{' '}
                <code className="text-slate-200">dart pub outdated</code>. Gap: No Semgrep Dart parser;
                native Android/iOS platform binaries &amp; runtime mobile checks are out of scope.
              </p>
            </div>
          </div>
        </section>

        {projects.length === 0 ? (
          <div className="rounded-xl border border-slate-800 bg-slate-900/60 p-8 text-center text-sm text-slate-400">
            No repositories connected yet. Connect a repository above to begin tracking scans.
          </div>
        ) : (
          <div className="grid gap-4 md:grid-cols-2 lg:grid-cols-3">
            {projects.map((p) => (
              <article
                key={p.id}
                className="flex flex-col justify-between rounded-xl border border-slate-800 bg-slate-900/75 p-5"
              >
                <div>
                  <div className="flex items-start justify-between gap-2">
                    <h3 className="text-base font-semibold text-white">{p.name}</h3>
                    <DemoBadge isDemo={p.isDemo} />
                  </div>
                  <p className="mt-1 text-xs text-sky-300">{p.ecosystem}</p>
                  {p.description && <p className="mt-2 text-xs text-slate-400">{p.description}</p>}

                  <div className="mt-4 space-y-2">
                    {p.repositories.length === 0 ? (
                      <p className="text-xs text-amber-300">No repository linked yet</p>
                    ) : (
                      p.repositories.map((repo) => {
                        const latestScan = repo.scanRuns[0];
                        const accessVerified = Boolean(
                          repo.provider === 'GITHUB' &&
                            (repo.webhookVerified || repo.installation?.status === 'ACTIVE'),
                        );
                        return (
                          <div
                            key={repo.id}
                            className="rounded-lg border border-slate-800 bg-slate-950/70 px-3 py-2.5 text-xs"
                          >
                            <div className="flex items-center justify-between gap-2">
                              <span className="font-mono text-slate-200">{repo.fullName}</span>
                              <PolicyOutcomeBadge
                                outcome={latestScan ? latestScan.policyStatus : 'NOT_SCANNED'}
                              />
                            </div>
                            <div className="mt-1.5 flex flex-wrap items-center gap-2 text-[11px] text-slate-400">
                              <span>Provider: {repo.provider}</span>
                              <span>·</span>
                              <span>Branch: {repo.defaultBranch}</span>
                              <span>·</span>
                              <span className={accessVerified ? 'text-emerald-300' : 'text-amber-300'}>
                                {repo.provider === 'LOCAL_DEMO'
                                  ? 'Demo Fixture'
                                  : accessVerified
                                    ? 'GitHub Access Verified'
                                    : 'GitHub Access Unverified'}
                              </span>
                            </div>
                            {latestScan && (
                              <div className="mt-1.5">
                                <Link
                                  href={`/scans/${latestScan.id}`}
                                  className="text-[11px] text-sky-400 hover:underline"
                                >
                                  View latest scan ({latestScan.commitSha.slice(0, 8)}) →
                                </Link>
                              </div>
                            )}
                          </div>
                        );
                      })
                    )}
                  </div>
                </div>

                <div className="mt-4 flex items-center justify-between border-t border-slate-800 pt-3 text-xs text-slate-400">
                  <span>{p._count.scanRuns} scan run(s)</span>
                  <span className="font-semibold text-rose-300">{p._count.findings} open finding(s)</span>
                </div>
              </article>
            ))}
          </div>
        )}
      </div>
    </AppShell>
  );
}
