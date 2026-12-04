import Link from 'next/link';
import { prisma } from '@pipelineguard/db';
import { AppShell } from '@/components/AppShell';
import { DemoBadge, PolicyOutcomeBadge, ProvenanceBadge, SeverityBadge } from '@/components/StatusBadges';
import { getPageContext } from '@/lib/page-context';

export const dynamic = 'force-dynamic';

export default async function ScanDetailPage({
  params,
}: {
  params: Promise<{ id: string }>;
}) {
  const ctx = await getPageContext();
  if (ctx.status !== 'OK' || !ctx.organisation) {
    return (
      <AppShell ctx={ctx} title="Scan Run Details">
        <div />
      </AppShell>
    );
  }

  const { id } = await params;
  const scan = await prisma.scanRun.findFirst({
    where: { id, organisationId: ctx.organisation.id },
    include: {
      repository: true,
      project: true,
      executions: { orderBy: { startedAt: 'asc' } },
      policyEvaluations: {
        include: { policyVersion: true },
        orderBy: { evaluatedAt: 'desc' },
      },
      occurrences: {
        include: {
          finding: { select: { id: true, title: true, severity: true, category: true, ruleId: true } },
          scannerExecution: { select: { scannerName: true } },
        },
        take: 100,
      },
    },
  });

  if (!scan) {
    return (
      <AppShell ctx={ctx} title="Scan Run Not Found">
        <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-6 text-sm text-slate-300">
          Scan run not found in your active organisation.{' '}
          <Link href="/scans" className="text-sky-400 underline">
            Return to Scan Runs
          </Link>
        </div>
      </AppShell>
    );
  }

  return (
    <AppShell
      ctx={ctx}
      title={`Scan Run · ${scan.repository.fullName}`}
      subtitle={`Commit ${scan.commitSha} · Branch ${scan.branch}`}
    >
      <div className="space-y-8">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <Link href="/scans" className="text-xs font-medium text-sky-400 hover:underline">
            ← Back to Scan Runs
          </Link>
          <div className="flex flex-wrap items-center gap-2">
            <DemoBadge isDemo={scan.isDemo} />
            <ProvenanceBadge provenance={scan.provenance} />
            <PolicyOutcomeBadge outcome={scan.policyStatus} />
          </div>
        </div>

        {/* Metadata Summary */}
        <section className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
          <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-4 text-xs">
            <p className="text-slate-400">Commit &amp; Pull Request</p>
            <p className="mt-1 font-mono text-sm text-white">{scan.commitSha.slice(0, 12)}</p>
            <p className="mt-1 text-slate-400">
              {scan.pullRequestNumber ? `PR #${scan.pullRequestNumber}` : 'Direct branch run'} · {scan.branch}
            </p>
          </div>
          <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-4 text-xs">
            <p className="text-slate-400">Execution Status</p>
            <p className="mt-1 text-lg font-bold text-white">{scan.status}</p>
            <p className="mt-1 text-slate-400">{scan.workflowName ?? 'Workflow run'}</p>
          </div>
          <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-4 text-xs">
            <p className="text-slate-400">Started At</p>
            <p className="mt-1 font-mono text-slate-200">
              {(scan.startedAt ?? scan.createdAt).toISOString()}
            </p>
          </div>
          <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-4 text-xs">
            <p className="text-slate-400">Completed &amp; GitHub Check</p>
            <p className="mt-1 font-mono text-slate-200">
              {scan.completedAt ? scan.completedAt.toISOString() : 'Still running / queued'}
            </p>
            <p className="mt-1 text-slate-400">
              {scan.githubCheckConclusion ? (
                <>
                  Check <code>pipelineguard/gate</code>:{' '}
                  <span className="font-semibold text-white">{scan.githubCheckConclusion}</span>
                  {scan.githubCheckRunUrl && (
                    <>
                      {' · '}
                      <a
                        href={scan.githubCheckRunUrl}
                        target="_blank"
                        rel="noopener noreferrer"
                        className="text-sky-400 underline"
                      >
                        View on GitHub
                      </a>
                    </>
                  )}
                </>
              ) : (
                'GitHub Check Run not published'
              )}
            </p>
          </div>
        </section>

        {/* Scanner Executions */}
        <section>
          <h2 className="mb-3 text-lg font-semibold text-white">Scanner Executions</h2>
          {scan.executions.length === 0 ? (
            <div className="rounded-xl border border-slate-800 bg-slate-900/60 p-6 text-sm text-slate-400">
              No scanner executions recorded yet (job may still be queued).
            </div>
          ) : (
            <div className="pg-table-region" tabIndex={0} role="region" aria-label="Scanner executions">
              <table className="pg-table pg-table-responsive">
                <thead>
                  <tr>
                    <th scope="col">Scanner &amp; Version</th>
                    <th scope="col">Ruleset / Vuln DB</th>
                    <th scope="col">Exit Status</th>
                    <th scope="col">Timing</th>
                    <th scope="col">Coverage / Failure Reason</th>
                  </tr>
                </thead>
                <tbody>
                  {scan.executions.map((ex) => (
                    <tr key={ex.id}>
                      <th scope="row" className="font-semibold text-white">
                        {ex.scannerName}
                        <div className="mt-0.5 font-mono text-xs font-normal text-sky-300">
                          v{ex.scannerVersion}
                        </div>
                      </th>
                      <td data-label="Ruleset / Vuln DB" className="text-xs text-slate-300">
                        <div>Ruleset: {ex.rulesetVersion ?? 'default'}</div>
                        <div className="text-slate-400">DB: {ex.vulnDbVersion ?? 'N/A'}</div>
                      </td>
                      <td data-label="Exit Status" className="text-xs font-semibold">
                        <PolicyOutcomeBadge
                          outcome={
                            ex.status === 'SUCCEEDED'
                              ? 'PASS'
                              : ex.status === 'FAILED'
                                ? 'ERROR'
                                : 'INCOMPLETE'
                          }
                        />
                        <div className="mt-1 text-slate-400">
                          {ex.status}
                          {ex.exitCode !== null ? ` (exit ${ex.exitCode})` : ''} · {ex.findingCount} finding(s)
                        </div>
                        {ex.executionMode && (
                          <div className="mt-0.5 font-mono text-[11px] text-slate-500">
                            Mode: {ex.executionMode}
                          </div>
                        )}
                      </td>
                      <td data-label="Timing" className="text-xs text-slate-300">
                        <div>Duration: {ex.durationMs != null ? `${ex.durationMs} ms` : 'N/A'}</div>
                        <div className="text-[11px] text-slate-400">
                          Start: {ex.startedAt.toISOString()}
                        </div>
                        <div className="text-[11px] text-slate-400">
                          End: {ex.completedAt ? ex.completedAt.toISOString() : 'Pending'}
                        </div>
                      </td>
                      <td data-label="Coverage / Failure Reason" className="max-w-sm text-xs">
                        {ex.errorMessage && (
                          <div className="mb-1 rounded bg-rose-950/60 p-1.5 text-rose-200">
                            Error: {ex.errorMessage}
                          </div>
                        )}
                        {ex.coverageNote && <div className="text-slate-300">{ex.coverageNote}</div>}
                        {ex.unsupportedNote && (
                          <div className="mt-1 text-amber-300">{ex.unsupportedNote}</div>
                        )}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </section>

        {/* Policy Evaluations */}
        <section>
          <h2 className="mb-3 text-lg font-semibold text-white">Policy Evaluations</h2>
          {scan.policyEvaluations.length === 0 ? (
            <div className="rounded-xl border border-slate-800 bg-slate-900/60 p-6 text-sm text-slate-400">
              No policy evaluation recorded for this scan run yet.
            </div>
          ) : (
            <div className="space-y-4">
              {scan.policyEvaluations.map((ev) => {
                const rules = Array.isArray(ev.ruleResultsJson)
                  ? (ev.ruleResultsJson as Array<{ rule: string; outcome: string; message: string }>)
                  : [];
                return (
                  <div key={ev.id} className="rounded-xl border border-slate-800 bg-slate-900/75 p-5">
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <div className="text-sm font-semibold text-white">
                        Policy v{ev.policyVersion.version} — {ev.policyVersion.name}
                      </div>
                      <PolicyOutcomeBadge outcome={ev.outcome} />
                    </div>
                    <p className="mt-2 text-xs text-slate-300">{ev.summary}</p>
                    <div className="mt-3 space-y-1.5">
                      {rules.map((r, idx) => (
                        <div
                          key={`${r.rule}-${idx}`}
                          className="flex flex-wrap items-center justify-between gap-2 rounded bg-slate-950/80 px-3 py-2 text-xs"
                        >
                          <span className="font-mono text-slate-200">{r.rule}</span>
                          <span className="text-slate-300">{r.message}</span>
                          <PolicyOutcomeBadge outcome={r.outcome} />
                        </div>
                      ))}
                    </div>
                  </div>
                );
              })}
            </div>
          )}
        </section>

        {/* Occurrences in this scan */}
        <section>
          <h2 className="mb-3 text-lg font-semibold text-white">
            Occurrences Detected in This Scan ({scan.occurrences.length})
          </h2>
          {scan.occurrences.length === 0 ? (
            <div className="rounded-xl border border-slate-800 bg-slate-900/60 p-6 text-sm text-slate-400">
              No occurrences recorded in this scan run.
            </div>
          ) : (
            <div className="space-y-2">
              {scan.occurrences.map((occ) => (
                <div
                  key={occ.id}
                  className="flex flex-wrap items-center justify-between gap-3 rounded-lg border border-slate-800 bg-slate-900/70 px-4 py-3 text-xs"
                >
                  <div>
                    <Link
                      href={`/findings/${occ.finding.id}`}
                      className="font-semibold text-sky-300 hover:underline"
                    >
                      {occ.finding.title}
                    </Link>
                    <div className="mt-0.5 font-mono text-slate-400">
                      {occ.scannerExecution.scannerName} · {occ.filePath ?? occ.packageName ?? 'repo'}
                      {occ.lineStart ? `:${occ.lineStart}` : ''}
                    </div>
                  </div>
                  <SeverityBadge severity={occ.finding.severity} />
                </div>
              ))}
            </div>
          )}
        </section>
      </div>
    </AppShell>
  );
}
