import { prisma } from '@pipelineguard/db';
import { hasPermission } from '@pipelineguard/shared';
import { AppShell } from '@/components/AppShell';
import { DemoBadge, PolicyOutcomeBadge, ProvenanceBadge } from '@/components/StatusBadges';
import { getPageContext } from '@/lib/page-context';
import { DemoImportForm } from './DemoImportForm';

export const dynamic = 'force-dynamic';

export default async function ScansPage() {
  const ctx = await getPageContext();
  if (ctx.status !== 'OK' || !ctx.organisation) {
    return (
      <AppShell ctx={ctx} title="Scan Runs & SBOM Inventory">
        <div />
      </AppShell>
    );
  }

  const [repositories, scans, sboms] = await Promise.all([
    prisma.repositoryConnection.findMany({
      where: { organisationId: ctx.organisation.id },
      select: { id: true, fullName: true },
    }),
    prisma.scanRun.findMany({
      where: { organisationId: ctx.organisation.id },
      include: {
        repository: true,
        executions: true,
        policyEvaluations: { orderBy: { evaluatedAt: 'desc' }, take: 1 },
      },
      orderBy: { createdAt: 'desc' },
      take: 30,
    }),
    prisma.sbomSnapshot.findMany({
      where: { repository: { organisationId: ctx.organisation.id } },
      include: {
        repository: true,
        licenseItems: { orderBy: { flaggedForReview: 'desc' }, take: 20 },
      },
      orderBy: { createdAt: 'desc' },
      take: 5,
    }),
  ]);

  const canImport = hasPermission(ctx.role, 'scan:trigger_demo');

  return (
    <AppShell
      ctx={ctx}
      title="Scan Runs & SBOM Inventory"
      subtitle="Verified CI executions vs. demonstration imports, scanner versions, and license flags."
    >
      <div className="space-y-8">
        <DemoImportForm repositories={repositories} canImport={canImport} />

        <section>
          <h2 className="mb-3 text-lg font-semibold text-white">Scan Execution History</h2>
          {scans.length === 0 ? (
            <div className="rounded-xl border border-slate-800 bg-slate-900/60 p-6 text-sm text-slate-400">
              No scan runs stored yet.
            </div>
          ) : (
            <div className="pg-table-region" tabIndex={0} role="region" aria-label="Scan Runs">
              <table className="pg-table pg-table-responsive">
                <thead>
                  <tr>
                    <th scope="col">Repository</th>
                    <th scope="col">Commit / Branch</th>
                    <th scope="col">Provenance</th>
                    <th scope="col">Scanners &amp; Coverage</th>
                    <th scope="col">Run Status</th>
                    <th scope="col">Policy Verdict</th>
                  </tr>
                </thead>
                <tbody>
                  {scans.map((scan) => (
                    <tr key={scan.id}>
                      <th scope="row" className="font-medium text-white">
                        {scan.repository.fullName}
                        <div className="mt-1">
                          <DemoBadge isDemo={scan.isDemo} />
                        </div>
                      </th>
                      <td data-label="Commit / Branch" className="text-xs text-slate-300">
                        <div>{scan.branch}</div>
                        <code className="text-slate-400">{scan.commitSha.slice(0, 12)}</code>
                      </td>
                      <td data-label="Provenance">
                        <ProvenanceBadge provenance={scan.provenance} />
                      </td>
                      <td data-label="Scanners & Coverage" className="space-y-1 text-xs">
                        {scan.executions.length === 0 ? (
                          <span className="text-slate-400">Awaiting worker processing...</span>
                        ) : (
                          scan.executions.map((ex) => (
                            <div key={ex.id} className="rounded bg-slate-950/70 px-2 py-1">
                              <span className="font-semibold text-sky-300">{ex.scannerName}</span>{' '}
                              <span className="text-slate-400">v{ex.scannerVersion}</span> ·{' '}
                              <span className="text-slate-200">{ex.status}</span> ({ex.findingCount})
                              {ex.unsupportedNote && (
                                <div className="text-[11px] text-amber-300">{ex.unsupportedNote}</div>
                              )}
                            </div>
                          ))
                        )}
                      </td>
                      <td data-label="Run Status" className="text-xs font-semibold text-slate-200">
                        {scan.status}
                      </td>
                      <td data-label="Policy Verdict">
                        <PolicyOutcomeBadge outcome={scan.policyStatus} />
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </section>

        <section>
          <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
            <h2 className="text-lg font-semibold text-white">SBOM &amp; Licence Inventory</h2>
            <span className="rounded-md border border-slate-700 bg-slate-900 px-2.5 py-1 text-xs text-slate-300">
              Disclaimer: Automated licence flags are for review only and do NOT constitute legal advice.
            </span>
          </div>

          {sboms.length === 0 ? (
            <div className="rounded-xl border border-slate-800 bg-slate-900/60 p-6 text-sm text-slate-400">
              No CycloneDX SBOM snapshots recorded yet.
            </div>
          ) : (
            <div className="space-y-4">
              {sboms.map((sbom) => (
                <div key={sbom.id} className="rounded-xl border border-slate-800 bg-slate-900/70 p-4">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="text-sm font-semibold text-white">
                      {sbom.repository.fullName} — {sbom.componentCount} component(s)
                    </div>
                    <div className="flex items-center gap-2">
                      <DemoBadge isDemo={sbom.isDemo} />
                      <span className="rounded bg-amber-500/20 px-2 py-0.5 text-xs text-amber-200">
                        {sbom.licenseFlagsCount} flagged for review
                      </span>
                    </div>
                  </div>

                  <div className="mt-3 flex flex-wrap gap-2">
                    {sbom.licenseItems.map((item) => (
                      <span
                        key={item.id}
                        className={`rounded-md border px-2 py-1 text-xs ${
                          item.flaggedForReview
                            ? 'border-rose-500/40 bg-rose-950/40 text-rose-200'
                            : 'border-slate-700 bg-slate-950 text-slate-300'
                        }`}
                      >
                        {item.packageName}@{item.packageVersion} · <strong>{item.licenseId}</strong>
                      </span>
                    ))}
                  </div>
                </div>
              ))}
            </div>
          )}
        </section>
      </div>
    </AppShell>
  );
}
