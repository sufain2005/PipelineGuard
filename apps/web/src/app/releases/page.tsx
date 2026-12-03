import { prisma } from '@pipelineguard/db';
import { hasPermission } from '@pipelineguard/shared';
import { AppShell } from '@/components/AppShell';
import { DemoBadge } from '@/components/StatusBadges';
import { getPageContext } from '@/lib/page-context';
import { ReleaseGateClient } from './ReleaseGateClient';

export const dynamic = 'force-dynamic';

export default async function ReleasesPage() {
  const ctx = await getPageContext();
  if (ctx.status !== 'OK' || !ctx.organisation) {
    return (
      <AppShell ctx={ctx} title="Release & Deployment Evidence">
        <div />
      </AppShell>
    );
  }

  const [repositories, releases] = await Promise.all([
    prisma.repositoryConnection.findMany({
      where: { organisationId: ctx.organisation.id },
      select: { id: true, fullName: true },
    }),
    prisma.releaseEvidence.findMany({
      where: { organisationId: ctx.organisation.id },
      include: { repository: true },
      orderBy: { createdAt: 'desc' },
      take: 30,
    }),
  ]);

  return (
    <AppShell
      ctx={ctx}
      title="Release & Deployment Evidence"
      subtitle="Commit-pinned artifact digests, production approval gates, and deployment records."
    >
      <div className="space-y-6">
        <ReleaseGateClient
          repositories={repositories}
          canApprove={hasPermission(ctx.role, 'release:approve')}
        />

        {releases.length === 0 ? (
          <div className="rounded-xl border border-slate-800 bg-slate-900/60 p-6 text-sm text-slate-400">
            No release evidence recorded yet.
          </div>
        ) : (
          <div className="pg-table-region" tabIndex={0} role="region" aria-label="Release Evidence">
            <table className="pg-table pg-table-responsive">
              <thead>
                <tr>
                  <th scope="col">Release Tag</th>
                  <th scope="col">Repository / Commit</th>
                  <th scope="col">Artifact &amp; Digest</th>
                  <th scope="col">Gate Outcome</th>
                  <th scope="col">Environment / Status</th>
                </tr>
              </thead>
              <tbody>
                {releases.map((rel) => (
                  <tr key={rel.id}>
                    <th scope="row" className="font-semibold text-white">
                      {rel.releaseTag}
                      <div className="mt-1"><DemoBadge isDemo={rel.isDemo} /></div>
                    </th>
                    <td data-label="Repository / Commit" className="text-xs">
                      <div className="font-mono text-slate-200">{rel.repository.fullName}</div>
                      <code className="text-slate-400">{rel.commitSha.slice(0, 12)}</code>
                    </td>
                    <td data-label="Artifact & Digest" className="font-mono text-xs text-slate-300">
                      <div>{rel.artifactName}</div>
                      <div className="text-[11px] text-slate-400">{rel.artifactDigest.slice(0, 28)}...</div>
                    </td>
                    <td data-label="Gate Outcome" className="text-xs font-semibold">
                      <span
                        className={
                          rel.gateOutcome === 'APPROVED'
                            ? 'text-emerald-300'
                            : rel.gateOutcome === 'BLOCKED'
                              ? 'text-rose-300'
                              : 'text-amber-300'
                        }
                      >
                        {rel.gateOutcome}
                      </span>
                    </td>
                    <td data-label="Environment / Status" className="text-xs text-slate-300">
                      {rel.deploymentEnvironment} · {rel.deploymentOutcome}
                      {rel.notes && <div className="mt-0.5 text-[11px] text-slate-400">{rel.notes}</div>}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </AppShell>
  );
}
