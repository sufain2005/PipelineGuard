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
          canEmergencyOverride={hasPermission(ctx.role, 'integration:manage')}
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
                  <th scope="col">Environment / Evidence</th>
                </tr>
              </thead>
              <tbody>
                {releases.map((rel) => (
                  <tr key={rel.id}>
                    <th scope="row" className="font-semibold text-white">
                      {rel.releaseTag}
                      <div className="mt-1 flex flex-wrap gap-1">
                        <DemoBadge isDemo={rel.isDemo} />
                        {rel.isOverride && (
                          <span className="rounded bg-amber-500/20 px-1.5 py-0.5 text-[10px] font-semibold text-amber-200">
                            OVERRIDE
                          </span>
                        )}
                      </div>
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
                    <td data-label="Environment / Evidence" className="text-xs text-slate-300">
                      <div>
                        {rel.deploymentEnvironment} · {rel.deploymentOutcome}
                      </div>
                      {rel.notes && <div className="mt-0.5 text-[11px] text-slate-400">{rel.notes}</div>}
                      {rel.isOverride && rel.overrideExpiresAt && (
                        <div className="mt-0.5 text-[11px] text-amber-300">
                          Override expires: {rel.overrideExpiresAt.toISOString()}
                        </div>
                      )}
                      {rel.evidenceBundleHash && (
                        <div className="mt-1 font-mono text-[10px] text-slate-400">
                          Bundle {rel.evidenceBundleHash.slice(0, 24)}...
                        </div>
                      )}
                      <div className="mt-2">
                        <a
                          href={`/api/releases/${rel.id}/bundle`}
                          className="inline-flex min-h-[32px] items-center rounded border border-sky-500/40 bg-sky-500/15 px-2.5 text-[11px] font-semibold text-sky-200 hover:bg-sky-500/25"
                        >
                          Download Evidence JSON (SHA-256)
                        </a>
                      </div>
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
