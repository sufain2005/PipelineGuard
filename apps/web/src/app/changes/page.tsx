import { prisma } from '@pipelineguard/db';
import { AppShell } from '@/components/AppShell';
import { DemoBadge } from '@/components/StatusBadges';
import { getPageContext } from '@/lib/page-context';

export const dynamic = 'force-dynamic';

export default async function ChangesPage() {
  const ctx = await getPageContext();
  if (ctx.status !== 'OK' || !ctx.organisation) {
    return (
      <AppShell ctx={ctx} title="Pull Requests & Commits">
        <div />
      </AppShell>
    );
  }

  const [pullRequests, commits] = await Promise.all([
    prisma.pullRequest.findMany({
      where: { repository: { organisationId: ctx.organisation.id } },
      include: { repository: true },
      orderBy: { updatedAt: 'desc' },
      take: 40,
    }),
    prisma.commitRecord.findMany({
      where: { repository: { organisationId: ctx.organisation.id } },
      include: { repository: true },
      orderBy: { committedAt: 'desc' },
      take: 40,
    }),
  ]);

  return (
    <AppShell
      ctx={ctx}
      title="Pull Requests & Commits"
      subtitle="Tracked repository changes, fork isolation status, and head commits bound to security scans."
    >
      <div className="space-y-8">
        <section>
          <h2 className="mb-3 text-lg font-semibold text-white">Pull Requests</h2>
          {pullRequests.length === 0 ? (
            <div className="rounded-xl border border-slate-800 bg-slate-900/60 p-6 text-sm text-slate-400">
              No pull requests recorded yet. Configure the GitHub App webhook to receive live PR events.
            </div>
          ) : (
            <div className="pg-table-region" tabIndex={0} role="region" aria-label="Pull Requests">
              <table className="pg-table pg-table-responsive">
                <thead>
                  <tr>
                    <th scope="col">PR</th>
                    <th scope="col">Repository</th>
                    <th scope="col">Branches</th>
                    <th scope="col">Fork Isolation</th>
                    <th scope="col">State</th>
                  </tr>
                </thead>
                <tbody>
                  {pullRequests.map((pr) => (
                    <tr key={pr.id}>
                      <th scope="row" className="font-medium text-white">
                        #{pr.number} {pr.title}
                        <div className="mt-1">
                          <DemoBadge isDemo={pr.repository.isDemo} />
                        </div>
                      </th>
                      <td data-label="Repository" className="font-mono text-xs text-slate-300">
                        {pr.repository.fullName}
                      </td>
                      <td data-label="Branches" className="text-xs text-slate-300">
                        {pr.sourceBranch} → {pr.targetBranch}
                        <div className="font-mono text-slate-400">{pr.headSha.slice(0, 10)}</div>
                      </td>
                      <td data-label="Fork Isolation" className="text-xs">
                        {pr.isFork ? (
                          <span className="rounded bg-amber-500/20 px-2 py-0.5 text-amber-300">
                            Fork PR (Secrets Isolated)
                          </span>
                        ) : (
                          <span className="text-slate-400">Internal branch</span>
                        )}
                      </td>
                      <td data-label="State" className="text-xs font-semibold text-sky-300">
                        {pr.state}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </section>

        <section>
          <h2 className="mb-3 text-lg font-semibold text-white">Recent Commits</h2>
          {commits.length === 0 ? (
            <div className="rounded-xl border border-slate-800 bg-slate-900/60 p-6 text-sm text-slate-400">
              No commits recorded yet.
            </div>
          ) : (
            <div className="pg-table-region" tabIndex={0} role="region" aria-label="Recent Commits">
              <table className="pg-table pg-table-responsive">
                <thead>
                  <tr>
                    <th scope="col">Commit SHA</th>
                    <th scope="col">Repository</th>
                    <th scope="col">Branch</th>
                    <th scope="col">Message</th>
                    <th scope="col">Author</th>
                  </tr>
                </thead>
                <tbody>
                  {commits.map((c) => (
                    <tr key={c.id}>
                      <th scope="row" className="font-mono text-xs text-sky-300">
                        {c.sha.slice(0, 12)}
                      </th>
                      <td data-label="Repository" className="font-mono text-xs text-slate-300">
                        {c.repository.fullName}
                      </td>
                      <td data-label="Branch" className="text-xs text-slate-300">
                        {c.branch}
                      </td>
                      <td data-label="Message" className="text-xs text-slate-200">
                        {c.message}
                      </td>
                      <td data-label="Author" className="text-xs text-slate-400">
                        {c.authorName}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </section>
      </div>
    </AppShell>
  );
}
