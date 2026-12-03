import { prisma } from '@pipelineguard/db';
import { hasPermission } from '@pipelineguard/shared';
import { AppShell } from '@/components/AppShell';
import { getPageContext } from '@/lib/page-context';
import { AuditExportClient } from './AuditExportClient';

export const dynamic = 'force-dynamic';

export default async function AuditPage() {
  const ctx = await getPageContext();
  if (ctx.status !== 'OK' || !ctx.organisation) {
    return (
      <AppShell ctx={ctx} title="Audit History">
        <div />
      </AppShell>
    );
  }

  if (!hasPermission(ctx.role, 'audit:view')) {
    return (
      <AppShell ctx={ctx} title="Audit History">
        <div className="rounded-xl border border-rose-500/40 bg-rose-950/30 p-6 text-sm text-rose-200">
          Access denied: role <strong>{ctx.role}</strong> does not have permission to view audit
          history.
        </div>
      </AppShell>
    );
  }

  const logs = await prisma.auditLog.findMany({
    where: { organisationId: ctx.organisation.id },
    orderBy: [{ createdAt: 'desc' }, { id: 'desc' }],
    take: 100,
  });

  return (
    <AppShell
      ctx={ctx}
      title="Audit History"
      subtitle="Append-only, hash-chained audit trail protected by PostgreSQL immutability triggers."
    >
      <div className="space-y-4">
        <AuditExportClient canExport={hasPermission(ctx.role, 'audit:export')} />

        {logs.length === 0 ? (
          <div className="rounded-xl border border-slate-800 bg-slate-900/60 p-6 text-sm text-slate-400">
            No audit events recorded yet.
          </div>
        ) : (
          <div className="pg-table-region" tabIndex={0} role="region" aria-label="Audit history">
            <table className="pg-table pg-table-responsive">
              <thead>
                <tr>
                  <th scope="col">Timestamp</th>
                  <th scope="col">Actor</th>
                  <th scope="col">Action</th>
                  <th scope="col">Target</th>
                  <th scope="col">Entry Hash</th>
                </tr>
              </thead>
              <tbody>
                {logs.map((entry) => (
                  <tr key={entry.id}>
                    <th scope="row" className="font-mono text-xs text-slate-300">
                      {entry.createdAt.toISOString()}
                    </th>
                    <td data-label="Actor" className="text-xs text-slate-200">
                      {entry.actorEmail ?? 'System / CI'} ({entry.actorRole ?? 'SYSTEM'})
                    </td>
                    <td data-label="Action" className="text-xs font-semibold text-sky-300">
                      {entry.action}
                    </td>
                    <td data-label="Target" className="text-xs text-slate-300">
                      {entry.targetType} {entry.targetId ? `(${entry.targetId.slice(0, 10)})` : ''}
                    </td>
                    <td data-label="Entry Hash" className="font-mono text-[11px] text-slate-400">
                      {entry.entryHash.slice(0, 16)}...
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
