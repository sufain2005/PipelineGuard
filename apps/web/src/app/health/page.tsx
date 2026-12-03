import { prisma } from '@pipelineguard/db';
import { hasPermission } from '@pipelineguard/shared';
import { AppShell } from '@/components/AppShell';
import { getPageContext } from '@/lib/page-context';
import { OpsActionsClient } from './OpsActionsClient';

export const dynamic = 'force-dynamic';

export default async function HealthPage() {
  const ctx = await getPageContext();
  if (ctx.status !== 'OK' || !ctx.organisation) {
    return (
      <AppShell ctx={ctx} title="Operational Health">
        <div />
      </AppShell>
    );
  }

  const orgId = ctx.organisation.id;
  const [queued, processing, succeeded, failedJobs, heartbeats, failedScanners] = await Promise.all([
    prisma.durableJob.count({ where: { status: 'QUEUED' } }),
    prisma.durableJob.count({ where: { status: 'PROCESSING' } }),
    prisma.durableJob.count({ where: { status: 'SUCCEEDED' } }),
    prisma.durableJob.findMany({
      where: { status: { in: ['FAILED', 'DEAD_LETTER'] }, OR: [{ organisationId: orgId }, { organisationId: null }] },
      orderBy: { updatedAt: 'desc' },
      take: 20,
    }),
    prisma.workerHeartbeat.findMany({ orderBy: { lastHeartbeatAt: 'desc' }, take: 10 }),
    prisma.scannerExecution.count({
      where: { status: 'FAILED', scanRun: { organisationId: orgId } },
    }),
  ]);

  return (
    <AppShell
      ctx={ctx}
      title="Operational Health"
      subtitle="Durable worker heartbeats, queue lag, scanner failures, and retention controls."
    >
      <div className="space-y-6">
        <section className="grid gap-4 sm:grid-cols-4">
          <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-4">
            <p className="text-xs text-slate-400">Queued Jobs</p>
            <p className="mt-1 text-2xl font-bold text-white">{queued}</p>
          </div>
          <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-4">
            <p className="text-xs text-slate-400">Processing</p>
            <p className="mt-1 text-2xl font-bold text-sky-300">{processing}</p>
          </div>
          <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-4">
            <p className="text-xs text-slate-400">Succeeded Jobs</p>
            <p className="mt-1 text-2xl font-bold text-emerald-300">{succeeded}</p>
          </div>
          <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-4">
            <p className="text-xs text-slate-400">Scanner Exec Failures</p>
            <p className="mt-1 text-2xl font-bold text-rose-300">{failedScanners}</p>
          </div>
        </section>

        <section className="rounded-xl border border-slate-800 bg-slate-900/70 p-5">
          <h2 className="text-base font-semibold text-white">Worker Heartbeats</h2>
          {heartbeats.length === 0 ? (
            <p className="mt-2 text-xs text-amber-300">
              No worker heartbeats recorded yet. Start the separate durable worker with{' '}
              <code>npm run dev:worker</code>.
            </p>
          ) : (
            <div className="mt-3 space-y-2 text-xs">
              {heartbeats.map((hb) => (
                <div key={hb.id} className="flex flex-wrap justify-between rounded bg-slate-950 px-3 py-2">
                  <span className="font-mono text-slate-200">{hb.workerId}</span>
                  <span className="text-slate-400">
                    Processed: {hb.processedCount} · Lag: {hb.queueLagCount} · Last seen:{' '}
                    {hb.lastHeartbeatAt.toISOString()}
                  </span>
                </div>
              ))}
            </div>
          )}
        </section>

        <OpsActionsClient
          failedJobs={failedJobs.map((j) => ({
            id: j.id,
            type: j.type,
            status: j.status,
            lastError: j.lastError,
            attempts: j.attempts,
          }))}
          canManageOps={hasPermission(ctx.role, 'ops:retry_job')}
        />
      </div>
    </AppShell>
  );
}
