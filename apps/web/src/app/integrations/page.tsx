import { prisma } from '@pipelineguard/db';
import { hasPermission } from '@pipelineguard/shared';
import { AppShell } from '@/components/AppShell';
import { getPageContext } from '@/lib/page-context';
import { IntegrationsClient } from './IntegrationsClient';

export const dynamic = 'force-dynamic';

export default async function IntegrationsPage() {
  const ctx = await getPageContext();
  if (ctx.status !== 'OK' || !ctx.organisation) {
    return (
      <AppShell ctx={ctx} title="Integrations">
        <div />
      </AppShell>
    );
  }

  const [integrations, deliveries, repositories] = await Promise.all([
    prisma.integrationConfig.findMany({
      where: { organisationId: ctx.organisation.id },
      orderBy: { updatedAt: 'desc' },
    }),
    prisma.webhookDelivery.findMany({
      orderBy: { receivedAt: 'desc' },
      take: 15,
    }),
    prisma.repositoryConnection.findMany({
      where: { organisationId: ctx.organisation.id },
      include: { installation: true },
      orderBy: { fullName: 'asc' },
    }),
  ]);

  const canManage = hasPermission(ctx.role, 'integration:manage');
  const mfaMissing = Boolean(ctx.organisation.requireAdminMfa && ctx.role === 'ORG_ADMIN' && !ctx.user?.twoFactorEnabled);

  return (
    <AppShell
      ctx={ctx}
      title="Integrations & Webhooks"
      subtitle="Minimally privileged GitHub App setup, encrypted secrets, and optional Sentinel Desk export."
    >
      <div className="space-y-6">
        <IntegrationsClient
          canManage={canManage}
          mfaMissing={mfaMissing}
          repositories={repositories.map((r) => ({
            id: r.id,
            fullName: r.fullName,
            provider: r.provider,
            webhookVerified: r.webhookVerified,
            installationId: r.installation?.installationId ?? null,
          }))}
        />

        <section className="rounded-xl border border-slate-800 bg-slate-900/70 p-5">
          <h2 className="text-base font-semibold text-white">Configured Integrations</h2>
          {integrations.length === 0 ? (
            <p className="mt-2 text-xs text-slate-400">
              No integrations saved yet. GitHub Actions can still submit signed verified reports via{' '}
              <code>CI_INGEST_HMAC_SECRET</code>.
            </p>
          ) : (
            <div className="mt-3 space-y-2 text-xs">
              {integrations.map((cfg) => (
                <div
                  key={cfg.id}
                  className="flex flex-wrap items-center justify-between rounded-lg border border-slate-800 bg-slate-950/70 px-3 py-2"
                >
                  <div>
                    <span className="font-semibold text-white">{cfg.name}</span>{' '}
                    <span className="text-slate-400">({cfg.type})</span>
                  </div>
                  <div className="flex items-center gap-3">
                    <span className="text-slate-400">
                      Secret: {cfg.secretKeyVersion ? `Encrypted (${cfg.secretKeyVersion})` : 'None'}
                    </span>
                    <span className={cfg.isEnabled ? 'text-emerald-300' : 'text-slate-400'}>
                      {cfg.isEnabled ? 'Enabled' : 'Disabled'}
                    </span>
                  </div>
                </div>
              ))}
            </div>
          )}
        </section>

        <section className="rounded-xl border border-slate-800 bg-slate-900/70 p-5">
          <h2 className="text-base font-semibold text-white">Recent GitHub Webhook Deliveries (Replay Dedup Log)</h2>
          {deliveries.length === 0 ? (
            <p className="mt-2 text-xs text-slate-400">No webhook deliveries received yet.</p>
          ) : (
            <div className="mt-3 space-y-1.5 text-xs">
              {deliveries.map((d) => (
                <div key={d.id} className="flex flex-wrap justify-between rounded bg-slate-950 px-3 py-2">
                  <span>
                    <code>{d.event}</code> · {d.repositoryFullName ?? 'unknown'} · sig:{' '}
                    {d.signatureValid ? 'valid' : 'INVALID'}
                  </span>
                  <span className="font-semibold text-sky-300">{d.status}</span>
                </div>
              ))}
            </div>
          )}
        </section>
      </div>
    </AppShell>
  );
}
