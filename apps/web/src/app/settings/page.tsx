import { prisma } from '@pipelineguard/db';
import { hasPermission } from '@pipelineguard/shared';
import { AppShell } from '@/components/AppShell';
import { getPageContext } from '@/lib/page-context';
import { SettingsClient } from './SettingsClient';

export const dynamic = 'force-dynamic';

export default async function OrganisationSettingsPage() {
  const ctx = await getPageContext();
  if (ctx.status !== 'OK' || !ctx.organisation) {
    return (
      <AppShell ctx={ctx} title="Organisation Settings">
        <div />
      </AppShell>
    );
  }

  const [members, integrations] = await Promise.all([
    prisma.organisationMember.findMany({
      where: { organisationId: ctx.organisation.id },
      include: {
        user: { select: { email: true, name: true, twoFactorEnabled: true } },
      },
      orderBy: { createdAt: 'asc' },
    }),
    prisma.integrationConfig.findMany({
      where: { organisationId: ctx.organisation.id },
      select: {
        id: true,
        name: true,
        type: true,
        secretKeyVersion: true,
        updatedAt: true,
      },
      orderBy: { updatedAt: 'desc' },
    }),
  ]);

  const mfaMissing = Boolean(
    ctx.organisation.requireAdminMfa && ctx.role === 'ORG_ADMIN' && !ctx.user?.twoFactorEnabled,
  );

  return (
    <AppShell
      ctx={ctx}
      title="Organisation Settings"
      subtitle="Members, RBAC roles, administrator MFA enforcement, secret rotation, and retention."
    >
      <SettingsClient
        initialRequireAdminMfa={ctx.organisation.requireAdminMfa}
        initialRetentionDays={ctx.organisation.retentionDays}
        initialMaxDailyScans={ctx.organisation.maxDailyScans}
        members={members.map((m) => ({
          id: m.id,
          email: m.user.email,
          name: m.user.name,
          role: m.role,
          twoFactorEnabled: m.user.twoFactorEnabled,
        }))}
        integrations={integrations.map((i) => ({
          id: i.id,
          name: i.name,
          type: i.type,
          secretKeyVersion: i.secretKeyVersion,
          updatedAtIso: i.updatedAt.toISOString(),
        }))}
        canManageMembers={hasPermission(ctx.role, 'member:manage')}
        canManageRetention={hasPermission(ctx.role, 'retention:manage')}
        canManageIntegrations={hasPermission(ctx.role, 'integration:manage')}
        mfaMissing={mfaMissing}
      />
    </AppShell>
  );
}
