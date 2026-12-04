import { prisma } from '@pipelineguard/db';
import { hasPermission } from '@pipelineguard/shared';
import { AppShell } from '@/components/AppShell';
import { DemoBadge } from '@/components/StatusBadges';
import { getPageContext } from '@/lib/page-context';
import { ExceptionsClient } from './ExceptionsClient';

export const dynamic = 'force-dynamic';

export default async function ExceptionsPage() {
  const ctx = await getPageContext();
  if (ctx.status !== 'OK' || !ctx.organisation) {
    return (
      <AppShell ctx={ctx} title="Exceptions">
        <div />
      </AppShell>
    );
  }

  const [projects, rawExceptions, openFindings] = await Promise.all([
    prisma.project.findMany({
      where: { organisationId: ctx.organisation.id },
      select: { id: true, name: true, isDemo: true },
      orderBy: { name: 'asc' },
    }),
    prisma.securityException.findMany({
      where: { organisationId: ctx.organisation.id },
      include: {
        project: { select: { name: true, isDemo: true } },
        requestedBy: { select: { email: true } },
        approvedBy: { select: { email: true } },
        finding: { select: { id: true, title: true, ruleId: true } },
      },
      orderBy: { createdAt: 'desc' },
      take: 100,
    }),
    prisma.finding.findMany({
      where: {
        organisationId: ctx.organisation.id,
        status: { in: ['OPEN', 'REOPENED'] },
        isSecurityFinding: true,
      },
      select: { id: true, projectId: true, title: true, ruleId: true },
      orderBy: { lastSeenAt: 'desc' },
      take: 50,
    }),
  ]);

  const nowMs = Date.now();
  const exceptions = rawExceptions.map((e) => {
    const isExpired =
      e.status === 'EXPIRED' ||
      (e.status === 'APPROVED' && e.expiresAt.getTime() <= nowMs);
    return {
      id: e.id,
      projectName: e.project.name,
      isDemo: e.project.isDemo,
      scope: e.scope,
      scopeValue: e.scopeValue,
      reason: e.reason,
      effectiveStatus: isExpired ? 'EXPIRED' : e.status,
      requestedByEmail: e.requestedBy.email,
      approvedByEmail: e.approvedBy?.email ?? null,
      expiresAtIso: e.expiresAt.toISOString(),
      findingTitle: e.finding?.title ?? null,
    };
  });

  return (
    <AppShell
      ctx={ctx}
      title="Security Exceptions"
      subtitle="Request, approve, and monitor time-bounded risk exceptions with automatic expiry."
    >
      <div className="space-y-6">
        <ExceptionsClient
          projects={projects}
          openFindings={openFindings}
          exceptions={exceptions}
          canRequest={hasPermission(ctx.role, 'exception:request')}
          canApprove={hasPermission(ctx.role, 'exception:approve')}
        />
        {exceptions.some((e) => e.isDemo) && (
          <p className="flex items-center gap-2 text-xs text-amber-300">
            <DemoBadge isDemo />
            <span>Seeded demo exceptions are shown for exploration and never apply to live enforcement.</span>
          </p>
        )}
      </div>
    </AppShell>
  );
}
