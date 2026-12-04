import { prisma } from '@pipelineguard/db';
import { getSlaHealthStatus } from '@pipelineguard/security';
import { hasPermission } from '@pipelineguard/shared';
import { AppShell } from '@/components/AppShell';
import { getPageContext } from '@/lib/page-context';
import { FindingsInteractiveClient, type FindingItem } from './FindingsInteractiveClient';

export const dynamic = 'force-dynamic';

export default async function FindingsPage() {
  const ctx = await getPageContext();
  if (ctx.status !== 'OK' || !ctx.organisation) {
    return (
      <AppShell ctx={ctx} title="Findings & Remediation">
        <div />
      </AppShell>
    );
  }

  const [rawFindings, rawMembers] = await Promise.all([
    prisma.finding.findMany({
      where: { organisationId: ctx.organisation.id },
      include: {
        repository: true,
        assignee: { select: { id: true, email: true } },
        comments: {
          include: { author: { select: { email: true } } },
          orderBy: { createdAt: 'desc' },
          take: 10,
        },
        patches: { orderBy: { createdAt: 'desc' }, take: 5 },
      },
      orderBy: [{ lastSeenAt: 'desc' }],
      take: 100,
    }),
    prisma.organisationMember.findMany({
      where: { organisationId: ctx.organisation.id },
      include: { user: { select: { id: true, email: true } } },
    }),
  ]);

  const findings: FindingItem[] = rawFindings.map((f) => ({
    id: f.id,
    projectId: f.projectId,
    repositoryName: f.repository.fullName,
    fingerprint: f.fingerprint,
    scannerName: f.scannerName,
    category: f.category,
    isSecurityFinding: f.isSecurityFinding,
    ruleId: f.ruleId,
    title: f.title,
    description: f.description,
    remediationGuidance: f.remediationGuidance,
    severity: f.severity,
    filePath: f.filePath,
    lineStart: f.lineStart,
    packageName: f.packageName,
    packageVersion: f.packageVersion,
    fixedVersion: f.fixedVersion,
    status: f.status,
    lifecycleState: f.lifecycleState,
    provenance: f.provenance,
    isDemo: f.isDemo,
    assigneeEmail: f.assignee?.email ?? null,
    assigneeId: f.assigneeId,
    dueDateIso: f.dueDate ? f.dueDate.toISOString() : null,
    slaHealth: getSlaHealthStatus(f.dueDate, f.status),
    suppressionReason: f.suppressionReason ?? null,
    suppressionExpiresAtIso: f.suppressionExpiresAt ? f.suppressionExpiresAt.toISOString() : null,
    comments: f.comments.map((c) => ({
      id: c.id,
      authorEmail: c.author.email,
      body: c.body,
      createdAtIso: c.createdAt.toISOString(),
    })),
    patches: f.patches.map((p) => ({
      id: p.id,
      branchName: p.branchName,
      diffText: p.diffText,
      approvalStatus: p.approvalStatus,
      testStatus: p.testStatus,
    })),
  }));

  const members = rawMembers.map((m) => ({
    id: m.user.id,
    email: m.user.email,
    role: m.role,
  }));

  return (
    <AppShell
      ctx={ctx}
      title="Findings & Remediation"
      subtitle="Normalised, secret-redacted findings with lifecycle tracking and human-reviewed patch proposals."
    >
      <FindingsInteractiveClient
        findings={findings}
        members={members}
        canTriage={hasPermission(ctx.role, 'finding:triage')}
        canSuppress={hasPermission(ctx.role, 'exception:approve')}
        canApprovePatch={hasPermission(ctx.role, 'finding:patch_approve')}
      />
    </AppShell>
  );
}
