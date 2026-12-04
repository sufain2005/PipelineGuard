import { NextRequest } from 'next/server';
import { appendAuditLog, prisma } from '@pipelineguard/db';
import { evaluatePolicy, parsePolicyYaml } from '@pipelineguard/security';
import { z } from 'zod';
import { authErrorResponse, requireOrgPermission } from '@/lib/rbac';

const DryRunSchema = z.object({
  projectId: z.string().nullable().optional(),
  yamlContent: z.string().min(10).max(20_000),
});

/**
 * Policy Dry-Run Endpoint:
 * Simulates a proposed Policy YAML against up to the last 15 scans in memory without
 * activating the policy, mutating ScanRun outcomes, or expiring exceptions.
 */
export async function POST(req: NextRequest) {
  try {
    const body = await req.json();
    const parsed = DryRunSchema.safeParse(body);
    if (!parsed.success) {
      return Response.json({ error: 'Invalid dry-run payload', details: parsed.error.flatten() }, { status: 400 });
    }

    const ctx = await requireOrgPermission('policy:edit', {
      projectId: parsed.data.projectId ?? undefined,
    });

    let config;
    try {
      config = parsePolicyYaml(parsed.data.yamlContent);
    } catch (err) {
      return Response.json(
        { error: err instanceof Error ? err.message : 'Invalid policy YAML syntax or schema' },
        { status: 400 },
      );
    }

    const recentScans = await prisma.scanRun.findMany({
      where: {
        organisationId: ctx.organisation.id,
        ...(parsed.data.projectId ? { projectId: parsed.data.projectId } : {}),
      },
      include: {
        repository: { select: { fullName: true } },
        executions: true,
        occurrences: { include: { finding: true } },
      },
      orderBy: { createdAt: 'desc' },
      take: 15,
    });

    const projectIds = Array.from(new Set(recentScans.map((s) => s.projectId)));
    const [baselines, exceptions] = await Promise.all([
      prisma.approvedBaseline.findMany({
        where: { organisationId: ctx.organisation.id, projectId: { in: projectIds }, isActive: true },
        orderBy: { createdAt: 'desc' },
      }),
      prisma.securityException.findMany({
        where: { organisationId: ctx.organisation.id, projectId: { in: projectIds }, status: 'APPROVED' },
      }),
    ]);

    const comparisons = recentScans.map((scan) => {
      const baseline = baselines.find((b) => b.projectId === scan.projectId);
      const baselineSet = new Set<string>(
        Array.isArray(baseline?.fingerprintsJson) ? (baseline.fingerprintsJson as string[]) : [],
      );
      const projExceptions = exceptions
        .filter((e) => e.projectId === scan.projectId)
        .map((e) => ({
          id: e.id,
          findingId: e.findingId,
          ruleId: e.ruleId,
          scope: e.scope,
          scopeValue: e.scopeValue,
          status: e.status,
          expiresAt: e.expiresAt,
        }));

      const uniqueFindings = Array.from(new Map(scan.occurrences.map((o) => [o.finding.id, o.finding])).values());
      const sim = evaluatePolicy({
        policy: config,
        provenance: scan.provenance,
        scanStatus: scan.status,
        executions: scan.executions.map((e) => ({
          scannerName: e.scannerName,
          status: e.status === 'INCOMPLETE' ? 'INCOMPLETE' : e.status,
        })),
        findings: uniqueFindings.map((f) => ({
          id: f.id,
          fingerprint: f.fingerprint,
          scannerName: f.scannerName,
          category: f.category,
          isSecurityFinding: f.isSecurityFinding,
          ruleId: f.ruleId,
          severity: f.severity,
          status: f.status,
          lifecycleState: f.lifecycleState,
          filePath: f.filePath,
          fixAvailable: f.fixAvailable,
          firstSeenAt: f.firstSeenAt,
        })),
        baselineFingerprints: baselineSet,
        exceptions: projExceptions,
      });

      return {
        scanRunId: scan.id,
        repository: scan.repository.fullName,
        commitSha: scan.commitSha.slice(0, 8),
        provenance: scan.provenance,
        isDemo: scan.isDemo,
        currentOutcome: scan.policyStatus,
        proposedOutcome: sim.outcome,
        changed: scan.policyStatus !== sim.outcome,
        summary: sim.summary,
        failedRules: sim.ruleResults.filter((r) => r.outcome !== 'PASS').map((r) => r.rule),
      };
    });

    const regressions = comparisons.filter((c) => c.currentOutcome === 'PASS' && c.proposedOutcome !== 'PASS').length;
    const improvements = comparisons.filter((c) => c.currentOutcome !== 'PASS' && c.proposedOutcome === 'PASS').length;

    await appendAuditLog({
      organisationId: ctx.organisation.id,
      actorUserId: ctx.user.id,
      actorEmail: ctx.user.email,
      actorRole: ctx.effectiveRole,
      action: 'POLICY_DRY_RUN_EXECUTED',
      targetType: 'PolicyVersion',
      targetId: parsed.data.projectId ?? ctx.organisation.id,
      metadata: {
        policyName: config.name,
        evaluatedCount: comparisons.length,
        regressions,
        improvements,
      },
    });

    return Response.json({
      dryRun: true,
      policyName: config.name,
      evaluatedCount: comparisons.length,
      regressions,
      improvements,
      comparisons,
    });
  } catch (err) {
    return authErrorResponse(err);
  }
}
