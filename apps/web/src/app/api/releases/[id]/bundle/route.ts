import { NextRequest } from 'next/server';
import { appendAuditLog, prisma } from '@pipelineguard/db';
import { buildReleaseEvidenceBundle } from '@pipelineguard/security';
import { authErrorResponse, requireOrgPermission } from '@/lib/rbac';

export async function GET(
  _req: NextRequest,
  context: { params: Promise<{ id: string }> },
) {
  try {
    const ctx = await requireOrgPermission('dashboard:view');
    const { id } = await context.params;

    const release = await prisma.releaseEvidence.findFirst({
      where: { id, organisationId: ctx.organisation.id },
      include: {
        organisation: { select: { id: true, name: true, slug: true } },
        repository: { select: { id: true, fullName: true, defaultBranch: true } },
        approvedBy: { select: { email: true } },
        requiredScanRun: {
          include: {
            executions: { orderBy: { startedAt: 'asc' } },
            policyEvaluations: {
              include: { policyVersion: true },
              orderBy: { evaluatedAt: 'desc' },
              take: 1,
            },
            occurrences: {
              include: {
                finding: {
                  select: { id: true, severity: true, category: true, status: true, title: true, filePath: true },
                },
              },
              take: 100,
            },
          },
        },
      },
    });

    if (!release) {
      return Response.json({ error: 'Release evidence not found in active organisation.' }, { status: 404 });
    }

    const auditTrail = await prisma.auditLog.findMany({
      where: {
        organisationId: ctx.organisation.id,
        targetId: { in: [release.id, ...(release.requiredScanRunId ? [release.requiredScanRunId] : [])] },
      },
      orderBy: { createdAt: 'desc' },
      take: 25,
    });

    const scan = release.requiredScanRun;
    const latestEval = scan?.policyEvaluations[0] ?? null;
    const uniqueFindings = scan
      ? Array.from(new Map(scan.occurrences.map((o) => [o.finding.id, o.finding])).values())
      : [];

    const built = buildReleaseEvidenceBundle({
      generatedAt: new Date().toISOString(),
      organisation: release.organisation,
      repository: release.repository,
      release: {
        id: release.id,
        releaseTag: release.releaseTag,
        commitSha: release.commitSha,
        artifactName: release.artifactName,
        artifactDigest: release.artifactDigest,
        provenanceUri: release.provenanceUri,
        deploymentEnvironment: release.deploymentEnvironment,
        gateOutcome: release.gateOutcome,
        deploymentOutcome: release.deploymentOutcome,
        approvedByEmail: release.approvedBy?.email ?? null,
        approvedAt: release.approvedAt?.toISOString() ?? null,
        isOverride: release.isOverride,
        overrideReason: release.overrideReason,
        overrideExpiresAt: release.overrideExpiresAt?.toISOString() ?? null,
        notes: release.notes,
      },
      verificationScan: scan
        ? {
            id: scan.id,
            provenance: scan.provenance,
            workflowRunId: scan.workflowRunId,
            status: scan.status,
            policyStatus: scan.policyStatus,
            completedAt: scan.completedAt?.toISOString() ?? null,
            scanners: scan.executions.map((e) => ({
              scannerName: e.scannerName,
              scannerVersion: e.scannerVersion,
              status: e.status,
              findingCount: e.findingCount,
            })),
            policyEvaluation: latestEval
              ? {
                  policyName: latestEval.policyVersion.name,
                  policyVersion: latestEval.policyVersion.version,
                  outcome: latestEval.outcome,
                  summary: latestEval.summary,
                  inputs: latestEval.inputsJson,
                  ruleResults: latestEval.ruleResultsJson,
                  evaluatedAt: latestEval.evaluatedAt.toISOString(),
                }
              : null,
            findingsSummary: uniqueFindings.map((f) => ({
              id: f.id,
              severity: f.severity,
              category: f.category,
              status: f.status,
              title: f.title,
              filePath: f.filePath,
            })),
          }
        : null,
      auditTrail: auditTrail.map((a) => ({
        action: a.action,
        actorEmail: a.actorEmail,
        actorRole: a.actorRole,
        createdAt: a.createdAt.toISOString(),
        entryHash: a.entryHash,
      })),
    });

    await prisma.releaseEvidence.update({
      where: { id: release.id },
      data: { evidenceBundleHash: built.sha256Prefixed },
    });

    await appendAuditLog({
      organisationId: ctx.organisation.id,
      actorUserId: ctx.user.id,
      actorEmail: ctx.user.email,
      actorRole: ctx.effectiveRole,
      action: 'RELEASE_EVIDENCE_BUNDLE_EXPORTED',
      targetType: 'ReleaseEvidence',
      targetId: release.id,
      metadata: {
        releaseTag: release.releaseTag,
        evidenceBundleHash: built.sha256Prefixed,
      },
    });

    const safeTag = release.releaseTag.replace(/[^a-zA-Z0-9_.-]/g, '_');
    return new Response(built.serializedJson, {
      status: 200,
      headers: {
        'content-type': 'application/json; charset=utf-8',
        'content-disposition': `attachment; filename="release-evidence-${safeTag}.json"`,
        'x-pipelineguard-bundle-sha256': built.sha256Prefixed,
      },
    });
  } catch (err) {
    return authErrorResponse(err);
  }
}
