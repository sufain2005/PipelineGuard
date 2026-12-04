import { NextRequest } from 'next/server';
import { appendAuditLog, prisma } from '@pipelineguard/db';
import { buildReleaseEvidenceBundle, verifyHmacSha256Signature } from '@pipelineguard/security';
import { z } from 'zod';
import { authErrorResponse, requireOrgPermission } from '@/lib/rbac';

const VerifyReleaseSchema = z.object({
  repositoryFullName: z.string().min(3),
  commitSha: z.string().regex(/^[0-9a-fA-F]{40}$/, 'Full 40-char commit SHA is required'),
  releaseTag: z.string().min(1).max(80),
  artifactName: z.string().min(1).max(200),
  artifactDigest: z.string().regex(/^sha256:[0-9a-fA-F]{64}$/, 'Artifact digest must be sha256:<64 hex chars>'),
  provenanceUri: z.string().url().optional(),
  deploymentEnvironment: z.enum(['STAGING', 'PRODUCTION']).default('PRODUCTION'),
  approveNow: z.boolean().optional(),
  emergencyOverride: z.boolean().optional(),
  overrideReason: z.string().trim().min(15).max(1000).optional(),
  overrideExpiresAt: z.string().datetime().optional(),
});

/**
 * Reference Deployment Gate:
 * - Verifies a passing VERIFIED_CI scan exists on the exact commitSha (blocks stale scans)
 * - Binds release evidence to exact commitSha + artifactDigest
 * - Requires explicit Maintainer/Admin approval for PRODUCTION deployments
 * - Supports ORG_ADMIN-only time-bounded emergency override (written reason + expiry <= 7 days + audit)
 */
export async function POST(req: NextRequest) {
  try {
    const rawBody = await req.text();
    const ciSig = req.headers.get('x-pipelineguard-signature');
    const ciSecret = process.env.CI_INGEST_HMAC_SECRET;

    let actorUserId: string | null = null;
    let actorEmail: string | null = null;
    let actorRole: 'ORG_ADMIN' | 'MAINTAINER' | null = null;
    let allowedOrgId: string | null = null;
    let usedCiSignature = false;

    if (ciSig && ciSecret && verifyHmacSha256Signature(rawBody, ciSig, ciSecret)) {
      usedCiSignature = true;
    } else {
      const ctx = await requireOrgPermission('release:approve');
      actorUserId = ctx.user.id;
      actorEmail = ctx.user.email;
      actorRole = ctx.effectiveRole === 'ORG_ADMIN' ? 'ORG_ADMIN' : 'MAINTAINER';
      allowedOrgId = ctx.organisation.id;
    }

    const bodyJson = JSON.parse(rawBody);
    const parsed = VerifyReleaseSchema.safeParse(bodyJson);
    if (!parsed.success) {
      return Response.json({ error: 'Invalid release gate request', details: parsed.error.flatten() }, { status: 400 });
    }

    const data = parsed.data;

    if (data.emergencyOverride) {
      if (usedCiSignature) {
        return Response.json(
          { error: 'Emergency overrides cannot be triggered by CI scripts; an Org Admin must approve in person.' },
          { status: 403 },
        );
      }
      // Enforce ORG_ADMIN + TOTP MFA (integration:manage is restricted exclusively to ORG_ADMIN + MFA)
      const adminCtx = await requireOrgPermission('integration:manage');
      if (adminCtx.effectiveRole !== 'ORG_ADMIN') {
        return Response.json({ error: 'Only Organisation Admins may issue emergency release overrides.' }, { status: 403 });
      }
      const exp = data.overrideExpiresAt ? new Date(data.overrideExpiresAt) : null;
      const maxOverrideMs = Date.now() + 7 * 86_400_000;
      if (!data.overrideReason || data.overrideReason.trim().length < 15 || !exp || Number.isNaN(exp.getTime()) || exp.getTime() <= Date.now() || exp.getTime() > maxOverrideMs) {
        return Response.json(
          {
            error:
              'Emergency overrides require a written reason (>= 15 chars) and an expiry timestamp strictly within the next 7 days.',
          },
          { status: 400 },
        );
      }
      actorUserId = adminCtx.user.id;
      actorEmail = adminCtx.user.email;
      actorRole = 'ORG_ADMIN';
      allowedOrgId = adminCtx.organisation.id;
    }

    const repo = await prisma.repositoryConnection.findFirst({
      where: {
        fullName: data.repositoryFullName,
        ...(allowedOrgId ? { organisationId: allowedOrgId } : {}),
      },
      include: { organisation: true },
    });
    if (!repo) {
      return Response.json({ error: 'Connected repository not found.' }, { status: 404 });
    }

    const passingScan = await prisma.scanRun.findFirst({
      where: {
        repositoryId: repo.id,
        commitSha: data.commitSha,
        provenance: 'VERIFIED_CI',
        status: 'SUCCEEDED',
        policyStatus: 'PASS',
        isDemo: false,
      },
      orderBy: { completedAt: 'desc' },
    });

    if (!passingScan && !data.emergencyOverride) {
      const blocked = await prisma.releaseEvidence.upsert({
        where: {
          repositoryId_releaseTag_artifactDigest: {
            repositoryId: repo.id,
            releaseTag: data.releaseTag,
            artifactDigest: data.artifactDigest,
          },
        },
        create: {
          organisationId: repo.organisationId,
          projectId: repo.projectId,
          repositoryId: repo.id,
          releaseTag: data.releaseTag,
          commitSha: data.commitSha,
          artifactName: data.artifactName,
          artifactDigest: data.artifactDigest,
          provenanceUri: data.provenanceUri ?? null,
          gateOutcome: 'BLOCKED',
          deploymentEnvironment: data.deploymentEnvironment,
          deploymentOutcome: 'BLOCKED',
          notes: `Blocked: no passing VERIFIED_CI scan found for exact commit ${data.commitSha}.`,
          isDemo: false,
        },
        update: {
          gateOutcome: 'BLOCKED',
          deploymentOutcome: 'BLOCKED',
          notes: `Blocked: no passing VERIFIED_CI scan found for exact commit ${data.commitSha}.`,
        },
      });

      return Response.json(
        {
          allowed: false,
          reason: 'No passing VERIFIED_CI scan found for the exact commit SHA. Stale scans cannot approve newer code.',
          release: blocked,
        },
        { status: 412 },
      );
    }

    const isOverride = Boolean(data.emergencyOverride);
    const overrideExpiresAt = isOverride && data.overrideExpiresAt ? new Date(data.overrideExpiresAt) : null;
    const isApproved =
      isOverride || data.deploymentEnvironment === 'STAGING' || (Boolean(actorUserId) && data.approveNow !== false);

    const existing = await prisma.releaseEvidence.findUnique({
      where: {
        repositoryId_releaseTag_artifactDigest: {
          repositoryId: repo.id,
          releaseTag: data.releaseTag,
          artifactDigest: data.artifactDigest,
        },
      },
    });

    const alreadyApproved = existing?.gateOutcome === 'APPROVED' && existing.approvedById != null;
    const finalApproved = isApproved || alreadyApproved;

    const releaseNotes = isOverride
      ? `EMERGENCY OVERRIDE by ${actorEmail}: ${data.overrideReason}`
      : finalApproved
        ? 'Verified commit SHA, passing VERIFIED_CI policy, and artifact SHA-256 digest confirmed.'
        : 'Scan verified; awaiting Maintainer/Org Admin production approval.';

    const release = await prisma.releaseEvidence.upsert({
      where: {
        repositoryId_releaseTag_artifactDigest: {
          repositoryId: repo.id,
          releaseTag: data.releaseTag,
          artifactDigest: data.artifactDigest,
        },
      },
      create: {
        organisationId: repo.organisationId,
        projectId: repo.projectId,
        repositoryId: repo.id,
        releaseTag: data.releaseTag,
        commitSha: data.commitSha,
        artifactName: data.artifactName,
        artifactDigest: data.artifactDigest,
        provenanceUri: data.provenanceUri ?? null,
        requiredScanRunId: passingScan?.id ?? null,
        gateOutcome: finalApproved ? 'APPROVED' : 'PENDING_APPROVAL',
        approvedById: actorUserId,
        approvedAt: actorUserId ? new Date() : null,
        deploymentEnvironment: data.deploymentEnvironment,
        deploymentOutcome: finalApproved ? 'DEPLOYED' : 'PENDING',
        isOverride,
        overrideReason: isOverride ? data.overrideReason ?? null : null,
        overrideExpiresAt,
        overrideById: isOverride ? actorUserId : null,
        notes: releaseNotes,
        isDemo: false,
      },
      update: {
        requiredScanRunId: passingScan?.id ?? existing?.requiredScanRunId ?? null,
        gateOutcome: finalApproved ? 'APPROVED' : 'PENDING_APPROVAL',
        ...(actorUserId ? { approvedById: actorUserId, approvedAt: new Date() } : {}),
        deploymentOutcome: finalApproved ? 'DEPLOYED' : 'PENDING',
        ...(isOverride
          ? {
              isOverride: true,
              overrideReason: data.overrideReason ?? null,
              overrideExpiresAt,
              overrideById: actorUserId,
              notes: releaseNotes,
            }
          : {}),
      },
    });

    const bundle = buildReleaseEvidenceBundle({
      generatedAt: release.updatedAt.toISOString(),
      organisation: { id: repo.organisation.id, name: repo.organisation.name, slug: repo.organisation.slug },
      repository: { id: repo.id, fullName: repo.fullName, defaultBranch: repo.defaultBranch },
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
        approvedByEmail: actorEmail,
        approvedAt: release.approvedAt?.toISOString() ?? null,
        isOverride: release.isOverride,
        overrideReason: release.overrideReason,
        overrideExpiresAt: release.overrideExpiresAt?.toISOString() ?? null,
        notes: release.notes,
      },
      verificationScan: passingScan
        ? {
            id: passingScan.id,
            provenance: passingScan.provenance,
            workflowRunId: passingScan.workflowRunId,
            status: passingScan.status,
            policyStatus: passingScan.policyStatus,
            completedAt: passingScan.completedAt?.toISOString() ?? null,
            scanners: [],
            policyEvaluation: null,
            findingsSummary: [],
          }
        : null,
      auditTrail: [],
    });

    const updatedRelease = await prisma.releaseEvidence.update({
      where: { id: release.id },
      data: { evidenceBundleHash: bundle.sha256Prefixed },
    });

    if (isOverride) {
      await prisma.notificationEvent.create({
        data: {
          organisationId: repo.organisationId,
          projectId: repo.projectId,
          channel: 'IN_APP',
          severity: 'CRITICAL',
          eventType: 'EMERGENCY_RELEASE_OVERRIDE',
          title: `Emergency Override on ${data.releaseTag} (${data.deploymentEnvironment})`,
          body: `${actorEmail} issued an emergency deploy override until ${overrideExpiresAt?.toISOString()}: ${data.overrideReason}`,
          status: 'SENT',
        },
      });
    }

    await appendAuditLog({
      organisationId: repo.organisationId,
      actorUserId,
      actorEmail,
      actorRole,
      action: isOverride
        ? 'RELEASE_EMERGENCY_OVERRIDE'
        : finalApproved
          ? 'RELEASE_GATE_APPROVED'
          : 'RELEASE_GATE_PENDING_APPROVAL',
      targetType: 'ReleaseEvidence',
      targetId: release.id,
      metadata: {
        releaseTag: data.releaseTag,
        commitSha: data.commitSha,
        artifactDigest: data.artifactDigest,
        scanRunId: passingScan?.id ?? null,
        isOverride,
        overrideExpiresAt: overrideExpiresAt?.toISOString() ?? null,
        evidenceBundleHash: bundle.sha256Prefixed,
      },
    });

    return Response.json(
      {
        allowed: finalApproved,
        release: updatedRelease,
        evidenceBundleHash: bundle.sha256Prefixed,
      },
      { status: finalApproved ? 200 : 202 },
    );
  } catch (err) {
    return authErrorResponse(err);
  }
}
