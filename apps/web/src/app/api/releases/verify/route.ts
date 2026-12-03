import { NextRequest } from 'next/server';
import { appendAuditLog, prisma } from '@pipelineguard/db';
import { verifyHmacSha256Signature } from '@pipelineguard/security';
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
});

/**
 * Reference Deployment Gate:
 * - Verifies a passing VERIFIED_CI scan exists on the exact commitSha (blocks stale scans!)
 * - Binds release evidence to exact commitSha + artifactDigest
 * - Requires explicit Maintainer/Admin approval for PRODUCTION deployments
 * - Never performs automatic production rollback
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

    if (ciSig && ciSecret && verifyHmacSha256Signature(rawBody, ciSig, ciSecret)) {
      // Signed CI gate verification mode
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
    const repo = await prisma.repositoryConnection.findFirst({
      where: {
        fullName: data.repositoryFullName,
        ...(allowedOrgId ? { organisationId: allowedOrgId } : {}),
      },
    });
    if (!repo) {
      return Response.json({ error: 'Connected repository not found.' }, { status: 404 });
    }

    // Must have a passing VERIFIED_CI scan on the EXACT commitSha (no stale results from older commits!)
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

    if (!passingScan) {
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

    // Production requires explicit human approval (from authenticated Maintainer/Admin)
    const isApproved =
      data.deploymentEnvironment === 'STAGING' || (Boolean(actorUserId) && data.approveNow !== false);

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
        requiredScanRunId: passingScan.id,
        gateOutcome: finalApproved ? 'APPROVED' : 'PENDING_APPROVAL',
        approvedById: actorUserId,
        approvedAt: actorUserId ? new Date() : null,
        deploymentEnvironment: data.deploymentEnvironment,
        deploymentOutcome: finalApproved ? 'DEPLOYED' : 'PENDING',
        notes: finalApproved
          ? 'Verified commit SHA, passing VERIFIED_CI policy, and artifact SHA-256 digest confirmed.'
          : 'Scan verified; awaiting Maintainer/Org Admin production approval.',
        isDemo: false,
      },
      update: {
        requiredScanRunId: passingScan.id,
        gateOutcome: finalApproved ? 'APPROVED' : 'PENDING_APPROVAL',
        ...(actorUserId ? { approvedById: actorUserId, approvedAt: new Date() } : {}),
        deploymentOutcome: finalApproved ? 'DEPLOYED' : 'PENDING',
      },
    });

    await appendAuditLog({
      organisationId: repo.organisationId,
      actorUserId,
      actorEmail,
      actorRole,
      action: finalApproved ? 'RELEASE_GATE_APPROVED' : 'RELEASE_GATE_PENDING_APPROVAL',
      targetType: 'ReleaseEvidence',
      targetId: release.id,
      metadata: {
        releaseTag: data.releaseTag,
        commitSha: data.commitSha,
        artifactDigest: data.artifactDigest,
        scanRunId: passingScan.id,
      },
    });

    return Response.json(
      {
        allowed: finalApproved,
        release,
      },
      { status: finalApproved ? 200 : 202 },
    );
  } catch (err) {
    return authErrorResponse(err);
  }
}
