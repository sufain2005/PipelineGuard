import { createHash } from 'node:crypto';
import { redactUnknown } from '@pipelineguard/shared';

export interface ReleaseEvidenceBundleInput {
  generatedAt: string;
  organisation: { id: string; name: string; slug: string };
  repository: { id: string; fullName: string; defaultBranch: string };
  release: {
    id: string;
    releaseTag: string;
    commitSha: string;
    artifactName: string;
    artifactDigest: string;
    provenanceUri: string | null;
    deploymentEnvironment: string;
    gateOutcome: string;
    deploymentOutcome: string;
    approvedByEmail: string | null;
    approvedAt: string | null;
    isOverride: boolean;
    overrideReason: string | null;
    overrideExpiresAt: string | null;
    notes: string | null;
  };
  verificationScan: {
    id: string;
    provenance: string;
    workflowRunId: string | null;
    status: string;
    policyStatus: string;
    completedAt: string | null;
    scanners: Array<{
      scannerName: string;
      scannerVersion: string;
      status: string;
      findingCount: number;
    }>;
    policyEvaluation: {
      policyName: string;
      policyVersion: number;
      outcome: string;
      summary: string;
      inputs: unknown;
      ruleResults: unknown;
      evaluatedAt: string;
    } | null;
    findingsSummary: Array<{
      id: string;
      severity: string;
      category: string;
      status: string;
      title: string;
      filePath: string | null;
    }>;
  } | null;
  auditTrail: Array<{
    action: string;
    actorEmail: string | null;
    actorRole: string | null;
    createdAt: string;
    entryHash: string;
  }>;
}

export interface BuiltReleaseEvidenceBundle {
  bundle: Record<string, unknown>;
  serializedJson: string;
  sha256Hex: string;
  sha256Prefixed: string;
}

/**
 * Produces a downloadable JSON release evidence bundle with a canonical SHA-256 digest.
 * Redacts all structured payload metadata defensively so secrets never leak into evidence exports.
 */
export function buildReleaseEvidenceBundle(
  input: ReleaseEvidenceBundleInput,
): BuiltReleaseEvidenceBundle {
  const safePayload = redactUnknown({
    schemaVersion: 'pipelineguard.release-evidence.v1',
    generatedAt: input.generatedAt,
    organisation: input.organisation,
    repository: input.repository,
    release: input.release,
    verificationScan: input.verificationScan,
    auditTrail: input.auditTrail,
  }) as Record<string, unknown>;

  const serializedJson = JSON.stringify(safePayload, null, 2);
  const sha256Hex = createHash('sha256').update(serializedJson, 'utf8').digest('hex');

  return {
    bundle: safePayload,
    serializedJson,
    sha256Hex,
    sha256Prefixed: `sha256:${sha256Hex}`,
  };
}
