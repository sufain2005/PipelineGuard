import type { FindingLifecycle, FindingStatus, ScannerName } from '@pipelineguard/shared';

export interface ExistingFindingRecord {
  id: string;
  fingerprint: string;
  scannerName: ScannerName;
  status: FindingStatus;
  lifecycleState: FindingLifecycle;
}

export interface ComparableScanContext {
  scanSucceeded: boolean;
  isComparableScope: boolean;
  scannersSucceeded: ReadonlySet<ScannerName>;
}

export interface LifecyclePlan {
  toCreate: string[];
  toMarkExisting: string[];
  toReopen: string[];
  toResolve: string[];
  skippedResolutionReason?: string;
}

/**
 * Compares incoming fingerprints from a scan against existing repository findings.
 * CRITICAL SAFETY INVARIANT:
 * - Only marks an OPEN/REOPENED finding as RESOLVED when `scanSucceeded === true`,
 *   `isComparableScope === true`, AND the finding's `scannerName` succeeded in this scan.
 * - Partial, failed, or differently-scoped scans MUST NOT silently close findings.
 * - ACCEPTED_RISK and FALSE_POSITIVE decisions are preserved unless explicitly changed by a user.
 */
export function computeFindingLifecycleTransitions(
  existingFindings: ExistingFindingRecord[],
  incomingFingerprints: ReadonlySet<string>,
  context: ComparableScanContext,
): LifecyclePlan {
  const existingByFp = new Map<string, ExistingFindingRecord>();
  for (const f of existingFindings) {
    existingByFp.set(f.fingerprint, f);
  }

  const toCreate: string[] = [];
  const toMarkExisting: string[] = [];
  const toReopen: string[] = [];
  const toResolve: string[] = [];

  for (const fp of incomingFingerprints) {
    const existing = existingByFp.get(fp);
    if (!existing) {
      toCreate.push(fp);
      continue;
    }

    if (existing.status === 'RESOLVED') {
      toReopen.push(existing.id);
    } else if (existing.status === 'OPEN' || existing.status === 'REOPENED') {
      toMarkExisting.push(existing.id);
    }
    // ACCEPTED_RISK and FALSE_POSITIVE preserve human decision
  }

  let skippedResolutionReason: string | undefined;
  if (!context.scanSucceeded) {
    skippedResolutionReason = 'Scan did not succeed cleanly; existing findings were not auto-resolved.';
  } else if (!context.isComparableScope) {
    skippedResolutionReason = 'Scan scope is not comparable to baseline branch; existing findings were not auto-resolved.';
  } else {
    for (const existing of existingFindings) {
      if (existing.status !== 'OPEN' && existing.status !== 'REOPENED') continue;
      if (!context.scannersSucceeded.has(existing.scannerName)) continue;
      if (!incomingFingerprints.has(existing.fingerprint)) {
        toResolve.push(existing.id);
      }
    }
  }

  return {
    toCreate,
    toMarkExisting,
    toReopen,
    toResolve,
    skippedResolutionReason,
  };
}
