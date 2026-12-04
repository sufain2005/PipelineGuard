import type { FindingLifecycle, FindingStatus, ScannerName, Severity } from '@pipelineguard/shared';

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

export const SEVERITY_SLA_DAYS: Record<Severity, number> = {
  CRITICAL: 1,
  HIGH: 7,
  MEDIUM: 30,
  LOW: 90,
  INFO: 180,
};

/**
 * Computes deterministic remediation SLA due dates from severity and first-seen timestamp.
 */
export function computeSeveritySlaDueDate(
  severity: Severity,
  firstSeenAt: Date = new Date(),
): Date {
  const days = SEVERITY_SLA_DAYS[severity] ?? 30;
  return new Date(firstSeenAt.getTime() + days * 24 * 60 * 60 * 1000);
}

export type SlaHealthStatus = 'RESOLVED' | 'SUPPRESSED' | 'OVERDUE' | 'DUE_SOON' | 'ON_TRACK' | 'UNSET';

export function getSlaHealthStatus(
  dueDate: Date | null | undefined,
  status: FindingStatus,
  now: Date = new Date(),
): SlaHealthStatus {
  if (status === 'RESOLVED') return 'RESOLVED';
  if (status === 'ACCEPTED_RISK' || status === 'FALSE_POSITIVE') return 'SUPPRESSED';
  if (!dueDate) return 'UNSET';
  const remainingMs = dueDate.getTime() - now.getTime();
  if (remainingMs < 0) return 'OVERDUE';
  if (remainingMs <= 48 * 60 * 60 * 1000) return 'DUE_SOON';
  return 'ON_TRACK';
}

function isActiveStatus(status: FindingStatus): boolean {
  return status === 'OPEN' || status === 'IN_PROGRESS' || status === 'REOPENED';
}

/**
 * Compares incoming fingerprints from a scan against existing repository findings.
 * CRITICAL SAFETY INVARIANT:
 * - Only marks an OPEN/IN_PROGRESS/REOPENED finding as RESOLVED when `scanSucceeded === true`,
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
    } else if (isActiveStatus(existing.status)) {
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
      if (!isActiveStatus(existing.status)) continue;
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
