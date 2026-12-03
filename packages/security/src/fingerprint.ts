import { createHash } from 'node:crypto';
import type { ScannerName } from '@pipelineguard/shared';

export interface FingerprintInput {
  repositoryKey: string;
  scannerName: ScannerName;
  ruleId: string;
  filePath?: string | null;
  packageName?: string | null;
  lineStart?: number | null;
  extraQualifier?: string | null;
}

export function normalizeRepoPath(rawPath?: string | null): string {
  if (!rawPath) return '';
  return rawPath
    .replace(/\\/g, '/')
    .replace(/^\.\//, '')
    .replace(/^file:\/\//, '')
    .trim();
}

/**
 * Generates a deterministic fingerprint for deduplicating and comparing findings across scans.
 * Uses a 5-line bucket for file findings so minor unrelated edits above a line don't churn identity,
 * while package findings key on package + rule.
 */
export function computeFindingFingerprint(input: FingerprintInput): string {
  const normPath = normalizeRepoPath(input.filePath);
  const lineBucket =
    typeof input.lineStart === 'number' && input.lineStart > 0
      ? Math.floor((input.lineStart - 1) / 5) * 5 + 1
      : 0;

  const parts = [
    input.repositoryKey.toLowerCase(),
    input.scannerName,
    input.ruleId.trim(),
    normPath,
    (input.packageName ?? '').trim().toLowerCase(),
    String(lineBucket),
    (input.extraQualifier ?? '').trim(),
  ];

  return createHash('sha256').update(parts.join('|')).digest('hex').slice(0, 32);
}
