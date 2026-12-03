import { describe, expect, it } from 'vitest';
import { checkRateLimit } from '../lib/rate-limit.js';
import { buildReviewablePatchSuggestion, verifyHmacSha256Signature, signHmacSha256 } from '@pipelineguard/security';

describe('Web Security Helpers', () => {
  it('enforces sliding window rate limits per key', () => {
    const key = `test-rl-${Date.now()}`;
    expect(checkRateLimit(key, 2, 60_000).allowed).toBe(true);
    expect(checkRateLimit(key, 2, 60_000).allowed).toBe(true);
    const blocked = checkRateLimit(key, 2, 60_000);
    expect(blocked.allowed).toBe(false);
    expect(blocked.remaining).toBe(0);
  });

  it('validates webhook and CI ingestion signatures and rejects tampered payloads', () => {
    const payload = JSON.stringify({ repositoryFullName: 'busyaavaga/backend-api', commitSha: 'a'.repeat(40) });
    const sig = signHmacSha256(payload, 'ci-secret-123');
    expect(verifyHmacSha256Signature(payload, sig, 'ci-secret-123')).toBe(true);
    expect(verifyHmacSha256Signature(payload.replace('a'.repeat(40), 'b'.repeat(40)), sig, 'ci-secret-123')).toBe(false);
  });

  it('generates reviewable dependency patch suggestions without auto-applying', () => {
    const patch = buildReviewablePatchSuggestion('finding_123', {
      category: 'DEPENDENCY_VULN',
      filePath: 'package-lock.json',
      packageName: 'ws',
      packageVersion: '8.16.0',
      fixedVersion: '8.17.1',
      ruleId: 'CVE-2024-DEMO',
    });
    expect(patch.branchName).toBe('pipelineguard/fix-finding_123');
    expect(patch.diffText).toContain('+"ws": "^8.17.1"'.replace('+"', '+    "'));
    expect(patch.safetyNotice).toContain('human review');
  });
});
