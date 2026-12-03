import { describe, expect, it } from 'vitest';
import {
  computeFindingLifecycleTransitions,
  decryptSecret,
  encryptSecret,
  evaluatePolicy,
  parseCycloneDxSbom,
  parseDartAnalyzeJson,
  parseGitleaksJson,
  parsePolicyYaml,
  parseSarifReport,
  parseTrivyJson,
  ReportValidationError,
  signHmacSha256,
  validateJsonReportStructure,
  verifyHmacSha256Signature,
} from '../index.js';

describe('Crypto & Webhook Signatures', () => {
  it('encrypts and decrypts integration secrets with AES-256-GCM and supports key rotation', () => {
    const env = {
      ACTIVE_ENCRYPTION_KEY_VERSION: 'v1',
      ENCRYPTION_KEY_V1: '0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef',
      ENCRYPTION_KEY_V2: 'fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210',
    };
    const encV1 = encryptSecret('ghp_webhook_secret_value', env);
    expect(encV1.keyVersion).toBe('v1');
    expect(decryptSecret(encV1, env)).toBe('ghp_webhook_secret_value');

    const rotatedEnv = { ...env, ACTIVE_ENCRYPTION_KEY_VERSION: 'v2' };
    expect(decryptSecret(encV1, rotatedEnv)).toBe('ghp_webhook_secret_value');
    const encV2 = encryptSecret('ghp_webhook_secret_value', rotatedEnv);
    expect(encV2.keyVersion).toBe('v2');
    expect(decryptSecret(encV2, rotatedEnv)).toBe('ghp_webhook_secret_value');
  });

  it('verifies HMAC-SHA256 webhook signatures in constant time', () => {
    const body = '{"action":"opened","number":42}';
    const secret = 'super-webhook-secret';
    const sig = signHmacSha256(body, secret);
    expect(verifyHmacSha256Signature(body, sig, secret)).toBe(true);
    expect(verifyHmacSha256Signature(body + ' ', sig, secret)).toBe(false);
    expect(verifyHmacSha256Signature(body, 'sha256=invalid', secret)).toBe(false);
  });
});

describe('Report Validator', () => {
  it('rejects malformed, oversized, and deeply nested JSON reports', () => {
    expect(() => validateJsonReportStructure('not-json')).toThrow(ReportValidationError);
    expect(() => validateJsonReportStructure('123')).toThrow(ReportValidationError);
    expect(() => validateJsonReportStructure('{"a":1}', { maxBytes: 3 })).toThrow(ReportValidationError);

    let nested: Record<string, unknown> = { leaf: 1 };
    for (let i = 0; i < 40; i++) nested = { child: nested };
    expect(() => validateJsonReportStructure(JSON.stringify(nested), { maxDepth: 32 })).toThrow(
      ReportValidationError,
    );
  });
});

describe('Scanner Normalisers & Redaction', () => {
  it('redacts raw secrets from Gitleaks reports before persistence', () => {
    const report = [
      {
        RuleID: 'github-pat',
        Description: 'GitHub Personal Access Token',
        File: './src/config.ts',
        StartLine: 14,
        EndLine: 14,
        Match: 'const token = "ghp_1234567890abcdef1234567890abcdef1234"',
        Secret: 'ghp_1234567890abcdef1234567890abcdef1234',
      },
    ];
    const parsed = parseGitleaksJson(report, 'org/repo');
    expect(parsed.findings).toHaveLength(1);
    const f = parsed.findings[0]!;
    expect(f.category).toBe('SECRET');
    expect(f.severity).toBe('CRITICAL');
    expect(JSON.stringify(f)).not.toContain('1234567890abcdef1234567890abcdef1234');
  });

  it('parses Semgrep SARIF, Trivy JSON, CycloneDX SBOM, and Dart Analyze with lint vs security distinction', () => {
    const sarif = parseSarifReport(
      {
        runs: [
          {
            tool: { driver: { name: 'Semgrep', semanticVersion: '1.109.0', rules: [] } },
            results: [
              {
                ruleId: 'javascript.express.security.audit.xss.direct-response-write',
                level: 'error',
                message: { text: 'Possible XSS in response write' },
                locations: [
                  {
                    physicalLocation: {
                      artifactLocation: { uri: 'src/routes/trips.ts' },
                      region: { startLine: 27 },
                    },
                  },
                ],
              },
            ],
          },
        ],
      },
      'busyaavaga/backend',
    );
    expect(sarif.findings[0]?.scannerName).toBe('SEMGREP');
    expect(sarif.findings[0]?.isSecurityFinding).toBe(true);

    const trivy = parseTrivyJson(
      {
        SchemaVersion: 2,
        Results: [
          {
            Target: 'package-lock.json',
            Type: 'npm',
            Vulnerabilities: [
              {
                VulnerabilityID: 'CVE-2024-99999',
                PkgName: 'lodash',
                InstalledVersion: '4.17.20',
                FixedVersion: '4.17.21',
                Severity: 'HIGH',
                Title: 'Prototype Pollution',
              },
            ],
          },
        ],
      },
      'busyaavaga/backend',
    );
    expect(trivy.findings[0]?.fixAvailable).toBe(true);
    expect(trivy.findings[0]?.fixedVersion).toBe('4.17.21');

    const sbom = parseCycloneDxSbom(
      {
        bomFormat: 'CycloneDX',
        specVersion: '1.5',
        components: [
          { name: 'express', version: '4.21.0', purl: 'pkg:npm/express@4.21.0', licenses: [{ license: { id: 'MIT' } }] },
          { name: 'copyleft-lib', version: '1.0.0', purl: 'pkg:npm/copyleft-lib@1.0.0', licenses: [{ license: { id: 'GPL-3.0' } }] },
        ],
      },
      'busyaavaga/backend',
    );
    expect(sbom.sbom?.licenseItems.find((i) => i.packageName === 'copyleft-lib')?.flaggedForReview).toBe(true);
    expect(sbom.sbom?.disclaimer).toContain('NOT legal advice');

    const dart = parseDartAnalyzeJson(
      {
        diagnostics: [
          {
            code: 'unused_import',
            severity: 'WARNING',
            problemMessage: 'Unused import',
            location: { file: 'lib/main.dart', range: { start: { line: 3 } } },
          },
          {
            code: 'unsafe_html',
            severity: 'ERROR',
            problemMessage: 'Avoid unsafe HTML APIs',
            location: { file: 'lib/web_view.dart', range: { start: { line: 19 } } },
          },
        ],
      },
      'busyaavaga/passenger-app',
    );
    expect(dart.findings[0]?.category).toBe('LINT_ANALYSIS');
    expect(dart.findings[0]?.isSecurityFinding).toBe(false);
    expect(dart.findings[1]?.isSecurityFinding).toBe(true);
    expect(dart.unsupportedNote).toContain('Android');
  });
});

describe('Comparable Scan Lifecycle & Policy Engine', () => {
  it('never resolves findings on failed or partial scans', () => {
    const planPartial = computeFindingLifecycleTransitions(
      [{ id: 'f1', fingerprint: 'fp-1', scannerName: 'TRIVY', status: 'OPEN', lifecycleState: 'NEW' }],
      new Set(),
      { scanSucceeded: false, isComparableScope: true, scannersSucceeded: new Set(['TRIVY']) },
    );
    expect(planPartial.toResolve).toHaveLength(0);

    const planComparable = computeFindingLifecycleTransitions(
      [{ id: 'f1', fingerprint: 'fp-1', scannerName: 'TRIVY', status: 'OPEN', lifecycleState: 'NEW' }],
      new Set(),
      { scanSucceeded: true, isComparableScope: true, scannersSucceeded: new Set(['TRIVY']) },
    );
    expect(planComparable.toResolve).toEqual(['f1']);
  });

  it('rejects DEMO_IMPORT provenance, enforces expired exceptions, and fails on new CRITICAL findings', () => {
    const policy = parsePolicyYaml(`
version: 1
name: BusYaavaga Strict Policy
failOnNewSeverities:
  - CRITICAL
  - HIGH
failOnSecrets: true
maxAcceptedFindingAgeDays: 30
requiredScanners:
  - GITLEAKS
  - TRIVY
`);

    const demoEval = evaluatePolicy({
      policy,
      provenance: 'DEMO_IMPORT',
      scanStatus: 'SUCCEEDED',
      executions: [
        { scannerName: 'GITLEAKS', status: 'SUCCEEDED' },
        { scannerName: 'TRIVY', status: 'SUCCEEDED' },
      ],
      findings: [],
      baselineFingerprints: new Set(),
      exceptions: [],
    });
    expect(demoEval.outcome).toBe('INCOMPLETE');

    const expiredExcEval = evaluatePolicy({
      policy,
      provenance: 'VERIFIED_CI',
      scanStatus: 'SUCCEEDED',
      executions: [
        { scannerName: 'GITLEAKS', status: 'SUCCEEDED' },
        { scannerName: 'TRIVY', status: 'SUCCEEDED' },
      ],
      findings: [
        {
          id: 'f-crit',
          fingerprint: 'fp-crit',
          scannerName: 'TRIVY',
          category: 'DEPENDENCY_VULN',
          isSecurityFinding: true,
          ruleId: 'CVE-2025-1',
          severity: 'CRITICAL',
          status: 'OPEN',
          lifecycleState: 'NEW',
          fixAvailable: true,
          firstSeenAt: new Date(),
        },
      ],
      baselineFingerprints: new Set(),
      exceptions: [
        {
          id: 'exc-1',
          findingId: 'f-crit',
          scope: 'FINDING',
          scopeValue: 'f-crit',
          status: 'APPROVED',
          expiresAt: new Date(Date.now() - 3600_000),
        },
      ],
    });
    expect(expiredExcEval.expiredExceptionIds).toEqual(['exc-1']);
    expect(expiredExcEval.outcome).toBe('FAIL');
  });
});
