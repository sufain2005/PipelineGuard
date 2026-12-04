import { createHash, createSign, generateKeyPairSync, verify as cryptoVerify } from 'node:crypto';
import { deflateRawSync } from 'node:zlib';
import { describe, expect, it } from 'vitest';
import {
  buildCheckRunPayload,
  buildReleaseEvidenceBundle,
  buildReviewablePatchSuggestion,
  computeFindingLifecycleTransitions,
  computeSeveritySlaDueDate,
  decryptSecret,
  encryptSecret,
  evaluatePolicy,
  extractReportsFromZipBuffer,
  getSlaHealthStatus,
  parseActionlintJson,
  parseCycloneDxSbom,
  parseDartAnalyzeJson,
  parseGitleaksJson,
  parsePolicyYaml,
  parseSarifReport,
  parseTrivyJson,
  ReportValidationError,
  signGitHubAppJwt,
  signHmacSha256,
  validateJsonReportStructure,
  verifyGitHubOidcToken,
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

  it('normalizes zizmor SARIF, actionlint JSON, Opengrep GHA SARIF, and Trivy Dockerfile issues as PIPELINE findings', () => {
    const zizmorOut = parseSarifReport(
      {
        runs: [
          {
            tool: { driver: { name: 'zizmor', semanticVersion: '1.33.1', rules: [] } },
            results: [
              {
                ruleId: 'zizmor/unpinned-uses',
                level: 'error',
                message: { text: 'action is not pinned to a hash' },
                locations: [
                  {
                    physicalLocation: {
                      artifactLocation: { uri: '.github/workflows/insecure-deploy.yml' },
                      region: { startLine: 15 },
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
    expect(zizmorOut.scannerName).toBe('ZIZMOR');
    expect(zizmorOut.findings[0]?.category).toBe('PIPELINE');
    expect(zizmorOut.findings[0]?.remediationGuidance).toContain('40-character commit SHA');

    const opengrepGha = parseSarifReport(
      {
        runs: [
          {
            tool: { driver: { name: 'Opengrep', semanticVersion: '2.1.0', rules: [] } },
            results: [
              {
                ruleId: 'packages.security.rules.pg-gha-deploy-missing-environment',
                level: 'warning',
                message: { text: 'Deploy job missing protected environment' },
                locations: [
                  {
                    physicalLocation: {
                      artifactLocation: { uri: '.github/workflows/insecure-deploy.yml' },
                      region: { startLine: 25 },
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
    expect(opengrepGha.scannerName).toBe('SEMGREP');
    expect(opengrepGha.findings[0]?.category).toBe('PIPELINE');

    const actionlintOut = parseActionlintJson(
      [
        {
          message: '"github.event.pull_request.title" is potentially untrusted',
          filepath: '.github/workflows/insecure-deploy.yml',
          line: 22,
          column: 38,
          kind: 'expression',
        },
      ],
      'busyaavaga/backend',
    );
    expect(actionlintOut.scannerName).toBe('ACTIONLINT');
    expect(actionlintOut.findings[0]?.category).toBe('PIPELINE');
    expect(actionlintOut.findings[0]?.severity).toBe('HIGH');

    const trivyDocker = parseTrivyJson(
      {
        SchemaVersion: 2,
        Results: [
          {
            Target: 'Dockerfile',
            Type: 'dockerfile',
            Misconfigurations: [
              {
                ID: 'DS-0001',
                Title: "':latest' tag used",
                Severity: 'MEDIUM',
                Status: 'FAIL',
                CauseMetadata: { StartLine: 2 },
              },
            ],
          },
        ],
      },
      'busyaavaga/backend',
    );
    expect(trivyDocker.findings[0]?.category).toBe('PIPELINE');
  });
});

function buildMinimalZip(entries: Array<{ name: string; content: string; deflate?: boolean }>): Buffer {
  const localChunks: Buffer[] = [];
  const centralChunks: Buffer[] = [];
  let offset = 0;

  for (const entry of entries) {
    const raw = Buffer.from(entry.content, 'utf8');
    const useDeflate = Boolean(entry.deflate);
    const data = useDeflate ? deflateRawSync(raw) : raw;
    const nameBuf = Buffer.from(entry.name, 'utf8');

    const local = Buffer.alloc(30 + nameBuf.length);
    local.writeUInt32LE(0x04034b50, 0);
    local.writeUInt16LE(20, 4);
    local.writeUInt16LE(useDeflate ? 8 : 0, 8);
    local.writeUInt32LE(data.length, 18);
    local.writeUInt32LE(raw.length, 22);
    local.writeUInt16LE(nameBuf.length, 26);
    nameBuf.copy(local, 30);

    const central = Buffer.alloc(46 + nameBuf.length);
    central.writeUInt32LE(0x02014b50, 0);
    central.writeUInt16LE(20, 4);
    central.writeUInt16LE(20, 6);
    central.writeUInt16LE(useDeflate ? 8 : 0, 10);
    central.writeUInt32LE(data.length, 20);
    central.writeUInt32LE(raw.length, 24);
    central.writeUInt16LE(nameBuf.length, 28);
    central.writeUInt32LE(offset, 42);
    nameBuf.copy(central, 46);

    localChunks.push(local, data);
    centralChunks.push(central);
    offset += local.length + data.length;
  }

  const centralDir = Buffer.concat(centralChunks);
  const eocd = Buffer.alloc(22);
  eocd.writeUInt32LE(0x06054b50, 0);
  eocd.writeUInt16LE(entries.length, 8);
  eocd.writeUInt16LE(entries.length, 10);
  eocd.writeUInt32LE(centralDir.length, 12);
  eocd.writeUInt32LE(offset, 16);

  return Buffer.concat([...localChunks, centralDir, eocd]);
}

describe('GitHub App, OIDC, Artifact ZIP & Check Run Loop', () => {
  it('signs GitHub App RS256 JWTs verifiable with matching public key', () => {
    const { publicKey, privateKey } = generateKeyPairSync('rsa', { modulusLength: 2048 });
    const pem = privateKey.export({ type: 'pkcs8', format: 'pem' }) as string;
    const now = 1_750_000_000;
    const jwt = signGitHubAppJwt('987654', pem, now);
    const [h, p, s] = jwt.split('.') as [string, string, string];
    const sigBuf = Buffer.from(s.replace(/-/g, '+').replace(/_/g, '/'), 'base64');
    expect(cryptoVerify('RSA-SHA256', Buffer.from(`${h}.${p}`), publicKey, sigBuf)).toBe(true);
    const payload = JSON.parse(Buffer.from(p, 'base64').toString('utf8')) as { iss: string; exp: number };
    expect(payload.iss).toBe('987654');
    expect(payload.exp).toBe(now + 540);
  });

  it('verifies GitHub Actions OIDC tokens and rejects tampered, expired, or wrong-audience tokens', async () => {
    const { publicKey, privateKey } = generateKeyPairSync('rsa', { modulusLength: 2048 });
    const jwk = publicKey.export({ format: 'jwk' }) as Record<string, unknown>;
    jwk.kid = 'gh-oidc-key-1';
    jwk.alg = 'RS256';
    jwk.use = 'sig';

    const makeJwt = (claims: Record<string, unknown>) => {
      const h = Buffer.from(JSON.stringify({ alg: 'RS256', kid: 'gh-oidc-key-1' })).toString('base64url');
      const p = Buffer.from(JSON.stringify(claims)).toString('base64url');
      const signer = createSign('RSA-SHA256');
      signer.update(`${h}.${p}`);
      const sig = signer.sign(privateKey).toString('base64url');
      return `${h}.${p}.${sig}`;
    };

    const now = 1_750_000_000;
    const goodJwt = makeJwt({
      iss: 'https://token.actions.githubusercontent.com',
      aud: 'pipelineguard',
      exp: now + 300,
      repository: 'busyaavaga/backend-api',
      sha: 'a'.repeat(40),
      ref: 'refs/heads/main',
      run_id: '123456789',
    });

    const verified = await verifyGitHubOidcToken(goodJwt, 'pipelineguard', fetch, { keys: [jwk] }, now);
    expect(verified.repository).toBe('busyaavaga/backend-api');
    expect(verified.sha).toBe('a'.repeat(40));
    expect(verified.runId).toBe('123456789');

    await expect(
      verifyGitHubOidcToken(goodJwt, 'wrong-aud', fetch, { keys: [jwk] }, now),
    ).rejects.toThrow(/audience/i);
    await expect(
      verifyGitHubOidcToken(goodJwt, 'pipelineguard', fetch, { keys: [jwk] }, now + 600),
    ).rejects.toThrow(/expired/i);
    const [gh, gp, gs] = goodJwt.split('.');
    await expect(
      verifyGitHubOidcToken(`${gh}.${gp}.${gs?.slice(0, -4)}AAAA`, 'pipelineguard', fetch, { keys: [jwk] }, now),
    ).rejects.toThrow(/signature/i);
  });

  it('extracts deflated report files from ZIP artifacts and blocks traversal paths', () => {
    const zip = buildMinimalZip([
      { name: 'gitleaks.json', content: JSON.stringify([]), deflate: true },
      { name: 'actionlint.json', content: JSON.stringify([{ kind: 'expression', message: 'untrusted', filepath: '.github/workflows/ci.yml', line: 10 }]), deflate: true },
      { name: 'notes.txt', content: 'ignored non-report file', deflate: false },
    ]);
    const extracted = extractReportsFromZipBuffer(zip);
    expect(extracted).toHaveLength(2);
    expect(extracted.map((r) => r.format)).toEqual(['GITLEAKS_JSON', 'ACTIONLINT_JSON']);

    const maliciousZip = buildMinimalZip([{ name: '../../etc/passwd', content: 'bad' }]);
    expect(() => extractReportsFromZipBuffer(maliciousZip)).toThrow(/unsafe ZIP entry/i);
  });

  it('builds pipelineguard/gate Check Run payloads with fail-closed conclusions', () => {
    const failPayload = buildCheckRunPayload({
      scanRunId: 'scan_1',
      commitSha: 'b'.repeat(40),
      outcome: 'FAIL',
      summary: '1 critical finding',
      detailsUrl: 'https://pg.example/scans/scan_1',
      findings: [
        {
          severity: 'CRITICAL',
          category: 'PIPELINE',
          title: 'zizmor/unpinned-uses: actions/checkout@v4',
          filePath: '.github/workflows/deploy.yml',
          lineStart: 12,
        },
      ],
      scanners: [{ scannerName: 'ZIZMOR', scannerVersion: '1.33.1', status: 'SUCCEEDED', findingCount: 1 }],
    });
    expect(failPayload.name).toBe('pipelineguard/gate');
    expect(failPayload.conclusion).toBe('failure');
    expect(failPayload.output.text).toContain('ZIZMOR');

    const incompletePayload = buildCheckRunPayload({
      scanRunId: 'scan_2',
      commitSha: 'b'.repeat(40),
      outcome: 'INCOMPLETE',
      summary: 'Required scanner failed',
      detailsUrl: 'https://pg.example/scans/scan_2',
      findings: [],
      scanners: [],
    });
    expect(incompletePayload.conclusion).toBe('action_required');
  });

  it('computes severity SLA due dates, tracks IN_PROGRESS lifecycle, and generates pipeline remediation diffs', () => {
    const start = new Date('2026-12-01T00:00:00.000Z');
    const critDue = computeSeveritySlaDueDate('CRITICAL', start);
    const highDue = computeSeveritySlaDueDate('HIGH', start);
    expect(critDue.toISOString()).toBe('2026-12-02T00:00:00.000Z');
    expect(highDue.toISOString()).toBe('2026-12-08T00:00:00.000Z');
    expect(getSlaHealthStatus(critDue, 'IN_PROGRESS', new Date('2026-12-03T00:00:00.000Z'))).toBe('OVERDUE');
    expect(getSlaHealthStatus(highDue, 'RESOLVED', new Date('2026-12-03T00:00:00.000Z'))).toBe('RESOLVED');

    const inProgStillSeen = computeFindingLifecycleTransitions(
      [{ id: 'f-ip', fingerprint: 'fp-ip', scannerName: 'ZIZMOR', status: 'IN_PROGRESS', lifecycleState: 'EXISTING' }],
      new Set(['fp-ip']),
      { scanSucceeded: true, isComparableScope: true, scannersSucceeded: new Set(['ZIZMOR']) },
    );
    expect(inProgStillSeen.toMarkExisting).toEqual(['f-ip']);
    expect(inProgStillSeen.toResolve).toHaveLength(0);

    const inProgFixed = computeFindingLifecycleTransitions(
      [{ id: 'f-ip', fingerprint: 'fp-ip', scannerName: 'ZIZMOR', status: 'IN_PROGRESS', lifecycleState: 'EXISTING' }],
      new Set(),
      { scanSucceeded: true, isComparableScope: true, scannersSucceeded: new Set(['ZIZMOR']) },
    );
    expect(inProgFixed.toResolve).toEqual(['f-ip']);

    const pinPatch = buildReviewablePatchSuggestion('finding-pin', {
      category: 'PIPELINE',
      filePath: '.github/workflows/deploy.yml',
      ruleId: 'zizmor/unpinned-uses',
    });
    expect(pinPatch.diffText).toContain('40-char commit SHA');
    expect(pinPatch.diffText).toContain('11bd71901bbe5b1630ceea73d27597364c9af683');

    const secretPatch = buildReviewablePatchSuggestion('finding-sec', {
      category: 'SECRET',
      filePath: 'src/env.ts',
      ruleId: 'github-pat',
    });
    expect(secretPatch.safetyNotice.toLowerCase()).toContain('rotate');
  });

  it('builds downloadable Release Evidence bundles with verifiable SHA-256 digests and secret redaction', () => {
    const built = buildReleaseEvidenceBundle({
      generatedAt: '2026-12-05T03:10:00.000Z',
      organisation: { id: 'org-1', name: 'BusYaavaga', slug: 'busyaavaga' },
      repository: { id: 'repo-1', fullName: 'busyaavaga/backend-api', defaultBranch: 'main' },
      release: {
        id: 'rel-1',
        releaseTag: 'v2.4.0',
        commitSha: 'd'.repeat(40),
        artifactName: 'backend-api.tar.gz',
        artifactDigest: `sha256:${'e'.repeat(64)}`,
        provenanceUri: null,
        deploymentEnvironment: 'PRODUCTION',
        gateOutcome: 'APPROVED',
        deploymentOutcome: 'DEPLOYED',
        approvedByEmail: 'admin@busyaavaga.local',
        approvedAt: '2026-12-05T03:09:00.000Z',
        isOverride: true,
        overrideReason: 'Emergency security hotfix after incident INC-421',
        overrideExpiresAt: '2026-12-06T03:09:00.000Z',
        notes: 'Incident token rotation verified: ghp_FAKE0123456789abcdef0123456789abcdef',
      },
      verificationScan: null,
      auditTrail: [
        {
          action: 'RELEASE_EMERGENCY_OVERRIDE',
          actorEmail: 'admin@busyaavaga.local',
          actorRole: 'ORG_ADMIN',
          createdAt: '2026-12-05T03:09:00.000Z',
          entryHash: 'abc123',
        },
      ],
    });

    const expectedSha = createHash('sha256').update(built.serializedJson, 'utf8').digest('hex');
    expect(built.sha256Hex).toBe(expectedSha);
    expect(built.sha256Prefixed).toBe(`sha256:${expectedSha}`);
    expect(built.serializedJson).toContain('pipelineguard.release-evidence.v1');
    expect(built.serializedJson).not.toContain('ghp_FAKE0123456789abcdef0123456789abcdef');
  });
});
