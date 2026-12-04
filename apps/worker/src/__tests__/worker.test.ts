import { existsSync } from 'node:fs';
import { resolve } from 'node:path';
import { deflateRawSync } from 'node:zlib';
import { describe, expect, it } from 'vitest';
import { parseReportByFormat } from '../processor.js';
import { executeIsolatedScans } from '../scanner-runner.js';
import {
  fetchWorkflowRunReportsArchive,
  publishGitHubCheckRun,
  ReportValidationError,
} from '@pipelineguard/security';

describe('Worker Report Parsing & Safety Boundaries', () => {
  it('parses and redacts Gitleaks JSON safely', () => {
    const out = parseReportByFormat(
      'GITLEAKS_JSON',
      [
        {
          RuleID: 'aws-access-token',
          Description: 'AWS Access Key',
          File: 'src/env.ts',
          StartLine: 4,
          Match: 'AKIAIOSFODNN7EXAMPLE',
          Secret: 'AKIAIOSFODNN7EXAMPLE',
        },
      ],
      'busyaavaga/backend-api',
    );
    expect(out.scannerName).toBe('GITLEAKS');
    expect(out.findings).toHaveLength(1);
    expect(JSON.stringify(out.findings[0])).not.toContain('AKIAIOSFODNN7EXAMPLE');
  });

  it('rejects malformed or oversized payloads cleanly', () => {
    expect(() =>
      parseReportByFormat('TRIVY_JSON', 'not-valid-json', 'busyaavaga/backend-api'),
    ).toThrow(ReportValidationError);
  });

  it('classifies dart analyze compiler diagnostics separately from security findings', () => {
    const out = parseReportByFormat(
      'DART_ANALYZE_JSON',
      {
        diagnostics: [
          {
            code: 'prefer_const_constructors',
            severity: 'INFO',
            problemMessage: 'Prefer const with constant constructors.',
            location: { file: 'lib/app.dart', range: { start: { line: 12 } } },
          },
        ],
      },
      'busyaavaga/passenger-flutter',
    );
    expect(out.findings[0]?.isSecurityFinding).toBe(false);
    expect(out.findings[0]?.category).toBe('LINT_ANALYSIS');
    expect(out.unsupportedNote).toContain('Android');
  });

  it('executes real Gitleaks, Opengrep, and Trivy binaries against the JS/TS fixture and redacts secrets', async () => {
    const repoRoot = resolve(process.cwd(), '../..');
    const fixturePath = resolve(repoRoot, 'fixtures', 'js-ts-vulnerable-app');
    const hasTools =
      existsSync(resolve(repoRoot, '.tools', 'gitleaks', 'gitleaks.exe')) &&
      existsSync(resolve(repoRoot, '.tools', 'opengrep', 'opengrep.exe')) &&
      existsSync(resolve(repoRoot, '.tools', 'trivy', 'trivy.exe'));

    if (!hasTools) {
      return;
    }

    const runs = await executeIsolatedScans({
      repositoryFullName: 'busyaavaga/fixture-js-ts-app',
      localPath: fixturePath,
      timeoutMs: 60_000,
    });

    expect(runs).toHaveLength(3);
    for (const r of runs) {
      expect(r.status).toBe('SUCCEEDED');
      expect(r.exitCode).toBe(0);
      expect(r.durationMs).toBeGreaterThanOrEqual(0);
    }

    const gitleaks = runs.find((r) => r.scannerName === 'GITLEAKS');
    const semgrep = runs.find((r) => r.scannerName === 'SEMGREP');
    const trivy = runs.find((r) => r.scannerName === 'TRIVY');

    expect(gitleaks?.normalized?.findings.length).toBeGreaterThanOrEqual(1);
    expect(JSON.stringify(gitleaks)).not.toContain('ghp_FAKE0123456789abcdef0123456789abcdef');
    expect(semgrep?.normalized?.findings.length).toBeGreaterThanOrEqual(3);
    expect(trivy?.normalized?.findings.length).toBeGreaterThanOrEqual(1);
  }, 60_000);

  it('scans bad and good CI/CD workflow + Dockerfile fixtures with zizmor, actionlint, opengrep, and trivy', async () => {
    const repoRoot = resolve(process.cwd(), '../..');
    const badFixturePath = resolve(repoRoot, 'fixtures', 'workflows-bad');
    const goodFixturePath = resolve(repoRoot, 'fixtures', 'workflows-good');
    const hasPipelineTools =
      existsSync(resolve(repoRoot, '.tools', 'gitleaks', 'gitleaks.exe')) &&
      existsSync(resolve(repoRoot, '.tools', 'opengrep', 'opengrep.exe')) &&
      existsSync(resolve(repoRoot, '.tools', 'trivy', 'trivy.exe')) &&
      existsSync(resolve(repoRoot, '.tools', 'zizmor', 'zizmor.exe')) &&
      existsSync(resolve(repoRoot, '.tools', 'actionlint', 'actionlint.exe'));

    if (!hasPipelineTools) {
      return;
    }

    const badRuns = await executeIsolatedScans({
      repositoryFullName: 'busyaavaga/fixture-workflows-bad',
      localPath: badFixturePath,
      timeoutMs: 60_000,
    });
    expect(badRuns).toHaveLength(5);
    for (const r of badRuns) {
      expect(r.status).toBe('SUCCEEDED');
    }

    const badFindings = badRuns.flatMap((r) => r.normalized?.findings ?? []);
    const badPipelineFindings = badFindings.filter((f) => f.category === 'PIPELINE');
    for (const f of badPipelineFindings) {
      expect(f.filePath ?? '').not.toContain('.scanner-tmp');
    }
    const ruleIds = badPipelineFindings.map((f) => f.ruleId).join(' | ');

    expect(ruleIds).toContain('unpinned-uses');
    expect(ruleIds).toContain('excessive-permissions');
    expect(ruleIds).toContain('pg-gha-missing-permissions');
    expect(ruleIds).toContain('dangerous-triggers');
    expect(ruleIds).toContain('template-injection');
    expect(ruleIds).toContain('actionlint/expression');
    expect(ruleIds).toContain('pg-gha-secrets-in-untrusted-trigger');
    expect(ruleIds).toContain('pg-gha-deploy-missing-environment');
    expect(ruleIds).toContain('DS-0001'); // :latest tag
    expect(ruleIds).toContain('DS-0002'); // root user
    expect(ruleIds).toContain('DS-0031'); // secrets in ENV

    const goodRuns = await executeIsolatedScans({
      repositoryFullName: 'busyaavaga/fixture-workflows-good',
      localPath: goodFixturePath,
      timeoutMs: 60_000,
    });
    expect(goodRuns).toHaveLength(5);
    for (const r of goodRuns) {
      expect(r.status).toBe('SUCCEEDED');
    }

    const goodFindings = goodRuns.flatMap((r) => r.normalized?.findings ?? []);
    expect(goodFindings.filter((f) => f.category === 'PIPELINE')).toHaveLength(0);
    expect(goodFindings).toHaveLength(0);
  }, 60_000);

  it('pulls GitHub workflow_run ZIP artifacts out-of-band (fork-PR safe) and posts pipelineguard/gate Check Runs', async () => {
    // Build a minimal single-entry ZIP containing gitleaks.json + zizmor.sarif
    const entries = [
      { name: 'gitleaks.json', content: JSON.stringify([]) },
      {
        name: 'zizmor.sarif',
        content: JSON.stringify({
          runs: [
            {
              tool: { driver: { name: 'zizmor', semanticVersion: '1.33.1', rules: [] } },
              results: [
                {
                  ruleId: 'zizmor/unpinned-uses',
                  level: 'error',
                  message: { text: 'unpinned action reference' },
                  locations: [
                    {
                      physicalLocation: {
                        artifactLocation: { uri: '.github/workflows/pr.yml' },
                        region: { startLine: 10 },
                      },
                    },
                  ],
                },
              ],
            },
          ],
        }),
      },
    ];
    const locals: Buffer[] = [];
    const centrals: Buffer[] = [];
    let offset = 0;
    for (const e of entries) {
      const raw = Buffer.from(e.content, 'utf8');
      const data = deflateRawSync(raw);
      const nameBuf = Buffer.from(e.name, 'utf8');
      const l = Buffer.alloc(30 + nameBuf.length);
      l.writeUInt32LE(0x04034b50, 0);
      l.writeUInt16LE(20, 4);
      l.writeUInt16LE(8, 8);
      l.writeUInt32LE(data.length, 18);
      l.writeUInt32LE(raw.length, 22);
      l.writeUInt16LE(nameBuf.length, 26);
      nameBuf.copy(l, 30);
      const c = Buffer.alloc(46 + nameBuf.length);
      c.writeUInt32LE(0x02014b50, 0);
      c.writeUInt16LE(20, 4);
      c.writeUInt16LE(20, 6);
      c.writeUInt16LE(8, 10);
      c.writeUInt32LE(data.length, 20);
      c.writeUInt32LE(raw.length, 24);
      c.writeUInt16LE(nameBuf.length, 28);
      c.writeUInt32LE(offset, 42);
      nameBuf.copy(c, 46);
      locals.push(l, data);
      centrals.push(c);
      offset += l.length + data.length;
    }
    const cd = Buffer.concat(centrals);
    const eocd = Buffer.alloc(22);
    eocd.writeUInt32LE(0x06054b50, 0);
    eocd.writeUInt16LE(entries.length, 8);
    eocd.writeUInt16LE(entries.length, 10);
    eocd.writeUInt32LE(cd.length, 12);
    eocd.writeUInt32LE(offset, 16);
    const zipBuf = Buffer.concat([...locals, cd, eocd]);

    let postedCheckBody: Record<string, unknown> | null = null;
    const mockFetch: typeof fetch = async (input, init) => {
      const url = String(input);
      if (url.endsWith('/actions/runs/998877/artifacts')) {
        return new Response(
          JSON.stringify({
            artifacts: [
              {
                id: 5511,
                name: 'pipelineguard-reports',
                expired: false,
                size_in_bytes: zipBuf.length,
                archive_download_url: 'https://api.github.com/repos/busyaavaga/backend-api/actions/artifacts/5511/zip',
              },
            ],
          }),
          { status: 200 },
        );
      }
      if (url.endsWith('/actions/artifacts/5511/zip')) {
        return new Response(new Uint8Array(zipBuf), { status: 200 });
      }
      if (url.endsWith('/check-runs')) {
        postedCheckBody = JSON.parse(String(init?.body ?? '{}')) as Record<string, unknown>;
        return new Response(
          JSON.stringify({
            id: 778899,
            html_url: 'https://github.com/busyaavaga/backend-api/runs/778899',
            conclusion: postedCheckBody.conclusion,
          }),
          { status: 201 },
        );
      }
      return new Response('Not found', { status: 404 });
    };

    const archive = await fetchWorkflowRunReportsArchive(
      'ghs_test_token',
      'busyaavaga/backend-api',
      '998877',
      mockFetch,
    );
    expect(archive.reports).toHaveLength(2);

    const zizmorReport = archive.reports.find((r) => r.scannerHint === 'ZIZMOR');
    const normalized = parseReportByFormat(
      zizmorReport!.format,
      zizmorReport!.content,
      'busyaavaga/backend-api',
      zizmorReport!.scannerHint,
    );
    expect(normalized.scannerName).toBe('ZIZMOR');
    expect(normalized.findings[0]?.category).toBe('PIPELINE');

    const checkResult = await publishGitHubCheckRun(
      'ghs_test_token',
      'busyaavaga/backend-api',
      {
        scanRunId: 'scan_fork_pr_1',
        commitSha: 'c'.repeat(40),
        outcome: 'FAIL',
        summary: 'Blocked by unpinned GitHub Action SHA',
        detailsUrl: 'http://localhost:3000/scans/scan_fork_pr_1',
        findings: [
          {
            severity: 'CRITICAL',
            category: 'PIPELINE',
            title: normalized.findings[0]!.title,
            filePath: normalized.findings[0]!.filePath,
            lineStart: normalized.findings[0]!.lineStart,
          },
        ],
        scanners: [
          { scannerName: 'ZIZMOR', scannerVersion: '1.33.1', status: 'SUCCEEDED', findingCount: 1 },
        ],
      },
      mockFetch,
    );
    expect(checkResult.id).toBe('778899');
    expect(checkResult.conclusion).toBe('failure');
    expect((postedCheckBody as { name?: string } | null)?.name).toBe('pipelineguard/gate');
  });
});
