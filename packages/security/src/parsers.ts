import {
  redactText,
  redactUnknown,
  type FindingCategory,
  type ScannerName,
  type Severity,
} from '@pipelineguard/shared';
import { computeFindingFingerprint, normalizeRepoPath } from './fingerprint.js';
import { ReportValidationError } from './report-validator.js';

export interface NormalizedFindingInput {
  fingerprint: string;
  scannerName: ScannerName;
  category: FindingCategory;
  isSecurityFinding: boolean;
  ruleId: string;
  title: string;
  description: string;
  remediationGuidance: string;
  severity: Severity;
  confidence: 'HIGH' | 'MEDIUM' | 'LOW';
  filePath?: string | null;
  lineStart?: number | null;
  lineEnd?: number | null;
  packageName?: string | null;
  packageVersion?: string | null;
  fixedVersion?: string | null;
  fixAvailable: boolean;
  exploitabilityRef?: string | null;
  references: string[];
  rawEvidenceRedacted: Record<string, unknown>;
}

export interface NormalizedLicenseItem {
  packageName: string;
  packageVersion: string;
  ecosystem: string;
  licenseId: string;
  riskCategory: 'PERMISSIVE' | 'WEAK_COPYLEFT' | 'STRONG_COPYLEFT' | 'UNKNOWN' | 'REVIEW_REQUIRED';
  flaggedForReview: boolean;
}

export interface NormalizedReportOutput {
  scannerName: ScannerName;
  scannerVersion: string;
  rulesetVersion?: string | null;
  vulnDbVersion?: string | null;
  scanScope: string;
  findings: NormalizedFindingInput[];
  sbom?: {
    format: 'CYCLONEDX_JSON';
    componentCount: number;
    licenseItems: NormalizedLicenseItem[];
    disclaimer: string;
  };
  coverageNote: string;
  unsupportedNote?: string | null;
}

function mapSeverity(raw: unknown): Severity {
  const s = String(raw ?? '').toUpperCase();
  if (s === 'CRITICAL' || s === 'ERROR') return 'CRITICAL';
  if (s === 'HIGH' || s === 'WARNING') return 'HIGH';
  if (s === 'MEDIUM' || s === 'MODERATE') return 'MEDIUM';
  if (s === 'LOW' || s === 'NOTE') return 'LOW';
  return 'INFO';
}

export function classifyLicenseRisk(licenseId: string): {
  riskCategory: NormalizedLicenseItem['riskCategory'];
  flaggedForReview: boolean;
} {
  const norm = licenseId.trim().toUpperCase();
  if (!norm || norm === 'NOASSERTION' || norm === 'UNKNOWN') {
    return { riskCategory: 'UNKNOWN', flaggedForReview: true };
  }
  if (/(AGPL|GPL-3|GPL-2|SSPL|BUSL)/.test(norm) && !/LGPL/.test(norm)) {
    return { riskCategory: 'STRONG_COPYLEFT', flaggedForReview: true };
  }
  if (/(LGPL|MPL-2|EPL|CDDL)/.test(norm)) {
    return { riskCategory: 'WEAK_COPYLEFT', flaggedForReview: true };
  }
  if (/(MIT|APACHE-2\.0|BSD-2|BSD-3|ISC|UNLICENSE|0BSD|CC0)/.test(norm)) {
    return { riskCategory: 'PERMISSIVE', flaggedForReview: false };
  }
  return { riskCategory: 'REVIEW_REQUIRED', flaggedForReview: true };
}

export function parseGitleaksJson(
  payload: unknown,
  repositoryKey: string,
  scannerVersion = '8.30.1',
  workspacePrefix?: string,
): NormalizedReportOutput {
  if (!Array.isArray(payload)) {
    throw new ReportValidationError('Gitleaks JSON report must be an array of findings.');
  }

  const findings: NormalizedFindingInput[] = payload.map((item) => {
    const rec = (item && typeof item === 'object' ? item : {}) as Record<string, unknown>;
    const ruleId = String(rec.RuleID ?? rec.ruleId ?? 'gitleaks-secret');
    let rawFile = typeof rec.File === 'string' ? rec.File : null;
    if (rawFile && workspacePrefix) {
      const normWs = workspacePrefix.replace(/\\/g, '/').replace(/\/$/, '');
      const normRaw = rawFile.replace(/\\/g, '/');
      if (normRaw.toLowerCase().startsWith(normWs.toLowerCase() + '/')) {
        rawFile = normRaw.slice(normWs.length + 1);
      }
    }
    const filePath = normalizeRepoPath(rawFile);
    const lineStart = typeof rec.StartLine === 'number' ? rec.StartLine : null;
    const lineEnd = typeof rec.EndLine === 'number' ? rec.EndLine : lineStart;
    const rawDesc = typeof rec.Description === 'string' ? rec.Description : `Hardcoded secret detected (${ruleId})`;

    // Redact Secret & Match explicitly before persistence
    const safeEvidence = redactUnknown({
      RuleID: ruleId,
      File: filePath,
      StartLine: lineStart,
      EndLine: lineEnd,
      Commit: rec.Commit ?? null,
      Entropy: rec.Entropy ?? null,
      MatchRedacted: typeof rec.Match === 'string' ? redactText(rec.Match) : '[REDACTED]',
      SecretRedacted: '[REDACTED]',
    }) as Record<string, unknown>;

    return {
      fingerprint: computeFindingFingerprint({
        repositoryKey,
        scannerName: 'GITLEAKS',
        ruleId,
        filePath,
        lineStart,
      }),
      scannerName: 'GITLEAKS',
      category: 'SECRET',
      isSecurityFinding: true,
      ruleId,
      title: `Secret detected: ${redactText(rawDesc)}`,
      description: redactText(
        `Gitleaks matched rule "${ruleId}" in ${filePath || 'repository content'}${lineStart ? ` at line ${lineStart}` : ''}. Raw secret material was redacted prior to storage.`,
      ),
      remediationGuidance:
        '1. Revoke and rotate the exposed credential immediately at its provider. 2. Remove it from source code and load it via environment variables or a secret manager. 3. Scrub git history if already pushed.',
      severity: 'CRITICAL',
      confidence: 'HIGH',
      filePath: filePath || null,
      lineStart,
      lineEnd,
      fixAvailable: false,
      references: ['https://gitleaks.io/'],
      rawEvidenceRedacted: safeEvidence,
    };
  });

  return {
    scannerName: 'GITLEAKS',
    scannerVersion,
    rulesetVersion: 'gitleaks-default',
    scanScope: 'repository-secrets',
    findings,
    coverageNote: 'Regex and entropy secret scanning across tracked files and diffs.',
    unsupportedNote: 'Custom internal token formats require rules in gitleaks.toml.',
  };
}

function stripWorkspacePrefix(rawPath: string | null, workspacePrefix?: string): string | null {
  if (!rawPath) return null;
  let result = rawPath.replace(/\\/g, '/');
  if (workspacePrefix) {
    const normWs = workspacePrefix.replace(/\\/g, '/').replace(/\/$/, '');
    if (result.toLowerCase().startsWith(normWs.toLowerCase() + '/')) {
      result = result.slice(normWs.length + 1);
    } else {
      const workDirName = normWs.split('/').filter(Boolean).pop();
      if (workDirName) {
        const marker = `${workDirName}/`;
        const idx = result.indexOf(marker);
        if (idx !== -1) {
          result = result.slice(idx + marker.length);
        }
      }
    }
  }
  return result;
}

function resolvePipelineRemediation(ruleId: string, providedHelp?: string | null): string {
  const cleanHelp = providedHelp?.trim();
  if (cleanHelp && cleanHelp.length > 0 && !cleanHelp.startsWith('Review flagged pattern')) {
    return redactText(cleanHelp);
  }
  const id = ruleId.toLowerCase();
  if (id.includes('unpinned-uses')) {
    return 'Pin third-party GitHub Actions to a full 40-character commit SHA with a version comment (for example `actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683 # v4.2.2`).';
  }
  if (id.includes('excessive-permissions') || id.includes('missing-permissions')) {
    return 'Set `permissions: {}` at workflow top level and grant only minimal per-job scopes such as `contents: read`.';
  }
  if (id.includes('dangerous-triggers')) {
    return 'Replace `pull_request_target` with `pull_request` when checking out or executing pull request code.';
  }
  if (id.includes('template-injection') || id.includes('expression')) {
    return 'Never interpolate untrusted `${{ github.event.* }}` values directly in `run:`; pass them via step `env:` variables and quote `"$VAR"` in shell scripts.';
  }
  if (id.includes('artipacked')) {
    return 'Set `persist-credentials: false` on `actions/checkout` unless pushing commits intentionally.';
  }
  if (id.includes('secrets-in-untrusted-trigger')) {
    return 'Remove `${{ secrets.* }}` access from jobs triggered by untrusted PR events and move secret operations into a post-merge workflow or protected environment.';
  }
  if (id.includes('deploy-missing-environment')) {
    return 'Add a protected `environment:` (for example `environment: production`) with required reviewers to every deployment or release job.';
  }
  return 'Review the flagged CI/CD workflow pattern and apply least-privilege GitHub Actions hardening.';
}

export function parseSarifReport(
  payload: unknown,
  repositoryKey: string,
  scannerHint: ScannerName = 'SEMGREP',
  workspacePrefix?: string,
): NormalizedReportOutput {
  if (!payload || typeof payload !== 'object' || !Array.isArray((payload as Record<string, unknown>).runs)) {
    throw new ReportValidationError('SARIF report must contain a runs array.');
  }

  const doc = payload as { version?: string; runs: Array<Record<string, unknown>> };
  const findings: NormalizedFindingInput[] = [];
  let scannerName: ScannerName = scannerHint;
  let scannerVersion = typeof doc.version === 'string' ? doc.version : 'unknown';

  for (const run of doc.runs) {
    const tool = (run.tool as Record<string, unknown> | undefined)?.driver as Record<string, unknown> | undefined;
    const toolName = String(tool?.name ?? '').toLowerCase();
    if (toolName.includes('gitleaks')) scannerName = 'GITLEAKS';
    else if (toolName.includes('trivy')) scannerName = 'TRIVY';
    else if (toolName.includes('zizmor')) scannerName = 'ZIZMOR';
    else if (toolName.includes('actionlint')) scannerName = 'ACTIONLINT';
    else if (toolName.includes('semgrep') || toolName.includes('opengrep')) scannerName = 'SEMGREP';
    if (typeof tool?.semanticVersion === 'string') scannerVersion = tool.semanticVersion;
    else if (typeof tool?.version === 'string') scannerVersion = tool.version;

    const rulesMap = new Map<string, Record<string, unknown>>();
    if (Array.isArray(tool?.rules)) {
      for (const r of tool.rules) {
        if (r && typeof r === 'object' && typeof (r as Record<string, unknown>).id === 'string') {
          rulesMap.set((r as Record<string, unknown>).id as string, r as Record<string, unknown>);
        }
      }
    }

    const results = Array.isArray(run.results) ? run.results : [];
    for (const rawRes of results) {
      if (!rawRes || typeof rawRes !== 'object') continue;
      const res = rawRes as Record<string, unknown>;
      const ruleId = String(res.ruleId ?? 'sarif-rule');
      const ruleDef = rulesMap.get(ruleId);
      const msgText = redactText(
        String((res.message as Record<string, unknown> | undefined)?.text ?? ruleDef?.name ?? ruleId),
      );

      const locs = Array.isArray(res.locations) ? res.locations : [];
      const phys = (locs[0] as Record<string, unknown> | undefined)?.physicalLocation as Record<string, unknown> | undefined;
      const rawUri = stripWorkspacePrefix(
        ((phys?.artifactLocation as Record<string, unknown> | undefined)?.uri as string | undefined) ?? null,
        workspacePrefix,
      );
      const filePath = normalizeRepoPath(rawUri);
      const region = phys?.region as Record<string, unknown> | undefined;
      const lineStart = typeof region?.startLine === 'number' ? region.startLine : null;
      const lineEnd = typeof region?.endLine === 'number' ? region.endLine : lineStart;

      const props = (ruleDef?.properties as Record<string, unknown> | undefined) ?? {};
      const tags = Array.isArray(props.tags) ? props.tags.map((t) => String(t).toLowerCase()) : [];
      const isPipelineRule =
        scannerName === 'ZIZMOR' ||
        scannerName === 'ACTIONLINT' ||
        props.category === 'pipeline' ||
        ruleId.includes('pg-gha-') ||
        tags.some((t) => t.includes('pipeline') || t.includes('github-actions'));

      const severity = mapSeverity(props['security-severity'] ? (Number(props['security-severity']) >= 9 ? 'CRITICAL' : Number(props['security-severity']) >= 7 ? 'HIGH' : Number(props['security-severity']) >= 4 ? 'MEDIUM' : 'LOW') : res.level);
      const category: FindingCategory =
        scannerName === 'GITLEAKS'
          ? 'SECRET'
          : isPipelineRule
            ? 'PIPELINE'
            : scannerName === 'TRIVY'
              ? 'CONTAINER_IAC'
              : 'SAST';

      const rawHelpText = (ruleDef?.help as Record<string, unknown> | undefined)?.text as string | undefined;
      const helpText = isPipelineRule
        ? resolvePipelineRemediation(ruleId, rawHelpText)
        : redactText(String(rawHelpText ?? 'Review flagged pattern and apply secure coding guidance for this rule.'));

      findings.push({
        fingerprint: computeFindingFingerprint({
          repositoryKey,
          scannerName,
          ruleId,
          filePath,
          lineStart,
        }),
        scannerName,
        category,
        isSecurityFinding: true,
        ruleId,
        title: `${ruleId}: ${msgText.slice(0, 120)}`,
        description: msgText,
        remediationGuidance: helpText,
        severity: category === 'SECRET' ? 'CRITICAL' : severity,
        confidence: 'HIGH',
        filePath: filePath || null,
        lineStart,
        lineEnd,
        fixAvailable: false,
        references: typeof ruleDef?.helpUri === 'string' ? [ruleDef.helpUri] : [],
        rawEvidenceRedacted: redactUnknown({
          ruleId,
          level: res.level,
          filePath,
          lineStart,
          lineEnd,
          snippet: (region?.snippet as Record<string, unknown> | undefined)?.text ?? null,
        }) as Record<string, unknown>,
      });
    }
  }

  return {
    scannerName,
    scannerVersion,
    rulesetVersion:
      scannerName === 'SEMGREP'
        ? 'opengrep-rules'
        : scannerName === 'ZIZMOR'
          ? 'zizmor-offline'
          : scannerName === 'ACTIONLINT'
            ? 'actionlint-default'
            : null,
    scanScope:
      scannerName === 'GITLEAKS'
        ? 'repository-secrets'
        : scannerName === 'ZIZMOR' || scannerName === 'ACTIONLINT'
          ? 'cicd-pipeline-workflows'
          : 'static-analysis',
    findings,
    coverageNote:
      scannerName === 'ZIZMOR'
        ? 'GitHub Actions security audit via zizmor (permissions, triggers, unpinned SHAs, template injection, artifacts).'
        : scannerName === 'ACTIONLINT'
          ? 'GitHub Actions workflow syntax and expression injection static check via actionlint.'
          : scannerName === 'SEMGREP'
            ? 'Opengrep single-file and intra-file SAST rules (JS/TS, YAML, GitHub Actions pipeline).'
            : 'SARIF 2.1.0 normalised scanner results.',
    unsupportedNote:
      scannerName === 'ZIZMOR'
        ? 'Offline workflow audit skips online GitHub API action-version metadata lookups (--offline).'
        : scannerName === 'SEMGREP'
          ? 'Opengrep/Semgrep CE does not perform cross-file taint analysis and has no Dart/Flutter parser.'
          : null,
  };
}

export function parseTrivyJson(
  payload: unknown,
  repositoryKey: string,
  scannerVersion = '0.58.0',
): NormalizedReportOutput {
  if (!payload || typeof payload !== 'object') {
    throw new ReportValidationError('Trivy JSON report must be an object.');
  }

  const doc = payload as Record<string, unknown>;
  const results = Array.isArray(doc.Results) ? doc.Results : [];
  const findings: NormalizedFindingInput[] = [];
  const licenseItems: NormalizedLicenseItem[] = [];

  const meta = (doc.Metadata as Record<string, unknown> | undefined) ?? {};
  const vulnDbVersion =
    typeof (meta.Version as unknown) === 'string'
      ? (meta.Version as string)
      : typeof (doc.SchemaVersion as unknown) === 'number'
        ? `schema-v${doc.SchemaVersion}`
        : null;

  for (const r of results) {
    if (!r || typeof r !== 'object') continue;
    const result = r as Record<string, unknown>;
    const target = normalizeRepoPath(typeof result.Target === 'string' ? result.Target : '');
    const resultType = String(result.Type ?? result.Class ?? 'unknown');

    // Vulnerabilities
    if (Array.isArray(result.Vulnerabilities)) {
      for (const v of result.Vulnerabilities) {
        if (!v || typeof v !== 'object') continue;
        const vuln = v as Record<string, unknown>;
        const ruleId = String(vuln.VulnerabilityID ?? 'CVE-UNKNOWN');
        const pkgName = String(vuln.PkgName ?? 'unknown-package');
        const pkgVersion = String(vuln.InstalledVersion ?? 'unknown');
        const fixedVersion = typeof vuln.FixedVersion === 'string' ? vuln.FixedVersion : null;
        const severity = mapSeverity(vuln.Severity);

        findings.push({
          fingerprint: computeFindingFingerprint({
            repositoryKey,
            scannerName: 'TRIVY',
            ruleId,
            filePath: target,
            packageName: pkgName,
          }),
          scannerName: 'TRIVY',
          category: 'DEPENDENCY_VULN',
          isSecurityFinding: true,
          ruleId,
          title: `${ruleId} in ${pkgName}@${pkgVersion}`,
          description: redactText(String(vuln.Title ?? vuln.Description ?? `${ruleId} affects ${pkgName}`)),
          remediationGuidance: fixedVersion
            ? `Upgrade ${pkgName} from ${pkgVersion} to ${fixedVersion} (or newer) and regenerate your lockfile.`
            : `No upstream fixed version reported yet for ${pkgName}. Review vendor advisories and apply compensating controls.`,
          severity,
          confidence: 'HIGH',
          filePath: target || null,
          packageName: pkgName,
          packageVersion: pkgVersion,
          fixedVersion,
          fixAvailable: Boolean(fixedVersion),
          exploitabilityRef: typeof vuln.PrimaryURL === 'string' ? vuln.PrimaryURL : null,
          references: Array.isArray(vuln.References)
            ? vuln.References.filter((x): x is string => typeof x === 'string').slice(0, 5)
            : [],
          rawEvidenceRedacted: redactUnknown({
            VulnerabilityID: ruleId,
            PkgName: pkgName,
            InstalledVersion: pkgVersion,
            FixedVersion: fixedVersion,
            Target: target,
            Type: resultType,
          }) as Record<string, unknown>,
        });
      }
    }

    // Misconfigurations (Dockerfiles, Terraform, Kubernetes, Helm)
    if (Array.isArray(result.Misconfigurations)) {
      for (const m of result.Misconfigurations) {
        if (!m || typeof m !== 'object') continue;
        const mis = m as Record<string, unknown>;
        if (String(mis.Status ?? 'FAIL').toUpperCase() === 'PASS') continue;
        const ruleId = String(mis.ID ?? mis.AVDID ?? 'MISCONFIG');
        const cause = (mis.CauseMetadata as Record<string, unknown> | undefined) ?? {};
        const lineStart = typeof cause.StartLine === 'number' ? cause.StartLine : null;
        const lineEnd = typeof cause.EndLine === 'number' ? cause.EndLine : lineStart;

        const misCategory: FindingCategory =
          resultType.toLowerCase() === 'dockerfile' || /(^|\/)dockerfile(\.|$)/i.test(target)
            ? 'PIPELINE'
            : 'CONTAINER_IAC';

        findings.push({
          fingerprint: computeFindingFingerprint({
            repositoryKey,
            scannerName: 'TRIVY',
            ruleId,
            filePath: target,
            lineStart,
          }),
          scannerName: 'TRIVY',
          category: misCategory,
          isSecurityFinding: true,
          ruleId,
          title: `${ruleId}: ${redactText(String(mis.Title ?? 'Configuration issue'))}`,
          description: redactText(String(mis.Description ?? mis.Message ?? 'Infrastructure or container misconfiguration.')),
          remediationGuidance: redactText(
            String(mis.Resolution ?? 'Update Dockerfile or IaC manifest to follow least-privilege configuration.'),
          ),
          severity: mapSeverity(mis.Severity),
          confidence: 'HIGH',
          filePath: target || null,
          lineStart,
          lineEnd,
          fixAvailable: true,
          references: typeof mis.PrimaryURL === 'string' ? [mis.PrimaryURL] : [],
          rawEvidenceRedacted: redactUnknown({
            ID: ruleId,
            Target: target,
            Type: resultType,
            StartLine: lineStart,
            EndLine: lineEnd,
          }) as Record<string, unknown>,
        });
      }
    }

    // Licenses
    if (Array.isArray(result.Licenses)) {
      for (const l of result.Licenses) {
        if (!l || typeof l !== 'object') continue;
        const lic = l as Record<string, unknown>;
        const licenseId = String(lic.Name ?? 'UNKNOWN');
        const pkgName = String(lic.PkgName ?? target ?? 'unknown');
        const classification = classifyLicenseRisk(licenseId);
        licenseItems.push({
          packageName: pkgName,
          packageVersion: String(lic.Version ?? 'unknown'),
          ecosystem: resultType,
          licenseId,
          riskCategory: classification.riskCategory,
          flaggedForReview: classification.flaggedForReview,
        });
      }
    }
  }

  return {
    scannerName: 'TRIVY',
    scannerVersion,
    vulnDbVersion,
    scanScope: 'dependencies-iac-container',
    findings,
    ...(licenseItems.length > 0
      ? {
          sbom: {
            format: 'CYCLONEDX_JSON',
            componentCount: licenseItems.length,
            licenseItems,
            disclaimer:
              'Automated license inventory flags packages for review only and does NOT constitute legal advice.',
          },
        }
      : {}),
    coverageNote: 'Trivy dependency CVE, Dockerfile/IaC misconfiguration, and license inventory.',
    unsupportedNote:
      'OS package vulnerabilities apply only when scanning container images; filesystem scans cover lockfiles and IaC.',
  };
}

export function parseCycloneDxSbom(
  payload: unknown,
  _repositoryKey: string,
): NormalizedReportOutput {
  if (!payload || typeof payload !== 'object' || (payload as Record<string, unknown>).bomFormat !== 'CycloneDX') {
    throw new ReportValidationError('SBOM payload must be a valid CycloneDX JSON document.');
  }

  const doc = payload as Record<string, unknown>;
  const components = Array.isArray(doc.components) ? doc.components : [];
  const licenseItems: NormalizedLicenseItem[] = [];

  for (const raw of components) {
    if (!raw || typeof raw !== 'object') continue;
    const comp = raw as Record<string, unknown>;
    const pkgName = String(comp.name ?? 'unknown');
    const pkgVersion = String(comp.version ?? 'unknown');
    const purl = typeof comp.purl === 'string' ? comp.purl : '';
    const ecosystem = purl.startsWith('pkg:npm/')
      ? 'npm'
      : purl.startsWith('pkg:pub/')
        ? 'pub'
        : 'generic';

    const licenses = Array.isArray(comp.licenses) ? comp.licenses : [];
    const first = (licenses[0] as Record<string, unknown> | undefined)?.license as Record<string, unknown> | undefined;
    const licenseId = String(first?.id ?? first?.name ?? 'UNKNOWN');
    const risk = classifyLicenseRisk(licenseId);
    licenseItems.push({
      packageName: pkgName,
      packageVersion: pkgVersion,
      ecosystem,
      licenseId,
      riskCategory: risk.riskCategory,
      flaggedForReview: risk.flaggedForReview,
    });
  }

  return {
    scannerName: 'CYCLONEDX',
    scannerVersion: String(doc.specVersion ?? '1.5'),
    scanScope: 'sbom-license-inventory',
    findings: [],
    sbom: {
      format: 'CYCLONEDX_JSON',
      componentCount: components.length,
      licenseItems,
      disclaimer:
        'Automated SBOM & license classification flags copyleft or unknown licenses for human review only. This is NOT legal advice.',
    },
    coverageNote: `CycloneDX SBOM parsed (${components.length} components).`,
  };
}

/**
 * Parses `dart analyze --format=json` output.
 * Explicitly distinguishes compiler/linter diagnostics (`isSecurityFinding: false`, `LINT_ANALYSIS`)
 * from security-focused lint rules so teams do not mistake lint cleanliness for security coverage.
 */
export function parseDartAnalyzeJson(
  payload: unknown,
  repositoryKey: string,
  dartVersion = '3.x',
): NormalizedReportOutput {
  if (!payload || typeof payload !== 'object' || !Array.isArray((payload as Record<string, unknown>).diagnostics)) {
    throw new ReportValidationError('dart analyze JSON must contain a diagnostics array.');
  }

  const doc = payload as { diagnostics: Array<Record<string, unknown>> };
  const SECURITY_LINT_CODES = new Set([
    'unsafe_html',
    'avoid_web_libraries_in_flutter',
    'use_build_context_synchronously',
  ]);

  const findings: NormalizedFindingInput[] = doc.diagnostics.map((d) => {
    const code = String(d.code ?? 'dart_diagnostic');
    const sevRaw = String(d.severity ?? 'INFO').toUpperCase();
    const isSecurity = SECURITY_LINT_CODES.has(code);
    const loc = (d.location as Record<string, unknown> | undefined) ?? {};
    const filePath = normalizeRepoPath(typeof loc.file === 'string' ? loc.file : null);
    const range = (loc.range as Record<string, unknown> | undefined) ?? {};
    const start = (range.start as Record<string, unknown> | undefined) ?? {};
    const lineStart = typeof start.line === 'number' ? start.line : null;

    const severity: Severity =
      sevRaw === 'ERROR' ? 'HIGH' : sevRaw === 'WARNING' ? 'MEDIUM' : 'LOW';

    return {
      fingerprint: computeFindingFingerprint({
        repositoryKey,
        scannerName: 'DART_ANALYZE',
        ruleId: code,
        filePath,
        lineStart,
      }),
      scannerName: 'DART_ANALYZE',
      category: isSecurity ? 'SAST' : 'LINT_ANALYSIS',
      isSecurityFinding: isSecurity,
      ruleId: code,
      title: `[Dart ${isSecurity ? 'Security Lint' : 'Compiler/Linter'}] ${code}`,
      description: redactText(String(d.problemMessage ?? d.message ?? `Dart analyzer reported ${code}`)),
      remediationGuidance: redactText(
        String(d.correctionMessage ?? 'Address the Dart analyzer diagnostic in the referenced file and re-run `dart analyze`.'),
      ),
      severity: isSecurity ? severity : sevRaw === 'ERROR' ? 'MEDIUM' : 'LOW',
      confidence: 'HIGH',
      filePath: filePath || null,
      lineStart,
      lineEnd: lineStart,
      fixAvailable: false,
      references: [`https://dart.dev/tools/diagnostic-messages#${code}`],
      rawEvidenceRedacted: redactUnknown({
        code,
        severity: sevRaw,
        type: d.type,
        filePath,
        lineStart,
        isSecurityFinding: isSecurity,
      }) as Record<string, unknown>,
    };
  });

  return {
    scannerName: 'DART_ANALYZE',
    scannerVersion: dartVersion,
    scanScope: 'dart-static-analyzer',
    findings,
    coverageNote:
      'Dart static type & lint analysis (`dart analyze`). Compiler/linter issues are tagged LINT_ANALYSIS separately from security findings.',
    unsupportedNote:
      'GAP: Does not cover native Android (Kotlin/Java/Gradle), iOS (Swift/ObjC/Xcode signing), or runtime mobile security testing.',
  };
}

/**
 * Parses `dart pub outdated --json` / `flutter pub outdated --json` to surface outdated packages
 * alongside Trivy `pubspec.lock` CVE scanning.
 */
export function parseDartPubOutdatedJson(
  payload: unknown,
  repositoryKey: string,
  dartVersion = '3.x',
): NormalizedReportOutput {
  if (!payload || typeof payload !== 'object' || !Array.isArray((payload as Record<string, unknown>).packages)) {
    throw new ReportValidationError('dart pub outdated JSON must contain a packages array.');
  }

  const doc = payload as { packages: Array<Record<string, unknown>> };
  const findings: NormalizedFindingInput[] = [];

  for (const pkg of doc.packages) {
    const name = String(pkg.package ?? '');
    if (!name) continue;
    const current = (pkg.current as Record<string, unknown> | undefined)?.version as string | undefined;
    const resolvable = (pkg.resolvable as Record<string, unknown> | undefined)?.version as string | undefined;
    const latest = (pkg.latest as Record<string, unknown> | undefined)?.version as string | undefined;
    if (!current || !resolvable || current === resolvable) continue;

    findings.push({
      fingerprint: computeFindingFingerprint({
        repositoryKey,
        scannerName: 'DART_PUB',
        ruleId: 'pub-outdated-dependency',
        filePath: 'pubspec.lock',
        packageName: name,
      }),
      scannerName: 'DART_PUB',
      category: 'LINT_ANALYSIS',
      isSecurityFinding: false,
      ruleId: 'pub-outdated-dependency',
      title: `Outdated Dart package: ${name} (${current} -> ${resolvable})`,
      description: `Package "${name}" is at ${current}, while ${resolvable} is resolvable (latest: ${latest ?? resolvable}). Combine with Trivy pubspec.lock scanning for CVE checks.`,
      remediationGuidance: `Review changelog and run \`dart pub upgrade ${name}\` (or \`flutter pub upgrade ${name}\`) if compatible.`,
      severity: 'INFO',
      confidence: 'HIGH',
      filePath: 'pubspec.lock',
      packageName: name,
      packageVersion: current,
      fixedVersion: resolvable,
      fixAvailable: true,
      references: [`https://pub.dev/packages/${name}`],
      rawEvidenceRedacted: {
        package: name,
        current,
        resolvable,
        latest: latest ?? null,
      },
    });
  }

  return {
    scannerName: 'DART_PUB',
    scannerVersion: dartVersion,
    scanScope: 'dart-pub-dependencies',
    findings,
    coverageNote: 'Dart/Flutter dependency freshness check via `dart pub outdated --json`.',
    unsupportedNote:
      'GAP: Freshness check alone is not a CVE database; pair with Trivy scanning `pubspec.lock` for known CVEs.',
  };
}

/**
 * Parses `actionlint -format '{{json .}}'` JSON output and maps workflow syntax/expression issues to `PIPELINE`.
 */
export function parseActionlintJson(
  payload: unknown,
  repositoryKey: string,
  scannerVersion = '1.7.12',
  workspacePrefix?: string,
): NormalizedReportOutput {
  if (!Array.isArray(payload)) {
    throw new ReportValidationError('Actionlint JSON report must be an array.');
  }

  const findings: NormalizedFindingInput[] = payload
    .filter((item): item is Record<string, unknown> => Boolean(item && typeof item === 'object'))
    .map((item) => {
      const kind = String(item.kind ?? 'workflow-lint');
      const ruleId = `actionlint/${kind}`;
      const rawFile = stripWorkspacePrefix(
        typeof item.filepath === 'string' ? item.filepath : '',
        workspacePrefix,
      );
      const filePath = normalizeRepoPath(rawFile);
      const lineStart = typeof item.line === 'number' ? item.line : null;
      const msg = redactText(String(item.message ?? 'GitHub Actions workflow issue'));
      const isInjection = kind === 'expression' && msg.toLowerCase().includes('untrusted');

      return {
        fingerprint: computeFindingFingerprint({
          repositoryKey,
          scannerName: 'ACTIONLINT',
          ruleId,
          filePath,
          lineStart,
        }),
        scannerName: 'ACTIONLINT',
        category: 'PIPELINE',
        isSecurityFinding: true,
        ruleId,
        title: `${ruleId}: ${msg.slice(0, 120)}`,
        description: msg,
        remediationGuidance: resolvePipelineRemediation(ruleId),
        severity: isInjection ? 'HIGH' : kind === 'expression' ? 'MEDIUM' : 'LOW',
        confidence: 'HIGH',
        filePath: filePath || null,
        lineStart,
        lineEnd: lineStart,
        fixAvailable: false,
        references: ['https://github.com/rhysd/actionlint'],
        rawEvidenceRedacted: redactUnknown({
          kind,
          filepath: filePath,
          line: lineStart,
          column: item.column ?? null,
          snippet: item.snippet ?? null,
        }) as Record<string, unknown>,
      };
    });

  return {
    scannerName: 'ACTIONLINT',
    scannerVersion,
    rulesetVersion: 'actionlint-default',
    scanScope: 'cicd-pipeline-workflows',
    findings,
    coverageNote: 'GitHub Actions workflow syntax, runner label, and script injection static check via actionlint.',
    unsupportedNote: 'Actionlint checks workflow files under .github/workflows and does not inspect Dockerfile or IaC manifests.',
  };
}
