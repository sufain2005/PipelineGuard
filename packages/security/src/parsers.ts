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
  scannerVersion = '8.24.0',
): NormalizedReportOutput {
  if (!Array.isArray(payload)) {
    throw new ReportValidationError('Gitleaks JSON report must be an array of findings.');
  }

  const findings: NormalizedFindingInput[] = payload.map((item) => {
    const rec = (item && typeof item === 'object' ? item : {}) as Record<string, unknown>;
    const ruleId = String(rec.RuleID ?? rec.ruleId ?? 'gitleaks-secret');
    const filePath = normalizeRepoPath(typeof rec.File === 'string' ? rec.File : null);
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

export function parseSarifReport(
  payload: unknown,
  repositoryKey: string,
  scannerHint: ScannerName = 'SEMGREP',
): NormalizedReportOutput {
  if (!payload || typeof payload !== 'object' || !Array.isArray((payload as Record<string, unknown>).runs)) {
    throw new ReportValidationError('SARIF report must contain a runs array.');
  }

  const doc = payload as { runs: Array<Record<string, unknown>> };
  const findings: NormalizedFindingInput[] = [];
  let scannerName: ScannerName = scannerHint;
  let scannerVersion = 'unknown';

  for (const run of doc.runs) {
    const tool = (run.tool as Record<string, unknown> | undefined)?.driver as Record<string, unknown> | undefined;
    const toolName = String(tool?.name ?? '').toLowerCase();
    if (toolName.includes('gitleaks')) scannerName = 'GITLEAKS';
    else if (toolName.includes('trivy')) scannerName = 'TRIVY';
    else if (toolName.includes('semgrep')) scannerName = 'SEMGREP';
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
      const filePath = normalizeRepoPath(
        ((phys?.artifactLocation as Record<string, unknown> | undefined)?.uri as string | undefined) ?? null,
      );
      const region = phys?.region as Record<string, unknown> | undefined;
      const lineStart = typeof region?.startLine === 'number' ? region.startLine : null;
      const lineEnd = typeof region?.endLine === 'number' ? region.endLine : lineStart;

      const props = (ruleDef?.properties as Record<string, unknown> | undefined) ?? {};
      const severity = mapSeverity(props['security-severity'] ? (Number(props['security-severity']) >= 9 ? 'CRITICAL' : Number(props['security-severity']) >= 7 ? 'HIGH' : Number(props['security-severity']) >= 4 ? 'MEDIUM' : 'LOW') : res.level);
      const category: FindingCategory = scannerName === 'GITLEAKS' ? 'SECRET' : scannerName === 'TRIVY' ? 'CONTAINER_IAC' : 'SAST';

      const helpText = redactText(
        String((ruleDef?.help as Record<string, unknown> | undefined)?.text ?? 'Review flagged pattern and apply secure coding guidance for this rule.'),
      );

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
    rulesetVersion: scannerName === 'SEMGREP' ? 'semgrep-ce-rules' : null,
    scanScope: scannerName === 'GITLEAKS' ? 'repository-secrets' : 'static-analysis',
    findings,
    coverageNote:
      scannerName === 'SEMGREP'
        ? 'Semgrep CE single-file and intra-file SAST rules (JS/TS, YAML, Dockerfile).'
        : 'SARIF 2.1.0 normalised scanner results.',
    unsupportedNote:
      scannerName === 'SEMGREP'
        ? 'Semgrep CE does not perform cross-file taint analysis and has no Dart/Flutter parser.'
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

        findings.push({
          fingerprint: computeFindingFingerprint({
            repositoryKey,
            scannerName: 'TRIVY',
            ruleId,
            filePath: target,
            lineStart,
          }),
          scannerName: 'TRIVY',
          category: 'CONTAINER_IAC',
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
