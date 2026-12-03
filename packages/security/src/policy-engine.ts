import { parse as parseYaml } from 'yaml';
import {
  PolicyRuleConfigSchema,
  type FindingCategory,
  type FindingLifecycle,
  type FindingStatus,
  type PolicyOutcome,
  type PolicyRuleConfig,
  type Provenance,
  type ScannerName,
  type Severity,
} from '@pipelineguard/shared';

export interface PolicyFindingSnapshot {
  id: string;
  fingerprint: string;
  scannerName: ScannerName;
  category: FindingCategory;
  isSecurityFinding: boolean;
  ruleId: string;
  severity: Severity;
  status: FindingStatus;
  lifecycleState: FindingLifecycle;
  filePath?: string | null;
  fixAvailable: boolean;
  firstSeenAt: Date;
}

export interface PolicyExceptionSnapshot {
  id: string;
  findingId?: string | null;
  ruleId?: string | null;
  scope: 'FINDING' | 'RULE' | 'PATH';
  scopeValue: string;
  status: 'PENDING' | 'APPROVED' | 'REJECTED' | 'EXPIRED' | 'REVOKED';
  expiresAt: Date;
}

export interface ScannerExecutionSnapshot {
  scannerName: ScannerName;
  status: 'QUEUED' | 'RUNNING' | 'SUCCEEDED' | 'FAILED' | 'INCOMPLETE';
}

export interface PolicyEvaluationInput {
  policy: PolicyRuleConfig;
  provenance: Provenance;
  scanStatus: 'QUEUED' | 'RUNNING' | 'SUCCEEDED' | 'FAILED' | 'INCOMPLETE';
  executions: ScannerExecutionSnapshot[];
  findings: PolicyFindingSnapshot[];
  baselineFingerprints: ReadonlySet<string>;
  exceptions: PolicyExceptionSnapshot[];
  now?: Date;
  candidatePrPolicyDetected?: boolean;
}

export interface PolicyRuleCheckResult {
  rule: string;
  outcome: PolicyOutcome;
  message: string;
  matchedFindingIds?: string[];
}

export interface PolicyEvaluationResult {
  outcome: PolicyOutcome;
  summary: string;
  ruleResults: PolicyRuleCheckResult[];
  expiredExceptionIds: string[];
}

export function parsePolicyYaml(yamlText: string): PolicyRuleConfig {
  const raw = parseYaml(yamlText);
  return PolicyRuleConfigSchema.parse(raw);
}

function isFindingCoveredByException(
  finding: PolicyFindingSnapshot,
  activeExceptions: PolicyExceptionSnapshot[],
): boolean {
  for (const exc of activeExceptions) {
    if (exc.scope === 'FINDING' && exc.findingId === finding.id) return true;
    if (exc.scope === 'RULE' && exc.scopeValue === finding.ruleId) return true;
    if (exc.scope === 'PATH' && finding.filePath && finding.filePath.startsWith(exc.scopeValue)) return true;
  }
  return false;
}

export function evaluatePolicy(input: PolicyEvaluationInput): PolicyEvaluationResult {
  const now = input.now ?? new Date();
  const ruleResults: PolicyRuleCheckResult[] = [];

  // Identify expired exceptions so caller can persist EXPIRED state
  const expiredExceptionIds = input.exceptions
    .filter((e) => e.status === 'APPROVED' && e.expiresAt.getTime() <= now.getTime())
    .map((e) => e.id);

  const activeExceptions = input.exceptions.filter(
    (e) => e.status === 'APPROVED' && e.expiresAt.getTime() > now.getTime(),
  );

  // 1. Provenance guard: Demo imports cannot enforce or pass a trusted gate
  if (input.provenance === 'DEMO_IMPORT') {
    ruleResults.push({
      rule: 'provenance-verification',
      outcome: 'INCOMPLETE',
      message:
        'Demo / manually imported reports cannot satisfy enforcement checks. Only VERIFIED_CI runs are eligible.',
    });
  }

  // 2. Policy tamper guard: PR-supplied candidate config cannot override org/project approved policy
  if (input.candidatePrPolicyDetected) {
    ruleResults.push({
      rule: 'policy-tamper-protection',
      outcome: 'PASS',
      message:
        'PR candidate policy modifications were ignored; evaluation strictly used the approved server-side PolicyVersion.',
    });
  }

  // 3. Scan execution health & required scanner coverage
  if (input.scanStatus === 'FAILED') {
    ruleResults.push({
      rule: 'scan-execution-status',
      outcome: 'ERROR',
      message: 'Scan run failed before completing scanner executions.',
    });
  } else if (input.scanStatus !== 'SUCCEEDED') {
    ruleResults.push({
      rule: 'scan-execution-status',
      outcome: 'INCOMPLETE',
      message: `Scan run status is ${input.scanStatus}; missing evidence cannot become PASS.`,
    });
  }

  const succeededScanners = new Set(
    input.executions.filter((e) => e.status === 'SUCCEEDED').map((e) => e.scannerName),
  );
  const failedScanners = input.executions.filter((e) => e.status === 'FAILED').map((e) => e.scannerName);
  const missingRequired = input.policy.requiredScanners.filter((s) => !succeededScanners.has(s));

  if (failedScanners.length > 0) {
    ruleResults.push({
      rule: 'scanner-health',
      outcome: 'ERROR',
      message: `Scanner execution failed: ${failedScanners.join(', ')}.`,
    });
  } else if (missingRequired.length > 0) {
    ruleResults.push({
      rule: 'required-scanner-coverage',
      outcome: 'INCOMPLETE',
      message: `Missing required scanner coverage: ${missingRequired.join(', ')}.`,
    });
  } else {
    ruleResults.push({
      rule: 'required-scanner-coverage',
      outcome: 'PASS',
      message: `All required scanners succeeded (${input.policy.requiredScanners.join(', ')}).`,
    });
  }

  // Filter active blocking candidates (ignore non-security lint diagnostics, resolved, false positives, baselined, and valid exceptions)
  const blockingCandidates = input.findings.filter((f) => {
    if (!f.isSecurityFinding) return false;
    if (f.status === 'RESOLVED' || f.status === 'FALSE_POSITIVE' || f.status === 'ACCEPTED_RISK') return false;
    if (input.baselineFingerprints.has(f.fingerprint)) return false;
    if (isFindingCoveredByException(f, activeExceptions)) return false;
    return true;
  });

  // 4. Secret detection rule
  if (input.policy.failOnSecrets) {
    const secrets = blockingCandidates.filter((f) => f.category === 'SECRET');
    if (secrets.length > 0) {
      ruleResults.push({
        rule: 'fail-on-secrets',
        outcome: 'FAIL',
        message: `${secrets.length} unapproved secret finding(s) detected.`,
        matchedFindingIds: secrets.map((s) => s.id),
      });
    } else {
      ruleResults.push({
        rule: 'fail-on-secrets',
        outcome: 'PASS',
        message: 'No active unapproved secrets detected.',
      });
    }
  }

  // 5. Fail on new/reopened high/critical findings
  const targetSeverities = new Set(input.policy.failOnNewSeverities);
  const newSevere = blockingCandidates.filter((f) => {
    if (!targetSeverities.has(f.severity)) return false;
    if (f.lifecycleState !== 'NEW' && f.lifecycleState !== 'REOPENED') return false;
    if (
      input.policy.requireFixAvailableToFailDeps &&
      f.category === 'DEPENDENCY_VULN' &&
      !f.fixAvailable
    ) {
      return false;
    }
    return true;
  });

  if (newSevere.length > 0) {
    ruleResults.push({
      rule: 'fail-on-new-severity',
      outcome: 'FAIL',
      message: `${newSevere.length} new/reopened ${Array.from(targetSeverities).join('/')} security finding(s) violate policy.`,
      matchedFindingIds: newSevere.map((f) => f.id),
    });
  } else {
    ruleResults.push({
      rule: 'fail-on-new-severity',
      outcome: 'PASS',
      message: 'No new/reopened findings match failing severity thresholds.',
    });
  }

  // 6. Maximum accepted finding age (SLA)
  if (input.policy.maxAcceptedFindingAgeDays !== null) {
    const maxAgeMs = input.policy.maxAcceptedFindingAgeDays * 86_400_000;
    const overdue = blockingCandidates.filter(
      (f) => now.getTime() - f.firstSeenAt.getTime() > maxAgeMs && (f.severity === 'CRITICAL' || f.severity === 'HIGH'),
    );
    if (overdue.length > 0) {
      ruleResults.push({
        rule: 'max-finding-age-sla',
        outcome: 'FAIL',
        message: `${overdue.length} HIGH/CRITICAL finding(s) exceeded ${input.policy.maxAcceptedFindingAgeDays}-day SLA.`,
        matchedFindingIds: overdue.map((f) => f.id),
      });
    } else {
      ruleResults.push({
        rule: 'max-finding-age-sla',
        outcome: 'PASS',
        message: `All active HIGH/CRITICAL findings are within ${input.policy.maxAcceptedFindingAgeDays}-day SLA.`,
      });
    }
  }

  // Aggregate final deterministic outcome: FAIL > ERROR > INCOMPLETE > PASS
  let outcome: PolicyOutcome = 'PASS';
  if (ruleResults.some((r) => r.outcome === 'FAIL')) outcome = 'FAIL';
  else if (ruleResults.some((r) => r.outcome === 'ERROR')) outcome = 'ERROR';
  else if (ruleResults.some((r) => r.outcome === 'INCOMPLETE')) outcome = 'INCOMPLETE';

  const summary =
    outcome === 'PASS'
      ? `Policy "${input.policy.name}" PASSED (${ruleResults.length} checks).`
      : `Policy "${input.policy.name}" returned ${outcome}: ` +
        ruleResults
          .filter((r) => r.outcome !== 'PASS')
          .map((r) => r.message)
          .join(' ');

  return {
    outcome,
    summary,
    ruleResults,
    expiredExceptionIds,
  };
}
