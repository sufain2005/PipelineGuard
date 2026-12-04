import { appendAuditLog, prisma, type Prisma, type Provenance, type ScannerName } from '@pipelineguard/db';
import {
  computeFindingLifecycleTransitions,
  computeSeveritySlaDueDate,
  decryptSecret,
  evaluatePolicy,
  exchangeInstallationToken,
  fetchWorkflowRunReportsArchive,
  parseActionlintJson,
  parseCycloneDxSbom,
  parseDartAnalyzeJson,
  parseDartPubOutdatedJson,
  parseGitleaksJson,
  parsePolicyYaml,
  parseSarifReport,
  parseTrivyJson,
  publishGitHubCheckRun,
  signGitHubAppJwt,
  validateJsonReportStructure,
  validateReportSchemaByFormat,
  verifyGitHubRepoAccess,
  type NormalizedReportOutput,
} from '@pipelineguard/security';
import { logSafe, type PolicyOutcome, type PolicyRuleConfig } from '@pipelineguard/shared';
import { executeIsolatedScans, type ScannerExecutionOutput } from './scanner-runner.js';

export type SupportedReportFormat =
  | 'GITLEAKS_JSON'
  | 'SARIF'
  | 'TRIVY_JSON'
  | 'CYCLONEDX_JSON'
  | 'DART_ANALYZE_JSON'
  | 'DART_PUB_OUTDATED_JSON'
  | 'ACTIONLINT_JSON';

export interface IngestReportJobPayload {
  scanRunId: string;
  repositoryId: string;
  repositoryFullName: string;
  commitSha: string;
  branch: string;
  pullRequestNumber?: number | null;
  provenance: Provenance;
  isDemo: boolean;
  reports: Array<{
    format: SupportedReportFormat;
    scannerHint?: ScannerName;
    content: unknown;
  }>;
}

export function parseReportByFormat(
  format: SupportedReportFormat,
  content: unknown,
  repositoryFullName: string,
  scannerHint?: ScannerName,
): NormalizedReportOutput {
  // Re-validate size, depth, and strict schema even if pre-parsed JSON was passed
  const serialized = typeof content === 'string' ? content : JSON.stringify(content);
  const parsed = validateJsonReportStructure(serialized);
  validateReportSchemaByFormat(format, parsed);

  switch (format) {
    case 'GITLEAKS_JSON':
      return parseGitleaksJson(parsed, repositoryFullName);
    case 'SARIF':
      return parseSarifReport(parsed, repositoryFullName, scannerHint ?? 'SEMGREP');
    case 'TRIVY_JSON':
      return parseTrivyJson(parsed, repositoryFullName);
    case 'CYCLONEDX_JSON':
      return parseCycloneDxSbom(parsed, repositoryFullName);
    case 'DART_ANALYZE_JSON':
      return parseDartAnalyzeJson(parsed, repositoryFullName);
    case 'DART_PUB_OUTDATED_JSON':
      return parseDartPubOutdatedJson(parsed, repositoryFullName);
    case 'ACTIONLINT_JSON':
      return parseActionlintJson(parsed, repositoryFullName);
  }
}

export interface PersistedExecutionInput {
  scannerName: ScannerName;
  scannerVersion: string;
  rulesetVersion?: string | null;
  vulnDbVersion?: string | null;
  exitCode?: number | null;
  executionMode?: string | null;
  status: 'SUCCEEDED' | 'FAILED';
  durationMs?: number | null;
  startedAt?: Date;
  completedAt?: Date;
  errorMessage?: string | null;
  normalized?: NormalizedReportOutput;
}

export async function persistScanExecutionResults(
  scanRun: {
    id: string;
    organisationId: string;
    projectId: string;
    repositoryId: string;
    commitSha: string;
    branch: string;
    pullRequestNumber: number | null;
    provenance: Provenance;
    isDemo: boolean;
    repository: { fullName: string; defaultBranch: string };
  },
  executions: PersistedExecutionInput[],
) {
  let anyScannerError = false;
  const succeededScanners = new Set<ScannerName>();
  const incomingFindingsByFp = new Map<
    string,
    {
      finding: NormalizedReportOutput['findings'][number];
      scannerExecutionId: string;
    }
  >();

  for (const execItem of executions) {
    if (execItem.status === 'FAILED' || !execItem.normalized) {
      anyScannerError = true;
      await prisma.scannerExecution.create({
        data: {
          scanRunId: scanRun.id,
          scannerName: execItem.scannerName,
          scannerVersion: execItem.scannerVersion,
          rulesetVersion: execItem.rulesetVersion ?? null,
          vulnDbVersion: execItem.vulnDbVersion ?? null,
          scanScope: 'isolated-scanner-exec',
          targetEcosystem: 'MIXED',
          status: 'FAILED',
          exitCode: execItem.exitCode ?? 1,
          executionMode: execItem.executionMode ?? null,
          durationMs: execItem.durationMs ?? null,
          errorMessage: execItem.errorMessage ?? 'Scanner failed',
          startedAt: execItem.startedAt ?? new Date(),
          completedAt: execItem.completedAt ?? new Date(),
        },
      });
      continue;
    }

    const output = execItem.normalized;
    const execution = await prisma.scannerExecution.create({
      data: {
        scanRunId: scanRun.id,
        scannerName: output.scannerName,
        scannerVersion: output.scannerVersion,
        rulesetVersion: execItem.rulesetVersion ?? output.rulesetVersion ?? null,
        vulnDbVersion: execItem.vulnDbVersion ?? output.vulnDbVersion ?? null,
        scanScope: output.scanScope,
        targetEcosystem:
          output.scannerName === 'DART_ANALYZE' || output.scannerName === 'DART_PUB'
            ? 'FLUTTER_DART'
            : 'JS_TS',
        status: 'SUCCEEDED',
        exitCode: execItem.exitCode ?? 0,
        executionMode: execItem.executionMode ?? null,
        findingCount: output.findings.length,
        durationMs: execItem.durationMs ?? null,
        coverageNote: output.coverageNote,
        unsupportedNote: output.unsupportedNote ?? null,
        startedAt: execItem.startedAt ?? new Date(),
        completedAt: execItem.completedAt ?? new Date(),
      },
    });

    succeededScanners.add(output.scannerName);

    for (const f of output.findings) {
      if (!incomingFindingsByFp.has(f.fingerprint)) {
        incomingFindingsByFp.set(f.fingerprint, {
          finding: f,
          scannerExecutionId: execution.id,
        });
      }
    }

    if (output.sbom) {
      const flaggedCount = output.sbom.licenseItems.filter((l) => l.flaggedForReview).length;
      await prisma.sbomSnapshot.create({
        data: {
          scanRunId: scanRun.id,
          repositoryId: scanRun.repositoryId,
          format: output.sbom.format,
          componentCount: output.sbom.componentCount,
          licenseFlagsCount: flaggedCount,
          summaryJson: { disclaimer: output.sbom.disclaimer } as Prisma.InputJsonValue,
          isDemo: scanRun.isDemo,
          licenseItems: {
            createMany: {
              data: output.sbom.licenseItems.map((item) => ({
                packageName: item.packageName,
                packageVersion: item.packageVersion,
                ecosystem: item.ecosystem,
                licenseId: item.licenseId,
                riskCategory: item.riskCategory,
                flaggedForReview: item.flaggedForReview,
              })),
            },
          },
        },
      });
    }
  }

  const existingFindings = await prisma.finding.findMany({
    where: {
      repositoryId: scanRun.repositoryId,
      isDemo: scanRun.isDemo,
    },
    select: {
      id: true,
      fingerprint: true,
      scannerName: true,
      status: true,
      lifecycleState: true,
      dueDate: true,
    },
  });

  const isComparableScope =
    !anyScannerError &&
    (scanRun.branch === scanRun.repository.defaultBranch || scanRun.pullRequestNumber == null);

  const lifecyclePlan = computeFindingLifecycleTransitions(
    existingFindings,
    new Set(incomingFindingsByFp.keys()),
    {
      scanSucceeded: !anyScannerError && succeededScanners.size > 0,
      isComparableScope,
      scannersSucceeded: succeededScanners,
    },
  );

  const now = new Date();
  const existingByFp = new Map(existingFindings.map((f) => [f.fingerprint, f]));

  for (const [, entry] of incomingFindingsByFp.entries()) {
    const f = entry.finding;
    const existing = existingByFp.get(f.fingerprint);

    let findingId: string;
    if (!existing) {
      const created = await prisma.finding.create({
        data: {
          organisationId: scanRun.organisationId,
          projectId: scanRun.projectId,
          repositoryId: scanRun.repositoryId,
          fingerprint: f.fingerprint,
          scannerName: f.scannerName,
          category: f.category,
          isSecurityFinding: f.isSecurityFinding,
          ruleId: f.ruleId,
          title: f.title,
          description: f.description,
          remediationGuidance: f.remediationGuidance,
          severity: f.severity,
          confidence: f.confidence,
          filePath: f.filePath ?? null,
          lineStart: f.lineStart ?? null,
          lineEnd: f.lineEnd ?? null,
          packageName: f.packageName ?? null,
          packageVersion: f.packageVersion ?? null,
          fixedVersion: f.fixedVersion ?? null,
          fixAvailable: f.fixAvailable,
          exploitabilityRef: f.exploitabilityRef ?? null,
          referencesJson: f.references as Prisma.InputJsonValue,
          status: 'OPEN',
          lifecycleState: 'NEW',
          firstSeenAt: now,
          lastSeenAt: now,
          dueDate: f.isSecurityFinding ? computeSeveritySlaDueDate(f.severity, now) : null,
          provenance: scanRun.provenance,
          isDemo: scanRun.isDemo,
        },
      });
      findingId = created.id;
    } else {
      const shouldReopen = existing.status === 'RESOLVED';
      await prisma.finding.update({
        where: { id: existing.id },
        data: {
          lastSeenAt: now,
          ...(existing.dueDate == null && f.isSecurityFinding
            ? { dueDate: computeSeveritySlaDueDate(f.severity, now) }
            : {}),
          ...(shouldReopen
            ? { status: 'REOPENED', lifecycleState: 'REOPENED', resolvedAt: null }
            : existing.status === 'OPEN' || existing.status === 'IN_PROGRESS' || existing.status === 'REOPENED'
              ? { lifecycleState: 'EXISTING' }
              : {}),
        },
      });
      findingId = existing.id;
    }

    await prisma.findingOccurrence.create({
      data: {
        findingId,
        scanRunId: scanRun.id,
        scannerExecutionId: entry.scannerExecutionId,
        commitSha: scanRun.commitSha,
        pullRequestNumber: scanRun.pullRequestNumber ?? null,
        filePath: f.filePath ?? null,
        lineStart: f.lineStart ?? null,
        lineEnd: f.lineEnd ?? null,
        packageName: f.packageName ?? null,
        packageVersion: f.packageVersion ?? null,
        rawEvidenceRedactedJson: f.rawEvidenceRedacted as Prisma.InputJsonValue,
      },
    });
  }

  if (lifecyclePlan.toResolve.length > 0) {
    await prisma.finding.updateMany({
      where: { id: { in: lifecyclePlan.toResolve } },
      data: { status: 'RESOLVED', lifecycleState: 'RESOLVED', resolvedAt: now },
    });
  }

  const finalScanStatus = anyScannerError
    ? succeededScanners.size > 0
      ? 'INCOMPLETE'
      : 'FAILED'
    : 'SUCCEEDED';

  await prisma.scanRun.update({
    where: { id: scanRun.id },
    data: {
      status: finalScanStatus,
      completedAt: now,
    },
  });

  await prisma.durableJob.upsert({
    where: { idempotencyKey: `eval:${scanRun.id}` },
    create: {
      organisationId: scanRun.organisationId,
      type: 'EVALUATE_POLICY',
      idempotencyKey: `eval:${scanRun.id}`,
      payloadJson: { scanRunId: scanRun.id },
    },
    update: {},
  });
}

export async function runRealScannersOnScanRun(
  scanRunId: string,
  target: { localPath?: string; gitUrl?: string },
) {
  const scanRun = await prisma.scanRun.findUnique({
    where: { id: scanRunId },
    include: { repository: true },
  });
  if (!scanRun) throw new Error(`ScanRun ${scanRunId} not found`);

  await prisma.scanRun.update({
    where: { id: scanRun.id },
    data: { status: 'RUNNING', startedAt: new Date() },
  });

  const execOutputs: ScannerExecutionOutput[] = await executeIsolatedScans({
    repositoryFullName: scanRun.repository.fullName,
    localPath: target.localPath,
    gitUrl: target.gitUrl,
    commitSha: scanRun.commitSha,
  });

  await persistScanExecutionResults(scanRun, execOutputs);
  await handleEvaluatePolicyJob(scanRun.id);
}

export async function handleIngestReportJob(payload: IngestReportJobPayload) {
  const scanRun = await prisma.scanRun.findUnique({
    where: { id: payload.scanRunId },
    include: { repository: true },
  });
  if (!scanRun) {
    throw new Error(`ScanRun ${payload.scanRunId} not found`);
  }

  await prisma.scanRun.update({
    where: { id: scanRun.id },
    data: { status: 'RUNNING', startedAt: scanRun.startedAt ?? new Date() },
  });

  const execInputs: PersistedExecutionInput[] = [];
  for (const r of payload.reports) {
    const startedAt = new Date();
    try {
      const normalized = parseReportByFormat(
        r.format,
        r.content,
        payload.repositoryFullName,
        r.scannerHint,
      );
      const completedAt = new Date();
      execInputs.push({
        scannerName: normalized.scannerName,
        scannerVersion: normalized.scannerVersion,
        rulesetVersion: normalized.rulesetVersion,
        vulnDbVersion: normalized.vulnDbVersion,
        exitCode: 0,
        executionMode: 'CI_REPORT_INGEST',
        status: 'SUCCEEDED',
        durationMs: completedAt.getTime() - startedAt.getTime(),
        startedAt,
        completedAt,
        normalized,
      });
    } catch (err) {
      execInputs.push({
        scannerName: r.scannerHint ?? 'TRIVY',
        scannerVersion: 'unknown',
        exitCode: 1,
        executionMode: 'CI_REPORT_INGEST',
        status: 'FAILED',
        errorMessage: err instanceof Error ? err.message : 'Report parse error',
        startedAt,
        completedAt: new Date(),
      });
    }
  }

  await persistScanExecutionResults(scanRun, execInputs);
}

export async function handleEvaluatePolicyJob(scanRunId: string) {
  const scanRun = await prisma.scanRun.findUnique({
    where: { id: scanRunId },
    include: {
      repository: { include: { installation: true } },
      executions: true,
      occurrences: { include: { finding: true } },
    },
  });
  if (!scanRun) throw new Error(`ScanRun ${scanRunId} not found`);

  // Always prefer approved project-specific active policy, fallback to org-wide approved active policy
  const policyVersion =
    (await prisma.policyVersion.findFirst({
      where: {
        organisationId: scanRun.organisationId,
        projectId: scanRun.projectId,
        isApproved: true,
        isActive: true,
      },
      orderBy: { version: 'desc' },
    })) ??
    (await prisma.policyVersion.findFirst({
      where: {
        organisationId: scanRun.organisationId,
        projectId: null,
        isApproved: true,
        isActive: true,
      },
      orderBy: { version: 'desc' },
    }));

  if (!policyVersion) {
    await prisma.scanRun.update({
      where: { id: scanRun.id },
      data: { policyStatus: 'INCOMPLETE' },
    });
    return;
  }

  const policyConfig: PolicyRuleConfig = parsePolicyYaml(policyVersion.yamlContent);

  const baseline = await prisma.approvedBaseline.findFirst({
    where: {
      organisationId: scanRun.organisationId,
      projectId: scanRun.projectId,
      isActive: true,
    },
    orderBy: { createdAt: 'desc' },
  });
  const baselineFingerprints = new Set<string>(
    Array.isArray(baseline?.fingerprintsJson) ? (baseline.fingerprintsJson as string[]) : [],
  );

  const exceptions = await prisma.securityException.findMany({
    where: {
      organisationId: scanRun.organisationId,
      projectId: scanRun.projectId,
      status: 'APPROVED',
    },
  });

  // Deduplicate findings present in this scan run
  const uniqueFindingsMap = new Map(
    scanRun.occurrences.map((o) => [o.finding.id, o.finding]),
  );

  const evaluation = evaluatePolicy({
    policy: policyConfig,
    provenance: scanRun.provenance,
    scanStatus: scanRun.status,
    executions: scanRun.executions.map((e) => ({
      scannerName: e.scannerName,
      status: e.status === 'INCOMPLETE' ? 'INCOMPLETE' : e.status,
    })),
    findings: Array.from(uniqueFindingsMap.values()).map((f) => ({
      id: f.id,
      fingerprint: f.fingerprint,
      scannerName: f.scannerName,
      category: f.category,
      isSecurityFinding: f.isSecurityFinding,
      ruleId: f.ruleId,
      severity: f.severity,
      status: f.status,
      lifecycleState: f.lifecycleState,
      filePath: f.filePath,
      fixAvailable: f.fixAvailable,
      firstSeenAt: f.firstSeenAt,
    })),
    baselineFingerprints,
    exceptions: exceptions.map((e) => ({
      id: e.id,
      findingId: e.findingId,
      ruleId: e.ruleId,
      scope: e.scope,
      scopeValue: e.scopeValue,
      status: e.status,
      expiresAt: e.expiresAt,
    })),
  });

  if (evaluation.expiredExceptionIds.length > 0) {
    await prisma.securityException.updateMany({
      where: { id: { in: evaluation.expiredExceptionIds } },
      data: { status: 'EXPIRED' },
    });
  }

  const evaluationInputs = {
    provenance: scanRun.provenance,
    scanStatus: scanRun.status,
    executions: scanRun.executions.map((e) => ({
      scannerName: e.scannerName,
      scannerVersion: e.scannerVersion,
      status: e.status,
    })),
    findingCount: uniqueFindingsMap.size,
    baselineFingerprintsCount: baselineFingerprints.size,
    activeExceptionIds: exceptions
      .filter((e) => e.expiresAt.getTime() > Date.now())
      .map((e) => e.id),
    expiredExceptionIds: evaluation.expiredExceptionIds,
    evaluatedAt: new Date().toISOString(),
  };

  const evaluationRecord = await prisma.policyEvaluation.create({
    data: {
      scanRunId: scanRun.id,
      policyVersionId: policyVersion.id,
      outcome: evaluation.outcome,
      summary: evaluation.summary,
      inputsJson: evaluationInputs as unknown as Prisma.InputJsonValue,
      ruleResultsJson: evaluation.ruleResults as unknown as Prisma.InputJsonValue,
    },
  });

  await prisma.scanRun.update({
    where: { id: scanRun.id },
    data: { policyStatus: evaluation.outcome },
  });

  if (
    scanRun.repository.provider === 'GITHUB' &&
    scanRun.provenance === 'VERIFIED_CI' &&
    !scanRun.isDemo
  ) {
    const checkKey = `gh-check:${scanRun.id}:${evaluationRecord.id}`;
    await prisma.durableJob.upsert({
      where: { idempotencyKey: checkKey },
      create: {
        organisationId: scanRun.organisationId,
        type: 'PUBLISH_GITHUB_CHECK',
        idempotencyKey: checkKey,
        payloadJson: {
          scanRunId: scanRun.id,
          evaluationId: evaluationRecord.id,
          outcome: evaluation.outcome,
          summary: evaluation.summary,
        },
      },
      update: {},
    });
  }

  if (evaluation.outcome === 'FAIL' || evaluation.outcome === 'ERROR') {
    await prisma.notificationEvent.create({
      data: {
        organisationId: scanRun.organisationId,
        projectId: scanRun.projectId,
        channel: 'IN_APP',
        severity: evaluation.outcome === 'FAIL' ? 'CRITICAL' : 'HIGH',
        eventType: 'POLICY_GATE_FAILED',
        title: `Policy ${evaluation.outcome} on commit ${scanRun.commitSha.slice(0, 7)}`,
        body: evaluation.summary,
        status: 'SENT',
      },
    });

    // External webhook notifications are strictly OFF by default unless explicitly enabled
    const notifyConfig = await prisma.integrationConfig.findFirst({
      where: {
        organisationId: scanRun.organisationId,
        type: 'SLACK_WEBHOOK',
        isEnabled: true,
      },
    });
    if (notifyConfig) {
      await prisma.durableJob.upsert({
        where: { idempotencyKey: `notify:${scanRun.id}` },
        create: {
          organisationId: scanRun.organisationId,
          type: 'DISPATCH_NOTIFICATION',
          idempotencyKey: `notify:${scanRun.id}`,
          payloadJson: {
            organisationId: scanRun.organisationId,
            projectId: scanRun.projectId,
            title: `Policy ${evaluation.outcome} on ${scanRun.repository.fullName} (${scanRun.commitSha.slice(0, 7)})`,
            summary: evaluation.summary,
            severity: evaluation.outcome === 'FAIL' ? 'CRITICAL' : 'HIGH',
          },
        },
        update: {},
      });
    }
  }

  // Optional Sentinel Desk export — isolated job so export failure never alters scan verdict
  const sentinelConfig = await prisma.integrationConfig.findFirst({
    where: {
      organisationId: scanRun.organisationId,
      type: 'SENTINEL_DESK',
      isEnabled: true,
    },
  });
  if (sentinelConfig) {
    await prisma.durableJob.upsert({
      where: { idempotencyKey: `sentinel:${scanRun.id}` },
      create: {
        organisationId: scanRun.organisationId,
        type: 'EXPORT_SENTINEL_DESK',
        idempotencyKey: `sentinel:${scanRun.id}`,
        payloadJson: {
          scanRunId: scanRun.id,
          outcome: evaluation.outcome,
          summary: evaluation.summary,
        },
      },
      update: {},
    });
  }
}

export async function handleExportSentinelDeskJob(payload: {
  organisationId: string;
  scanRunId: string;
  outcome: string;
  summary: string;
}) {
  const cfg = await prisma.integrationConfig.findFirst({
    where: {
      organisationId: payload.organisationId,
      type: 'SENTINEL_DESK',
      isEnabled: true,
    },
  });
  if (!cfg) return;

  const publicCfg = (cfg.publicConfigJson ?? {}) as { endpointUrl?: string };
  if (!publicCfg.endpointUrl) {
    throw new Error('Sentinel Desk endpointUrl not configured');
  }

  let apiKey = '';
  if (cfg.encryptedSecretCiphertext && cfg.encryptedSecretIv && cfg.encryptedSecretTag && cfg.secretKeyVersion) {
    apiKey = decryptSecret({
      ciphertext: cfg.encryptedSecretCiphertext,
      iv: cfg.encryptedSecretIv,
      tag: cfg.encryptedSecretTag,
      keyVersion: cfg.secretKeyVersion,
    });
  }

  const res = await fetch(publicCfg.endpointUrl, {
    method: 'POST',
    headers: {
      'content-type': 'application/json',
      ...(apiKey ? { authorization: `Bearer ${apiKey}` } : {}),
    },
    body: JSON.stringify({
      source: 'PipelineGuard',
      scanRunId: payload.scanRunId,
      outcome: payload.outcome,
      summary: payload.summary,
      timestamp: new Date().toISOString(),
    }),
    signal: AbortSignal.timeout(8000),
  });

  if (!res.ok) {
    throw new Error(`Sentinel Desk returned HTTP ${res.status}`);
  }
}

async function resolveGitHubInstallationToken(
  organisationId: string,
  preferredInstallationId?: string | null,
  fetchImpl: typeof fetch = fetch,
): Promise<{ token: string; installationId: string }> {
  const appConfig = await prisma.integrationConfig.findFirst({
    where: { organisationId, type: 'GITHUB_APP', isEnabled: true },
    orderBy: { updatedAt: 'desc' },
  });
  const publicCfg = (appConfig?.publicConfigJson ?? {}) as {
    appId?: string;
    installationId?: string;
  };
  const appId = (publicCfg.appId || process.env.GITHUB_APP_ID || '').trim();

  let privateKey = process.env.GITHUB_APP_PRIVATE_KEY_BASE64 || '';
  if (
    appConfig?.encryptedSecretCiphertext &&
    appConfig.encryptedSecretIv &&
    appConfig.encryptedSecretTag &&
    appConfig.secretKeyVersion
  ) {
    privateKey = decryptSecret({
      ciphertext: appConfig.encryptedSecretCiphertext,
      iv: appConfig.encryptedSecretIv,
      tag: appConfig.encryptedSecretTag,
      keyVersion: appConfig.secretKeyVersion,
    });
  }

  const installationId = (preferredInstallationId || publicCfg.installationId || '').trim();
  if (!appId || !privateKey || !installationId) {
    throw new Error(
      'GitHub App credentials missing (configure App ID, private key, and installation ID in Integrations or env).',
    );
  }

  const appJwt = signGitHubAppJwt(appId, privateKey);
  const { token } = await exchangeInstallationToken(appJwt, installationId, fetchImpl);
  return { token, installationId };
}

export async function handlePublishGithubCheckJob(
  payload: { scanRunId: string; outcome?: PolicyOutcome; summary?: string },
  fetchImpl: typeof fetch = fetch,
) {
  const scanRun = await prisma.scanRun.findUnique({
    where: { id: payload.scanRunId },
    include: {
      repository: { include: { installation: true } },
      executions: true,
      occurrences: { include: { finding: true } },
      policyEvaluations: { orderBy: { evaluatedAt: 'desc' }, take: 1 },
    },
  });
  if (!scanRun) throw new Error(`ScanRun ${payload.scanRunId} not found`);
  if (scanRun.repository.provider !== 'GITHUB' || scanRun.provenance !== 'VERIFIED_CI') {
    return;
  }

  const { token } = await resolveGitHubInstallationToken(
    scanRun.organisationId,
    scanRun.repository.installation?.installationId,
    fetchImpl,
  );
  const access = await verifyGitHubRepoAccess(token, scanRun.repository.fullName, fetchImpl);
  if (!access.accessible) {
    throw new Error(access.error ?? `GitHub App access check failed for ${scanRun.repository.fullName}`);
  }

  const latestEval = scanRun.policyEvaluations[0];
  const outcome: PolicyOutcome = (payload.outcome ?? latestEval?.outcome ?? scanRun.policyStatus) as PolicyOutcome;
  const summary = payload.summary ?? latestEval?.summary ?? `Policy outcome: ${outcome}`;
  const appBaseUrl = (process.env.NEXT_PUBLIC_APP_URL || process.env.BETTER_AUTH_URL || 'http://localhost:3000').replace(/\/$/, '');

  const uniqueFindings = Array.from(new Map(scanRun.occurrences.map((o) => [o.finding.id, o.finding])).values());
  const published = await publishGitHubCheckRun(
    token,
    scanRun.repository.fullName,
    {
      scanRunId: scanRun.id,
      commitSha: scanRun.commitSha,
      outcome,
      summary,
      detailsUrl: `${appBaseUrl}/scans/${scanRun.id}`,
      findings: uniqueFindings.map((f) => ({
        severity: f.severity,
        category: f.category,
        title: f.title,
        filePath: f.filePath,
        lineStart: f.lineStart,
      })),
      scanners: scanRun.executions.map((e) => ({
        scannerName: e.scannerName,
        scannerVersion: e.scannerVersion,
        status: e.status,
        findingCount: e.findingCount,
      })),
    },
    fetchImpl,
  );

  await prisma.scanRun.update({
    where: { id: scanRun.id },
    data: {
      githubCheckRunId: published.id,
      githubCheckRunUrl: published.htmlUrl,
      githubCheckConclusion: published.conclusion,
      githubCheckPublishedAt: new Date(),
    },
  });

  await appendAuditLog({
    organisationId: scanRun.organisationId,
    action: 'GITHUB_CHECK_RUN_PUBLISHED',
    targetType: 'ScanRun',
    targetId: scanRun.id,
    metadata: {
      repository: scanRun.repository.fullName,
      commitSha: scanRun.commitSha,
      checkName: 'pipelineguard/gate',
      conclusion: published.conclusion,
      checkRunId: published.id,
    },
  });
}

export async function handleProcessGithubWebhookJob(
  jobPayload: {
    deliveryId: string;
    event: string;
    organisationId: string;
    repositoryId?: string | null;
    repositoryFullName?: string | null;
    installationId?: string | null;
    payload: Record<string, unknown>;
  },
  fetchImpl: typeof fetch = fetch,
) {
  const { deliveryId, event, organisationId, repositoryId, repositoryFullName, installationId, payload } =
    jobPayload;

  try {
    if (event === 'installation' && payload.installation && typeof payload.installation === 'object') {
      const inst = payload.installation as {
        id?: number;
        account?: { login?: string; type?: string };
      };
      if (inst.id) {
        const action = String(payload.action ?? '');
        const status = action === 'suspend' || action === 'deleted' ? 'SUSPENDED' : 'ACTIVE';
        await prisma.gitHubInstallation.upsert({
          where: { installationId: String(inst.id) },
          create: {
            organisationId,
            installationId: String(inst.id),
            accountLogin: inst.account?.login ?? 'github',
            accountType: inst.account?.type ?? 'Organization',
            status,
          },
          update: { status },
        });
      }
    } else if (event === 'push' && repositoryId && typeof payload.after === 'string') {
      const repo = await prisma.repositoryConnection.findUnique({ where: { id: repositoryId } });
      if (repo) {
        const ref = typeof payload.ref === 'string' ? payload.ref.replace('refs/heads/', '') : repo.defaultBranch;
        const headCommit = payload.head_commit as
          | { message?: string; timestamp?: string; author?: { name?: string; email?: string } }
          | undefined;
        await prisma.commitRecord.upsert({
          where: { repositoryId_sha: { repositoryId: repo.id, sha: payload.after } },
          create: {
            repositoryId: repo.id,
            sha: payload.after,
            branch: ref,
            message: headCommit?.message ?? 'Push event',
            authorName: headCommit?.author?.name ?? 'GitHub User',
            authorEmail: headCommit?.author?.email ?? null,
            committedAt: headCommit?.timestamp ? new Date(headCommit.timestamp) : new Date(),
          },
          update: {},
        });
        await prisma.repositoryConnection.update({
          where: { id: repo.id },
          data: { webhookVerified: true, lastSyncedAt: new Date() },
        });
      }
    } else if (event === 'pull_request' && repositoryId && payload.pull_request && typeof payload.pull_request === 'object') {
      const repo = await prisma.repositoryConnection.findUnique({ where: { id: repositoryId } });
      const pr = payload.pull_request as {
        number?: number;
        title?: string;
        state?: string;
        merged?: boolean;
        html_url?: string;
        user?: { login?: string };
        head?: { ref?: string; sha?: string; repo?: { fork?: boolean } };
        base?: { ref?: string };
      };
      if (repo && typeof pr.number === 'number' && pr.head?.sha) {
        const state = pr.merged ? 'MERGED' : pr.state === 'closed' ? 'CLOSED' : 'OPEN';
        await prisma.pullRequest.upsert({
          where: { repositoryId_number: { repositoryId: repo.id, number: pr.number } },
          create: {
            repositoryId: repo.id,
            number: pr.number,
            title: pr.title ?? `PR #${pr.number}`,
            state,
            sourceBranch: pr.head.ref ?? 'unknown',
            targetBranch: pr.base?.ref ?? repo.defaultBranch,
            headSha: pr.head.sha,
            isFork: Boolean(pr.head.repo?.fork),
            authorLogin: pr.user?.login ?? 'unknown',
            url: pr.html_url ?? null,
          },
          update: {
            title: pr.title ?? `PR #${pr.number}`,
            state,
            headSha: pr.head.sha,
          },
        });
        await prisma.repositoryConnection.update({
          where: { id: repo.id },
          data: { webhookVerified: true, lastSyncedAt: new Date() },
        });
      }
    } else if (
      event === 'workflow_run' &&
      String(payload.action ?? '') === 'completed' &&
      repositoryId &&
      repositoryFullName &&
      payload.workflow_run &&
      typeof payload.workflow_run === 'object'
    ) {
      const repo = await prisma.repositoryConnection.findUnique({
        where: { id: repositoryId },
        include: { installation: true },
      });
      const wfRun = payload.workflow_run as {
        id?: number;
        name?: string;
        head_sha?: string;
        head_branch?: string;
        pull_requests?: Array<{ number?: number }>;
      };
      if (repo && wfRun.id && wfRun.head_sha) {
        const { token } = await resolveGitHubInstallationToken(
          repo.organisationId,
          installationId ?? repo.installation?.installationId,
          fetchImpl,
        );
        const access = await verifyGitHubRepoAccess(token, repo.fullName, fetchImpl);
        if (!access.accessible) {
          throw new Error(access.error ?? `GitHub App cannot access ${repo.fullName}`);
        }
        const archive = await fetchWorkflowRunReportsArchive(
          token,
          repo.fullName,
          String(wfRun.id),
          fetchImpl,
        );
        if (archive.reports.length > 0) {
          const idempKey = `ci:${repo.id}:${wfRun.id}:${wfRun.head_sha}`;
          const existingRun = await prisma.scanRun.findFirst({
            where: { repositoryId: repo.id, workflowRunId: String(wfRun.id), commitSha: wfRun.head_sha },
          });
          if (!existingRun) {
            const scanRun = await prisma.scanRun.create({
              data: {
                organisationId: repo.organisationId,
                projectId: repo.projectId,
                repositoryId: repo.id,
                commitSha: wfRun.head_sha,
                branch: wfRun.head_branch ?? repo.defaultBranch,
                pullRequestNumber: wfRun.pull_requests?.[0]?.number ?? null,
                provenance: 'VERIFIED_CI',
                workflowRunId: String(wfRun.id),
                workflowName: wfRun.name ?? 'GitHub Actions Artifact Pull',
                status: 'QUEUED',
                policyStatus: 'INCOMPLETE',
                isDemo: false,
              },
            });

            await handleIngestReportJob({
              scanRunId: scanRun.id,
              repositoryId: repo.id,
              repositoryFullName: repo.fullName,
              commitSha: wfRun.head_sha,
              branch: wfRun.head_branch ?? repo.defaultBranch,
              pullRequestNumber: wfRun.pull_requests?.[0]?.number ?? null,
              provenance: 'VERIFIED_CI',
              isDemo: false,
              reports: archive.reports.map((r) => ({
                format: r.format,
                scannerHint: r.scannerHint,
                content: r.content,
              })),
            });

            await appendAuditLog({
              organisationId: repo.organisationId,
              action: 'GITHUB_TRUSTED_ARTIFACT_INGESTED',
              targetType: 'ScanRun',
              targetId: scanRun.id,
              metadata: {
                idempotencyKey: idempKey,
                artifactId: archive.artifactId,
                artifactName: archive.artifactName,
                workflowRunId: String(wfRun.id),
              },
            });
          }
        }
      }
    }

    await prisma.webhookDelivery.update({
      where: { deliveryId },
      data: { status: 'PROCESSED', processedAt: new Date(), errorMessage: null },
    });
  } catch (err) {
    const errMsg = err instanceof Error ? err.message : 'Webhook processing failed';
    await prisma.webhookDelivery.updateMany({
      where: { deliveryId },
      data: { status: 'FAILED', errorMessage: errMsg.slice(0, 500) },
    });
    throw err;
  }
}

/**
 * Recovers jobs abandoned in PROCESSING state after a worker crash or restart.
 */
export async function recoverStaleProcessingJobs(staleAfterMs = 5 * 60_000): Promise<number> {
  const cutoff = new Date(Date.now() - staleAfterMs);
  const stale = await prisma.durableJob.findMany({
    where: {
      status: 'PROCESSING',
      lockedAt: { lt: cutoff },
    },
    select: { id: true, attempts: true, maxAttempts: true },
  });

  if (stale.length === 0) return 0;

  for (const job of stale) {
    const exhausted = job.attempts >= job.maxAttempts;
    await prisma.durableJob.update({
      where: { id: job.id },
      data: {
        status: exhausted ? 'DEAD_LETTER' : 'FAILED',
        runAfter: new Date(),
        lockedAt: null,
        lockedBy: null,
        lastError: exhausted
          ? 'Exceeded maxAttempts after stale worker lock recovery.'
          : 'Recovered after stale worker lock timeout.',
      },
    });
  }

  logSafe('warn', 'Recovered stale PROCESSING jobs after lock timeout', { count: stale.length });
  return stale.length;
}

/**
 * Deletes expired ScanRun records strictly older than organisation retentionDays.
 * AuditLog records remain untouched (protected by PostgreSQL immutability trigger).
 */
export async function handleRetentionSweepJob(organisationId: string): Promise<{
  retentionDays: number;
  cutoffIso: string;
  deletedScans: number;
}> {
  const org = await prisma.organisation.findUnique({ where: { id: organisationId } });
  if (!org) {
    throw new Error(`Organisation ${organisationId} not found for retention sweep.`);
  }
  const cutoff = new Date(Date.now() - org.retentionDays * 86_400_000);
  const deleted = await prisma.scanRun.deleteMany({
    where: { organisationId: org.id, createdAt: { lt: cutoff } },
  });

  await appendAuditLog({
    organisationId: org.id,
    action: 'RETENTION_SWEEP_COMPLETED',
    targetType: 'Organisation',
    targetId: org.id,
    metadata: {
      retentionDays: org.retentionDays,
      cutoffIso: cutoff.toISOString(),
      deletedScans: deleted.count,
    },
  });

  return {
    retentionDays: org.retentionDays,
    cutoffIso: cutoff.toISOString(),
    deletedScans: deleted.count,
  };
}

/**
 * Sends an optional webhook notification ONLY when explicitly enabled in IntegrationConfig (off by default).
 */
export async function handleDispatchNotificationJob(
  payload: {
    organisationId: string;
    projectId?: string | null;
    title: string;
    summary: string;
    severity?: string;
  },
  fetchImpl: typeof fetch = fetch,
): Promise<{ dispatched: boolean; reason?: string }> {
  const cfg = await prisma.integrationConfig.findFirst({
    where: {
      organisationId: payload.organisationId,
      type: 'SLACK_WEBHOOK',
      isEnabled: true,
    },
  });
  if (!cfg) {
    return { dispatched: false, reason: 'External notifications are disabled by default.' };
  }

  const publicCfg = (cfg.publicConfigJson ?? {}) as { endpointUrl?: string };
  if (!publicCfg.endpointUrl) {
    return { dispatched: false, reason: 'Notification endpointUrl not configured.' };
  }
  const parsedUrl = new URL(publicCfg.endpointUrl);
  if (parsedUrl.protocol !== 'https:' && parsedUrl.hostname !== 'localhost') {
    throw new Error('Notification webhook URL must use HTTPS.');
  }

  const res = await fetchImpl(publicCfg.endpointUrl, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({
      text: `[${payload.severity ?? 'INFO'}] ${payload.title} — ${payload.summary}`,
    }),
    signal: AbortSignal.timeout(8000),
  });
  if (!res.ok) {
    throw new Error(`Notification webhook returned HTTP ${res.status}`);
  }
  return { dispatched: true };
}

export async function processSingleDurableJob(workerId: string): Promise<boolean> {
  const now = new Date();
  const candidate = await prisma.durableJob.findFirst({
    where: {
      status: { in: ['QUEUED', 'FAILED'] },
      runAfter: { lte: now },
    },
    orderBy: [{ createdAt: 'asc' }],
  });

  if (!candidate) return false;

  const claimed = await prisma.durableJob.updateMany({
    where: {
      id: candidate.id,
      status: { in: ['QUEUED', 'FAILED'] },
    },
    data: {
      status: 'PROCESSING',
      lockedAt: now,
      lockedBy: workerId,
      attempts: { increment: 1 },
    },
  });

  if (claimed.count === 0) return false;

  try {
    const payload = candidate.payloadJson as Record<string, unknown>;
    switch (candidate.type) {
      case 'INGEST_REPORT':
        await handleIngestReportJob(payload as unknown as IngestReportJobPayload);
        break;
      case 'EVALUATE_POLICY':
        await handleEvaluatePolicyJob(String(payload.scanRunId));
        break;
      case 'EXPORT_SENTINEL_DESK':
        if (candidate.organisationId) {
          await handleExportSentinelDeskJob({
            organisationId: candidate.organisationId,
            scanRunId: String(payload.scanRunId),
            outcome: String(payload.outcome),
            summary: String(payload.summary),
          });
        }
        break;
      case 'PROCESS_GITHUB_WEBHOOK':
        await handleProcessGithubWebhookJob(
          payload as unknown as Parameters<typeof handleProcessGithubWebhookJob>[0],
        );
        break;
      case 'PUBLISH_GITHUB_CHECK':
        await handlePublishGithubCheckJob(payload as { scanRunId: string; outcome?: PolicyOutcome; summary?: string });
        break;
      case 'RETENTION_SWEEP':
        if (candidate.organisationId) {
          await handleRetentionSweepJob(candidate.organisationId);
        }
        break;
      case 'DISPATCH_NOTIFICATION':
        await handleDispatchNotificationJob({
          organisationId: String(payload.organisationId ?? candidate.organisationId ?? ''),
          projectId: typeof payload.projectId === 'string' ? payload.projectId : null,
          title: String(payload.title ?? 'PipelineGuard Notification'),
          summary: String(payload.summary ?? ''),
          severity: typeof payload.severity === 'string' ? payload.severity : 'INFO',
        });
        break;
    }

    await prisma.durableJob.update({
      where: { id: candidate.id },
      data: {
        status: 'SUCCEEDED',
        completedAt: new Date(),
        lastError: null,
      },
    });
  } catch (err) {
    const msg = err instanceof Error ? err.message : 'Unknown worker error';
    const nextAttempt = candidate.attempts + 1;
    const isDeadLetter = nextAttempt >= candidate.maxAttempts;
    const backoffMs = Math.min(300_000, Math.pow(2, nextAttempt) * 5000);

    await prisma.durableJob.update({
      where: { id: candidate.id },
      data: {
        status: isDeadLetter ? 'DEAD_LETTER' : 'FAILED',
        lastError: msg,
        runAfter: new Date(Date.now() + backoffMs),
        lockedAt: null,
        lockedBy: null,
      },
    });

    logSafe('error', 'Durable job failed', {
      jobId: candidate.id,
      type: candidate.type,
      deadLetter: isDeadLetter,
      error: msg,
    });
  }

  return true;
}
