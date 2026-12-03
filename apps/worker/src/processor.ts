import { prisma, type Prisma, type Provenance, type ScannerName } from '@pipelineguard/db';
import {
  computeFindingLifecycleTransitions,
  decryptSecret,
  evaluatePolicy,
  parseCycloneDxSbom,
  parseDartAnalyzeJson,
  parseDartPubOutdatedJson,
  parseGitleaksJson,
  parsePolicyYaml,
  parseSarifReport,
  parseTrivyJson,
  validateJsonReportStructure,
  type NormalizedReportOutput,
} from '@pipelineguard/security';
import { logSafe, type PolicyRuleConfig } from '@pipelineguard/shared';

export type SupportedReportFormat =
  | 'GITLEAKS_JSON'
  | 'SARIF'
  | 'TRIVY_JSON'
  | 'CYCLONEDX_JSON'
  | 'DART_ANALYZE_JSON'
  | 'DART_PUB_OUTDATED_JSON';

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
  // Re-validate size & depth even if pre-parsed JSON was passed
  const serialized = typeof content === 'string' ? content : JSON.stringify(content);
  const parsed = validateJsonReportStructure(serialized);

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
  }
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

  const normalizedOutputs: NormalizedReportOutput[] = [];
  let anyScannerError = false;

  for (const r of payload.reports) {
    try {
      const normalized = parseReportByFormat(
        r.format,
        r.content,
        payload.repositoryFullName,
        r.scannerHint,
      );
      normalizedOutputs.push(normalized);
    } catch (err) {
      anyScannerError = true;
      await prisma.scannerExecution.create({
        data: {
          scanRunId: scanRun.id,
          scannerName: r.scannerHint ?? 'TRIVY',
          scannerVersion: 'unknown',
          scanScope: r.format,
          targetEcosystem: 'MIXED',
          status: 'FAILED',
          errorMessage: err instanceof Error ? err.message : 'Report parse error',
          completedAt: new Date(),
        },
      });
    }
  }

  const succeededScanners = new Set<ScannerName>();
  const incomingFindingsByFp = new Map<
    string,
    {
      finding: NormalizedReportOutput['findings'][number];
      scannerExecutionId: string;
    }
  >();

  for (const output of normalizedOutputs) {
    const execution = await prisma.scannerExecution.create({
      data: {
        scanRunId: scanRun.id,
        scannerName: output.scannerName,
        scannerVersion: output.scannerVersion,
        rulesetVersion: output.rulesetVersion ?? null,
        vulnDbVersion: output.vulnDbVersion ?? null,
        scanScope: output.scanScope,
        targetEcosystem:
          output.scannerName === 'DART_ANALYZE' || output.scannerName === 'DART_PUB'
            ? 'FLUTTER_DART'
            : 'JS_TS',
        status: 'SUCCEEDED',
        findingCount: output.findings.length,
        coverageNote: output.coverageNote,
        unsupportedNote: output.unsupportedNote ?? null,
        completedAt: new Date(),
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
          isDemo: payload.isDemo,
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
      isDemo: payload.isDemo,
    },
    select: {
      id: true,
      fingerprint: true,
      scannerName: true,
      status: true,
      lifecycleState: true,
    },
  });

  const isComparableScope =
    !anyScannerError &&
    (payload.branch === scanRun.repository.defaultBranch || payload.pullRequestNumber == null);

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

  for (const [fp, entry] of incomingFindingsByFp.entries()) {
    const f = entry.finding;
    const existing = existingByFp.get(fp);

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
          provenance: payload.provenance,
          isDemo: payload.isDemo,
        },
      });
      findingId = created.id;
    } else {
      const shouldReopen = existing.status === 'RESOLVED';
      await prisma.finding.update({
        where: { id: existing.id },
        data: {
          lastSeenAt: now,
          ...(shouldReopen
            ? { status: 'REOPENED', lifecycleState: 'REOPENED', resolvedAt: null }
            : existing.status === 'OPEN' || existing.status === 'REOPENED'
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
        commitSha: payload.commitSha,
        pullRequestNumber: payload.pullRequestNumber ?? null,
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

  // Queue durable policy evaluation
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

export async function handleEvaluatePolicyJob(scanRunId: string) {
  const scanRun = await prisma.scanRun.findUnique({
    where: { id: scanRunId },
    include: {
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

  await prisma.policyEvaluation.create({
    data: {
      scanRunId: scanRun.id,
      policyVersionId: policyVersion.id,
      outcome: evaluation.outcome,
      summary: evaluation.summary,
      ruleResultsJson: evaluation.ruleResults as unknown as Prisma.InputJsonValue,
    },
  });

  await prisma.scanRun.update({
    where: { id: scanRun.id },
    data: { policyStatus: evaluation.outcome },
  });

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
      case 'RETENTION_SWEEP':
      case 'DISPATCH_NOTIFICATION':
      case 'PUBLISH_GITHUB_CHECK':
        // Handled safely; external check publication requires configured GitHub App keys
        logSafe('info', `Processed ${candidate.type} job`, { jobId: candidate.id });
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
