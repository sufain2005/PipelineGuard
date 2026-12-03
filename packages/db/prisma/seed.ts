import { existsSync } from 'node:fs';
import { resolve } from 'node:path';
import { hashPassword } from 'better-auth/crypto';
import { appendAuditLog, prisma } from '../src/index.js';

for (const candidate of [resolve(process.cwd(), '.env'), resolve(process.cwd(), '../../.env')]) {
  if (existsSync(candidate)) {
    process.loadEnvFile(candidate);
    break;
  }
}

const DEMO_PASSWORD = 'PipelineGuard!Demo2026';

async function upsertUserWithPassword(email: string, name: string, password: string) {
  const existing = await prisma.user.findUnique({ where: { email } });
  const passwordHash = await hashPassword(password);

  if (existing) {
    const cred = await prisma.account.findFirst({
      where: { userId: existing.id, providerId: 'credential' },
    });
    if (cred) {
      await prisma.account.update({
        where: { id: cred.id },
        data: { accountId: existing.id, password: passwordHash },
      });
    } else {
      await prisma.account.create({
        data: {
          userId: existing.id,
          accountId: existing.id,
          providerId: 'credential',
          password: passwordHash,
        },
      });
    }
    return existing;
  }

  const user = await prisma.user.create({
    data: {
      name,
      email,
      emailVerified: true,
      twoFactorEnabled: false,
    },
  });

  await prisma.account.create({
    data: {
      userId: user.id,
      accountId: user.id,
      providerId: 'credential',
      password: passwordHash,
    },
  });

  return user;
}

async function main() {
  console.log('Seeding PipelineGuard synthetic demo data...');

  const admin = await upsertUserWithPassword('admin@busyaavaga.local', 'BusYaavaga Admin', DEMO_PASSWORD);
  const maintainer = await upsertUserWithPassword('maintainer@busyaavaga.local', 'BusYaavaga Maintainer', DEMO_PASSWORD);
  const analyst = await upsertUserWithPassword('analyst@busyaavaga.local', 'BusYaavaga Analyst', DEMO_PASSWORD);
  const viewer = await upsertUserWithPassword('viewer@busyaavaga.local', 'BusYaavaga Viewer', DEMO_PASSWORD);
  const outsider = await upsertUserWithPassword('outsider@acme-isolated.local', 'Acme Isolated Admin', DEMO_PASSWORD);

  // Organisation 1: BusYaavaga Engineering
  const org = await prisma.organisation.upsert({
    where: { slug: 'busyaavaga' },
    update: {},
    create: {
      name: 'BusYaavaga Engineering (Demo Org)',
      slug: 'busyaavaga',
      requireAdminMfa: true,
      retentionDays: 90,
      maxDailyScans: 250,
    },
  });

  // Organisation 2: Isolated Tenant for cross-org verification
  const acmeOrg = await prisma.organisation.upsert({
    where: { slug: 'acme-isolated' },
    update: {},
    create: {
      name: 'Acme Isolated Tenant',
      slug: 'acme-isolated',
      requireAdminMfa: true,
      retentionDays: 90,
      maxDailyScans: 100,
    },
  });

  const memberships = [
    { organisationId: org.id, userId: admin.id, role: 'ORG_ADMIN' as const },
    { organisationId: org.id, userId: maintainer.id, role: 'MAINTAINER' as const },
    { organisationId: org.id, userId: analyst.id, role: 'ANALYST' as const },
    { organisationId: org.id, userId: viewer.id, role: 'VIEWER' as const },
    { organisationId: acmeOrg.id, userId: outsider.id, role: 'ORG_ADMIN' as const },
  ];

  for (const m of memberships) {
    await prisma.organisationMember.upsert({
      where: { organisationId_userId: { organisationId: m.organisationId, userId: m.userId } },
      update: { role: m.role },
      create: m,
    });
  }

  // Projects (clearly marked isDemo: true)
  const apiProject = await prisma.project.upsert({
    where: { organisationId_slug: { organisationId: org.id, slug: 'busyaavaga-api' } },
    update: {},
    create: {
      organisationId: org.id,
      name: 'BusYaavaga Backend API',
      slug: 'busyaavaga-api',
      ecosystem: 'JS_TS',
      description: 'Node.js + PostgreSQL real-time dispatch & ticketing API (Synthetic Demo Data)',
      defaultBranch: 'main',
      isDemo: true,
    },
  });

  const portalProject = await prisma.project.upsert({
    where: { organisationId_slug: { organisationId: org.id, slug: 'busyaavaga-portal' } },
    update: {},
    create: {
      organisationId: org.id,
      name: 'BusYaavaga Owner & Admin Portal',
      slug: 'busyaavaga-portal',
      ecosystem: 'JS_TS',
      description: 'Next.js operator & fleet management portal (Synthetic Demo Data)',
      defaultBranch: 'main',
      isDemo: true,
    },
  });

  const flutterProject = await prisma.project.upsert({
    where: { organisationId_slug: { organisationId: org.id, slug: 'busyaavaga-passenger' } },
    update: {},
    create: {
      organisationId: org.id,
      name: 'BusYaavaga Passenger & Driver App',
      slug: 'busyaavaga-passenger',
      ecosystem: 'FLUTTER_DART',
      description: 'Flutter/Dart mobile application (Synthetic Demo Data)',
      defaultBranch: 'main',
      isDemo: true,
    },
  });

  const acmeProject = await prisma.project.upsert({
    where: { organisationId_slug: { organisationId: acmeOrg.id, slug: 'acme-billing' } },
    update: {},
    create: {
      organisationId: acmeOrg.id,
      name: 'Acme Billing Service',
      slug: 'acme-billing',
      ecosystem: 'JS_TS',
      description: 'Separate tenant project used for cross-organisation isolation testing',
      defaultBranch: 'main',
      isDemo: true,
    },
  });

  // Repository Connections
  const apiRepo = await prisma.repositoryConnection.upsert({
    where: { organisationId_fullName: { organisationId: org.id, fullName: 'busyaavaga/backend-api' } },
    update: {},
    create: {
      organisationId: org.id,
      projectId: apiProject.id,
      provider: 'LOCAL_DEMO',
      fullName: 'busyaavaga/backend-api',
      defaultBranch: 'main',
      webhookVerified: false,
      lastSyncedAt: new Date(),
      isDemo: true,
    },
  });

  const portalRepo = await prisma.repositoryConnection.upsert({
    where: { organisationId_fullName: { organisationId: org.id, fullName: 'busyaavaga/owner-portal' } },
    update: {},
    create: {
      organisationId: org.id,
      projectId: portalProject.id,
      provider: 'LOCAL_DEMO',
      fullName: 'busyaavaga/owner-portal',
      defaultBranch: 'main',
      webhookVerified: false,
      lastSyncedAt: new Date(),
      isDemo: true,
    },
  });

  const flutterRepo = await prisma.repositoryConnection.upsert({
    where: { organisationId_fullName: { organisationId: org.id, fullName: 'busyaavaga/passenger-flutter' } },
    update: {},
    create: {
      organisationId: org.id,
      projectId: flutterProject.id,
      provider: 'LOCAL_DEMO',
      fullName: 'busyaavaga/passenger-flutter',
      defaultBranch: 'main',
      webhookVerified: false,
      lastSyncedAt: new Date(),
      isDemo: true,
    },
  });

  await prisma.repositoryConnection.upsert({
    where: { organisationId_fullName: { organisationId: acmeOrg.id, fullName: 'acme-isolated/billing' } },
    update: {},
    create: {
      organisationId: acmeOrg.id,
      projectId: acmeProject.id,
      provider: 'LOCAL_DEMO',
      fullName: 'acme-isolated/billing',
      defaultBranch: 'main',
      isDemo: true,
    },
  });

  // Commits & PRs
  await prisma.commitRecord.upsert({
    where: { repositoryId_sha: { repositoryId: apiRepo.id, sha: 'a1b2c3d4e5f60000000000000000000000000001' } },
    update: {},
    create: {
      repositoryId: apiRepo.id,
      sha: 'a1b2c3d4e5f60000000000000000000000000001',
      branch: 'feat/live-trip-socket',
      message: 'feat(ws): add driver telemetry broadcast handler [DEMO]',
      authorName: 'BusYaavaga Maintainer',
      authorEmail: 'maintainer@busyaavaga.local',
      committedAt: new Date(Date.now() - 3600_000 * 5),
    },
  });

  await prisma.pullRequest.upsert({
    where: { repositoryId_number: { repositoryId: apiRepo.id, number: 42 } },
    update: {},
    create: {
      repositoryId: apiRepo.id,
      number: 42,
      title: 'feat(ws): real-time bus GPS websocket broadcast [DEMO]',
      state: 'OPEN',
      sourceBranch: 'feat/live-trip-socket',
      targetBranch: 'main',
      headSha: 'a1b2c3d4e5f60000000000000000000000000001',
      isFork: false,
      authorLogin: 'busyaavaga-dev',
    },
  });

  await prisma.pullRequest.upsert({
    where: { repositoryId_number: { repositoryId: flutterRepo.id, number: 18 } },
    update: {},
    create: {
      repositoryId: flutterRepo.id,
      number: 18,
      title: 'chore(deps): update geolocator and socket client [DEMO]',
      state: 'OPEN',
      sourceBranch: 'chore/deps-update',
      targetBranch: 'main',
      headSha: 'f9e8d7c6b5a40000000000000000000000000002',
      isFork: false,
      authorLogin: 'flutter-dev',
    },
  });

  // Default Approved Org Policy
  const defaultYaml = `version: 1
name: BusYaavaga Baseline DevSecOps Policy
failOnNewSeverities:
  - CRITICAL
  - HIGH
failOnSecrets: true
maxAcceptedFindingAgeDays: 30
requiredScanners:
  - GITLEAKS
  - TRIVY
allowDemoReportsForEnforcement: false
requireFixAvailableToFailDeps: false
flaggedLicenses:
  - GPL-3.0
  - AGPL-3.0
  - GPL-2.0
`;

  const existingPolicy = await prisma.policyVersion.findFirst({
    where: { organisationId: org.id, projectId: null, version: 1 },
  });

  const policy =
    existingPolicy ??
    (await prisma.policyVersion.create({
      data: {
        organisationId: org.id,
        projectId: null,
        version: 1,
        name: 'BusYaavaga Baseline DevSecOps Policy',
        yamlContent: defaultYaml,
        parsedConfigJson: {
          version: 1,
          failOnNewSeverities: ['CRITICAL', 'HIGH'],
          failOnSecrets: true,
          maxAcceptedFindingAgeDays: 30,
          requiredScanners: ['GITLEAKS', 'TRIVY'],
        },
        isApproved: true,
        isActive: true,
        createdById: admin.id,
        approvedById: admin.id,
        approvedAt: new Date(),
      },
    }));

  // Demo Scan Runs (strictly marked DEMO_IMPORT + isDemo: true)
  const existingScanCount = await prisma.scanRun.count({ where: { organisationId: org.id } });
  if (existingScanCount === 0) {
    const apiScan = await prisma.scanRun.create({
      data: {
        organisationId: org.id,
        projectId: apiProject.id,
        repositoryId: apiRepo.id,
        commitSha: 'a1b2c3d4e5f60000000000000000000000000001',
        branch: 'feat/live-trip-socket',
        pullRequestNumber: 42,
        provenance: 'DEMO_IMPORT',
        workflowName: 'Demo Import — JS/TS Pipeline',
        status: 'SUCCEEDED',
        policyStatus: 'INCOMPLETE',
        isDemo: true,
        startedAt: new Date(Date.now() - 3600_000 * 4),
        completedAt: new Date(Date.now() - 3600_000 * 4 + 42000),
      },
    });

    const gitleaksExec = await prisma.scannerExecution.create({
      data: {
        scanRunId: apiScan.id,
        scannerName: 'GITLEAKS',
        scannerVersion: '8.24.0',
        rulesetVersion: 'gitleaks-default',
        scanScope: 'repository-secrets',
        targetEcosystem: 'JS_TS',
        status: 'SUCCEEDED',
        findingCount: 1,
        durationMs: 1840,
        coverageNote: 'Demo secret detection across tracked source files.',
        completedAt: new Date(),
      },
    });

    const semgrepExec = await prisma.scannerExecution.create({
      data: {
        scanRunId: apiScan.id,
        scannerName: 'SEMGREP',
        scannerVersion: '1.109.0',
        rulesetVersion: 'p/javascript,p/typescript,p/nodejs',
        scanScope: 'static-analysis',
        targetEcosystem: 'JS_TS',
        status: 'SUCCEEDED',
        findingCount: 1,
        durationMs: 8420,
        coverageNote: 'Semgrep CE single-file & intra-file SAST.',
        unsupportedNote: 'Semgrep CE does not run cross-file taint tracking.',
        completedAt: new Date(),
      },
    });

    const trivyExec = await prisma.scannerExecution.create({
      data: {
        scanRunId: apiScan.id,
        scannerName: 'TRIVY',
        scannerVersion: '0.58.0',
        vulnDbVersion: 'demo-trivy-db-2026-12',
        scanScope: 'dependencies-iac-container',
        targetEcosystem: 'JS_TS',
        status: 'SUCCEEDED',
        findingCount: 1,
        durationMs: 4120,
        coverageNote: 'Dependencies, Dockerfile misconfigurations, and CycloneDX license inventory.',
        completedAt: new Date(),
      },
    });

    const secretFinding = await prisma.finding.create({
      data: {
        organisationId: org.id,
        projectId: apiProject.id,
        repositoryId: apiRepo.id,
        fingerprint: 'demo-fp-api-secret-001',
        scannerName: 'GITLEAKS',
        category: 'SECRET',
        isSecurityFinding: true,
        ruleId: 'postgres-connection-uri',
        title: '[DEMO] Hardcoded PostgreSQL credential in telemetry script',
        description:
          'Gitleaks detected an embedded database URI with credentials (postgresql://postgres:[REDACTED]@db.internal:5432/busyaavaga). Secret redacted before persistence.',
        remediationGuidance:
          'Rotate the database password immediately and move the connection string into `.env` / environment secrets.',
        severity: 'CRITICAL',
        confidence: 'HIGH',
        filePath: 'src/scripts/seed-trips.ts',
        lineStart: 12,
        lineEnd: 12,
        fixAvailable: false,
        referencesJson: ['https://gitleaks.io/'],
        status: 'OPEN',
        lifecycleState: 'NEW',
        assigneeId: maintainer.id,
        dueDate: new Date(Date.now() + 86_400_000 * 2),
        provenance: 'DEMO_IMPORT',
        isDemo: true,
      },
    });

    const sastFinding = await prisma.finding.create({
      data: {
        organisationId: org.id,
        projectId: apiProject.id,
        repositoryId: apiRepo.id,
        fingerprint: 'demo-fp-api-sast-002',
        scannerName: 'SEMGREP',
        category: 'SAST',
        isSecurityFinding: true,
        ruleId: 'javascript.lang.security.audit.sqli.node-postgres-sqli',
        title: '[DEMO] Unparameterized SQL string interpolation in trip search',
        description:
          'User-controlled query parameter concatenated directly into pg client.query() string.',
        remediationGuidance: 'Use parameterized queries ($1, $2) or Prisma typed query builders.',
        severity: 'HIGH',
        confidence: 'HIGH',
        filePath: 'src/routes/trips.ts',
        lineStart: 48,
        lineEnd: 51,
        fixAvailable: true,
        referencesJson: ['https://semgrep.dev/r'],
        status: 'OPEN',
        lifecycleState: 'NEW',
        provenance: 'DEMO_IMPORT',
        isDemo: true,
      },
    });

    const depFinding = await prisma.finding.create({
      data: {
        organisationId: org.id,
        projectId: apiProject.id,
        repositoryId: apiRepo.id,
        fingerprint: 'demo-fp-api-dep-003',
        scannerName: 'TRIVY',
        category: 'DEPENDENCY_VULN',
        isSecurityFinding: true,
        ruleId: 'CVE-2024-DEMO-WS',
        title: '[DEMO] ws@8.16.0 vulnerable to DoS via excessive HTTP headers',
        description: 'Trivy detected an outdated WebSocket package version in package-lock.json.',
        remediationGuidance: 'Upgrade ws to 8.17.1+ in package.json and regenerate package-lock.json.',
        severity: 'HIGH',
        confidence: 'HIGH',
        filePath: 'package-lock.json',
        packageName: 'ws',
        packageVersion: '8.16.0',
        fixedVersion: '8.17.1',
        fixAvailable: true,
        referencesJson: ['https://avd.aquasec.com/'],
        status: 'OPEN',
        lifecycleState: 'EXISTING',
        provenance: 'DEMO_IMPORT',
        isDemo: true,
      },
    });

    await prisma.findingOccurrence.createMany({
      data: [
        {
          findingId: secretFinding.id,
          scanRunId: apiScan.id,
          scannerExecutionId: gitleaksExec.id,
          commitSha: apiScan.commitSha,
          pullRequestNumber: 42,
          filePath: secretFinding.filePath,
          lineStart: 12,
          lineEnd: 12,
          rawEvidenceRedactedJson: { redacted: true, preview: 'postgresql://postgres:[REDACTED]@db.internal' },
        },
        {
          findingId: sastFinding.id,
          scanRunId: apiScan.id,
          scannerExecutionId: semgrepExec.id,
          commitSha: apiScan.commitSha,
          pullRequestNumber: 42,
          filePath: sastFinding.filePath,
          lineStart: 48,
          lineEnd: 51,
          rawEvidenceRedactedJson: { rule: sastFinding.ruleId },
        },
        {
          findingId: depFinding.id,
          scanRunId: apiScan.id,
          scannerExecutionId: trivyExec.id,
          commitSha: apiScan.commitSha,
          pullRequestNumber: 42,
          filePath: 'package-lock.json',
          packageName: 'ws',
          packageVersion: '8.16.0',
          rawEvidenceRedactedJson: { fixedVersion: '8.17.1' },
        },
      ],
    });

    // Flutter Demo Scan Run showing Dart Analyze vs Security separation
    const flutterScan = await prisma.scanRun.create({
      data: {
        organisationId: org.id,
        projectId: flutterProject.id,
        repositoryId: flutterRepo.id,
        commitSha: 'f9e8d7c6b5a40000000000000000000000000002',
        branch: 'chore/deps-update',
        pullRequestNumber: 18,
        provenance: 'DEMO_IMPORT',
        workflowName: 'Demo Import — Flutter/Dart Pipeline',
        status: 'SUCCEEDED',
        policyStatus: 'INCOMPLETE',
        isDemo: true,
        startedAt: new Date(Date.now() - 3600_000 * 2),
        completedAt: new Date(Date.now() - 3600_000 * 2 + 25000),
      },
    });

    const dartExec = await prisma.scannerExecution.create({
      data: {
        scanRunId: flutterScan.id,
        scannerName: 'DART_ANALYZE',
        scannerVersion: '3.7.0',
        scanScope: 'dart-static-analyzer',
        targetEcosystem: 'FLUTTER_DART',
        status: 'SUCCEEDED',
        findingCount: 1,
        durationMs: 3100,
        coverageNote: 'Dart static type & lint analysis (tagged LINT_ANALYSIS separately from security findings).',
        unsupportedNote:
          'GAP: Native Android (Kotlin/Gradle) & iOS (Swift/Xcode signing) runtime checks are not covered.',
        completedAt: new Date(),
      },
    });

    const dartLint = await prisma.finding.create({
      data: {
        organisationId: org.id,
        projectId: flutterProject.id,
        repositoryId: flutterRepo.id,
        fingerprint: 'demo-fp-flutter-lint-001',
        scannerName: 'DART_ANALYZE',
        category: 'LINT_ANALYSIS',
        isSecurityFinding: false,
        ruleId: 'use_build_context_synchronously',
        title: '[DEMO][Dart Lint] Do not use BuildContexts across async gaps',
        description: 'Compiler/linter diagnostic from `dart analyze`, classified separately from security CVEs.',
        remediationGuidance: 'Check `if (!mounted) return;` after `await` before calling `Navigator.of(context)`.',
        severity: 'MEDIUM',
        confidence: 'HIGH',
        filePath: 'lib/screens/ride_tracking_screen.dart',
        lineStart: 88,
        lineEnd: 88,
        fixAvailable: true,
        referencesJson: ['https://dart.dev/tools/diagnostic-messages#use_build_context_synchronously'],
        status: 'OPEN',
        lifecycleState: 'NEW',
        provenance: 'DEMO_IMPORT',
        isDemo: true,
      },
    });

    await prisma.findingOccurrence.create({
      data: {
        findingId: dartLint.id,
        scanRunId: flutterScan.id,
        scannerExecutionId: dartExec.id,
        commitSha: flutterScan.commitSha,
        pullRequestNumber: 18,
        filePath: dartLint.filePath,
        lineStart: 88,
        lineEnd: 88,
        rawEvidenceRedactedJson: { isSecurityFinding: false, category: 'LINT_ANALYSIS' },
      },
    });

    await prisma.policyEvaluation.create({
      data: {
        scanRunId: apiScan.id,
        policyVersionId: policy.id,
        outcome: 'INCOMPLETE',
        summary:
          'Demo import scan cannot satisfy trusted enforcement checks. Connect GitHub Actions with VERIFIED_CI provenance.',
        ruleResultsJson: [
          {
            rule: 'provenance-verification',
            outcome: 'INCOMPLETE',
            message: 'DEMO_IMPORT reports are ineligible for production branch enforcement.',
          },
        ],
      },
    });

    await prisma.sbomSnapshot.create({
      data: {
        scanRunId: apiScan.id,
        repositoryId: apiRepo.id,
        format: 'CYCLONEDX_JSON',
        componentCount: 3,
        licenseFlagsCount: 1,
        summaryJson: {
          disclaimer: 'Automated license inventory is NOT legal advice.',
        },
        isDemo: true,
        licenseItems: {
          createMany: {
            data: [
              { packageName: 'express', packageVersion: '4.21.0', ecosystem: 'npm', licenseId: 'MIT', riskCategory: 'PERMISSIVE', flaggedForReview: false },
              { packageName: 'pg', packageVersion: '8.13.0', ecosystem: 'npm', licenseId: 'MIT', riskCategory: 'PERMISSIVE', flaggedForReview: false },
              { packageName: 'demo-gpl-helper', packageVersion: '1.2.0', ecosystem: 'npm', licenseId: 'GPL-3.0', riskCategory: 'STRONG_COPYLEFT', flaggedForReview: true },
            ],
          },
        },
      },
    });

    // Expiring exception demo
    await prisma.securityException.create({
      data: {
        organisationId: org.id,
        projectId: apiProject.id,
        findingId: depFinding.id,
        ruleId: depFinding.ruleId,
        scope: 'FINDING',
        scopeValue: depFinding.id,
        reason: 'Temporary 14-day exception while upgrading WebSocket client across driver apps [DEMO].',
        status: 'APPROVED',
        requestedById: analyst.id,
        approvedById: maintainer.id,
        approvedAt: new Date(),
        expiresAt: new Date(Date.now() + 86_400_000 * 14),
      },
    });

    // Release evidence demo
    await prisma.releaseEvidence.create({
      data: {
        organisationId: org.id,
        projectId: portalProject.id,
        repositoryId: portalRepo.id,
        releaseTag: 'v0.9.0-demo',
        commitSha: 'c0ffee0000000000000000000000000000000003',
        artifactName: 'busyaavaga-portal-image.tar',
        artifactDigest: 'sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855',
        gateOutcome: 'BLOCKED',
        deploymentEnvironment: 'PRODUCTION',
        deploymentOutcome: 'BLOCKED',
        notes: 'Blocked in demo: requires passing VERIFIED_CI scan and Maintainer/Admin approval.',
        isDemo: true,
      },
    });

    await appendAuditLog({
      organisationId: org.id,
      actorUserId: admin.id,
      actorEmail: admin.email,
      actorRole: 'ORG_ADMIN',
      action: 'SEED_DEMO_ENVIRONMENT',
      targetType: 'Organisation',
      targetId: org.id,
      metadata: { demoProjects: 3, note: 'Initial synthetic seed data created' },
    });
  }

  console.log('Seed completed cleanly.');
}

main()
  .catch((err) => {
    console.error(err);
    process.exit(1);
  })
  .finally(async () => {
    await prisma.$disconnect();
  });
