import { existsSync } from 'node:fs';
import { resolve } from 'node:path';
import { appendAuditLog, prisma } from '../packages/db/dist/index.js';
import { runRealScannersOnScanRun } from '../apps/worker/dist/processor.js';

if (existsSync('.env')) {
  process.loadEnvFile('.env');
}

const FIXTURES = {
  'js-ts-vulnerable-app': {
    dir: 'js-ts-vulnerable-app',
    projectSlug: 'fixture-js-ts-demo',
    projectName: 'Stage 2 JS/TS Fixture App',
    repoFullName: 'busyaavaga/fixture-js-ts-app',
    commitSha: 'f1a7000000000000000000000000000000000002',
    workflowName: 'Stage 2 Worker Isolated Scanner Run',
  },
  'workflows-bad': {
    dir: 'workflows-bad',
    projectSlug: 'fixture-workflows-bad-demo',
    projectName: 'Stage 3 Insecure Pipeline Fixture',
    repoFullName: 'busyaavaga/fixture-workflows-bad',
    commitSha: 'f1a7000000000000000000000000000000000003',
    workflowName: 'Stage 3 Worker Pipeline & Dockerfile Scan (Bad)',
  },
  'workflows-good': {
    dir: 'workflows-good',
    projectSlug: 'fixture-workflows-good-demo',
    projectName: 'Stage 3 Hardened Pipeline Fixture',
    repoFullName: 'busyaavaga/fixture-workflows-good',
    commitSha: 'f1a7000000000000000000000000000000000004',
    workflowName: 'Stage 3 Worker Pipeline & Dockerfile Scan (Good)',
  },
} as const;

async function main() {
  const arg = process.argv[2] as keyof typeof FIXTURES | undefined;
  const spec = (arg && FIXTURES[arg]) || FIXTURES['js-ts-vulnerable-app'];
  const fixtureDir = resolve(process.cwd(), 'fixtures', spec.dir);
  if (!existsSync(fixtureDir)) {
    throw new Error(`Fixture repo not found at ${fixtureDir}`);
  }

  const org = await prisma.organisation.findUniqueOrThrow({ where: { slug: 'busyaavaga' } });

  const project = await prisma.project.upsert({
    where: { organisationId_slug: { organisationId: org.id, slug: spec.projectSlug } },
    update: {},
    create: {
      organisationId: org.id,
      name: spec.projectName,
      slug: spec.projectSlug,
      ecosystem: 'JS_TS',
      description: `Controlled fixture repo (${spec.dir}) scanned by real isolated worker binaries`,
      defaultBranch: 'main',
      isDemo: true,
    },
  });

  const repo = await prisma.repositoryConnection.upsert({
    where: {
      organisationId_fullName: {
        organisationId: org.id,
        fullName: spec.repoFullName,
      },
    },
    update: {},
    create: {
      organisationId: org.id,
      projectId: project.id,
      provider: 'LOCAL_DEMO',
      fullName: spec.repoFullName,
      defaultBranch: 'main',
      isDemo: true,
    },
  });

  const commitSha = spec.commitSha;
  const scanRun = await prisma.scanRun.create({
    data: {
      organisationId: org.id,
      projectId: project.id,
      repositoryId: repo.id,
      commitSha,
      branch: 'main',
      provenance: 'LOCAL_ISOLATED',
      workflowName: spec.workflowName,
      status: 'QUEUED',
      policyStatus: 'INCOMPLETE',
      isDemo: true,
    },
  });

  console.log(`Created ScanRun ${scanRun.id}. Executing real scanners in isolated temp directory...`);
  await runRealScannersOnScanRun(scanRun.id, { localPath: fixtureDir });

  await appendAuditLog({
    organisationId: org.id,
    action: 'FIXTURE_REAL_SCAN_COMPLETED',
    targetType: 'ScanRun',
    targetId: scanRun.id,
    metadata: { repository: repo.fullName, commitSha },
  });

  const updated = await prisma.scanRun.findUniqueOrThrow({
    where: { id: scanRun.id },
    include: {
      executions: true,
      policyEvaluations: true,
      occurrences: {
        include: {
          finding: true,
        },
      },
    },
  });

  console.log('\n=== SCAN RUN SUMMARY ===');
  console.log({
    scanRunId: updated.id,
    status: updated.status,
    policyStatus: updated.policyStatus,
    scanPageUrl: `/scans/${updated.id}`,
  });

  console.log('\n=== SCANNER EXECUTIONS ===');
  for (const ex of updated.executions) {
    console.log({
      scanner: ex.scannerName,
      version: ex.scannerVersion,
      ruleset: ex.rulesetVersion,
      vulnDb: ex.vulnDbVersion,
      exitCode: ex.exitCode,
      mode: ex.executionMode,
      status: ex.status,
      durationMs: ex.durationMs,
      findings: ex.findingCount,
    });
  }

  console.log('\n=== DATABASE FINDINGS (SECRET REDACTION VERIFIED) ===');
  for (const occ of updated.occurrences) {
    const f = occ.finding;
    const rawJson = JSON.stringify(occ.rawEvidenceRedactedJson);
    const leakedRawFakeToken = rawJson.includes('ghp_FAKE0123456789abcdef0123456789abcdef') || f.description.includes('ghp_FAKE0123456789abcdef0123456789abcdef');
    console.log({
      findingId: f.id,
      scanner: f.scannerName,
      category: f.category,
      severity: f.severity,
      title: f.title,
      file: f.filePath ?? f.packageName,
      line: f.lineStart,
      leakedRawSecret: leakedRawFakeToken,
      redactedEvidence: occ.rawEvidenceRedactedJson,
      findingPageUrl: `/findings/${f.id}`,
    });
    if (leakedRawFakeToken) {
      throw new Error('SECURITY FAILURE: Raw secret appeared in persisted finding!');
    }
  }
}

main()
  .catch((err) => {
    console.error(err);
    process.exit(1);
  })
  .finally(async () => {
    await prisma.$disconnect();
  });
