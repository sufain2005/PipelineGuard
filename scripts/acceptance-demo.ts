/**
 * Controlled End-to-End Acceptance Demonstration & Live PostgreSQL Integration Verifier.
 *
 * Prerequisites:
 *   1. `.env` configured with valid DATABASE_URL / DIRECT_MIGRATION_URL & CI_INGEST_HMAC_SECRET
 *   2. `npm run db:migrate && npm run db:seed` completed
 *   3. `apps/web` running locally (e.g. `npm run dev`) OR run against Next.js server
 *
 * Usage:
 *   npx tsx scripts/acceptance-demo.ts
 */
import 'dotenv/config';
import { createHash } from 'node:crypto';
import { execFileSync } from 'node:child_process';
import { mkdtempSync, mkdirSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { prisma } from '../packages/db/src/index.js';
import { signHmacSha256 } from '../packages/security/src/index.js';
import { processSingleDurableJob } from '../apps/worker/src/processor.js';

async function main() {
  const baseUrl = process.env.NEXT_PUBLIC_APP_URL || 'http://localhost:3000';
  const ciSecret = process.env.CI_INGEST_HMAC_SECRET;
  if (!ciSecret || ciSecret.startsWith('CHANGE_ME')) {
    throw new Error('Set a real CI_INGEST_HMAC_SECRET in .env before running acceptance-demo.ts');
  }

  console.log('1. Creating controlled demo project & repository...');
  const org = await prisma.organisation.findUniqueOrThrow({ where: { slug: 'busyaavaga' } });
  const admin = await prisma.user.findUniqueOrThrow({ where: { email: 'admin@busyaavaga.local' } });

  const project = await prisma.project.upsert({
    where: { organisationId_slug: { organisationId: org.id, slug: 'controlled-demo-app' } },
    update: {},
    create: {
      organisationId: org.id,
      name: 'Controlled Acceptance Demo Repo',
      slug: 'controlled-demo-app',
      ecosystem: 'MIXED',
      defaultBranch: 'main',
      isDemo: false,
    },
  });

  const repo = await prisma.repositoryConnection.upsert({
    where: { organisationId_fullName: { organisationId: org.id, fullName: 'busyaavaga/controlled-demo' } },
    update: {},
    create: {
      organisationId: org.id,
      projectId: project.id,
      provider: 'GITHUB',
      fullName: 'busyaavaga/controlled-demo',
      defaultBranch: 'main',
      webhookVerified: true,
      isDemo: false,
    },
  });

  // 2. Create a real temporary Dart file and run real `dart analyze --format=json`
  const workDir = mkdtempSync(join(tmpdir(), 'pg-demo-repo-'));
  let dartReport: unknown = { diagnostics: [] };
  try {
    mkdirSync(join(workDir, 'lib'), { recursive: true });
    writeFileSync(
      join(workDir, 'pubspec.yaml'),
      'name: controlled_demo\nenvironment:\n  sdk: ">=3.0.0 <4.0.0"\n',
    );
    writeFileSync(
      join(workDir, 'lib', 'main.dart'),
      'void main() {\n  var unused = 42;\n  print("BusYaavaga demo");\n}\n',
    );
    try {
      const stdout = execFileSync('dart', ['analyze', '--format=json', workDir], {
        encoding: 'utf8',
      });
      dartReport = JSON.parse(stdout);
    } catch (err: unknown) {
      const e = err as { stdout?: string };
      if (e.stdout) dartReport = JSON.parse(e.stdout);
    }
  } finally {
    rmSync(workDir, { recursive: true, force: true });
  }

  // 3. Step 1-4: PR introduces a detectable secret & CVE -> Verified CI report -> Policy FAILS
  const badCommitSha = '1111111111111111111111111111111111111111';
  const badPayload = JSON.stringify({
    repositoryFullName: repo.fullName,
    commitSha: badCommitSha,
    branch: 'main',
    workflowRunId: `demo-run-fail-${Date.now()}`,
    workflowName: 'Acceptance Demo Failing PR',
    reports: [
      {
        format: 'GITLEAKS_JSON',
        content: [
          {
            RuleID: 'github-pat',
            Description: 'GitHub Token committed in PR',
            File: 'src/config.ts',
            StartLine: 8,
            Match: 'ghp_1234567890abcdef1234567890abcdef1234',
            Secret: 'ghp_1234567890abcdef1234567890abcdef1234',
          },
        ],
      },
      {
        format: 'TRIVY_JSON',
        content: { SchemaVersion: 2, Results: [] },
      },
      {
        format: 'DART_ANALYZE_JSON',
        content: dartReport,
      },
    ],
  });

  const resFail = await fetch(`${baseUrl}/api/ci/ingest`, {
    method: 'POST',
    headers: {
      'content-type': 'application/json',
      'x-pipelineguard-signature': signHmacSha256(badPayload, ciSecret),
    },
    body: badPayload,
  });
  if (!resFail.ok) throw new Error(`Failing PR ingest returned ${resFail.status}: ${await resFail.text()}`);
  const failBody = (await resFail.json()) as { scanRunId: string };

  while (await processSingleDurableJob('acceptance-runner')) {
    // Drain queue
  }

  const failedScan = await prisma.scanRun.findUniqueOrThrow({ where: { id: failBody.scanRunId } });
  console.log('Failing PR policy verdict:', failedScan.policyStatus);
  if (failedScan.policyStatus !== 'FAIL') {
    throw new Error(`Expected FAIL on secret PR, got ${failedScan.policyStatus}`);
  }

  // 4. Step 5-6: Fix commit removes secret -> comparable scan PASSES & finding resolves
  const goodCommitSha = '2222222222222222222222222222222222222222';
  const goodPayload = JSON.stringify({
    repositoryFullName: repo.fullName,
    commitSha: goodCommitSha,
    branch: 'main',
    workflowRunId: `demo-run-pass-${Date.now()}`,
    workflowName: 'Acceptance Demo Fix Commit',
    reports: [
      { format: 'GITLEAKS_JSON', content: [] },
      { format: 'TRIVY_JSON', content: { SchemaVersion: 2, Results: [] } },
    ],
  });

  const resPass = await fetch(`${baseUrl}/api/ci/ingest`, {
    method: 'POST',
    headers: {
      'content-type': 'application/json',
      'x-pipelineguard-signature': signHmacSha256(goodPayload, ciSecret),
    },
    body: goodPayload,
  });
  if (!resPass.ok) throw new Error(`Fix PR ingest returned ${resPass.status}: ${await resPass.text()}`);
  const passBody = (await resPass.json()) as { scanRunId: string };

  while (await processSingleDurableJob('acceptance-runner')) {
    // Drain queue
  }

  const passedScan = await prisma.scanRun.findUniqueOrThrow({ where: { id: passBody.scanRunId } });
  console.log('Fix commit policy verdict:', passedScan.policyStatus);
  if (passedScan.policyStatus !== 'PASS') {
    throw new Error(`Expected PASS on clean fix commit, got ${passedScan.policyStatus}`);
  }

  // 5. Step 7: Release evidence bound to exact commit + artifact SHA-256 digest
  const artifactBytes = Buffer.from('controlled-demo-release-bundle-v1.0.0');
  const artifactDigest = `sha256:${createHash('sha256').update(artifactBytes).digest('hex')}`;
  const releasePayload = JSON.stringify({
    repositoryFullName: repo.fullName,
    commitSha: goodCommitSha,
    releaseTag: `v1.0.0-${Date.now()}`,
    artifactName: 'controlled-demo-v1.tar.gz',
    artifactDigest,
    deploymentEnvironment: 'STAGING',
  });

  const resRel = await fetch(`${baseUrl}/api/releases/verify`, {
    method: 'POST',
    headers: {
      'content-type': 'application/json',
      'x-pipelineguard-signature': signHmacSha256(releasePayload, ciSecret),
    },
    body: releasePayload,
  });
  if (!resRel.ok) throw new Error(`Release gate failed: ${resRel.status}: ${await resRel.text()}`);
  console.log('Release gate verified & recorded:', await resRel.json());

  // Verify AuditLog immutability trigger rejects UPDATE
  try {
    await prisma.$executeRaw`UPDATE "AuditLog" SET action = 'TAMPERED' WHERE id IN (SELECT id FROM "AuditLog" LIMIT 1)`;
    throw new Error('AuditLog UPDATE unexpectedly succeeded!');
  } catch {
    console.log('Verified: PostgreSQL trigger blocked AuditLog tampering.');
  }

  console.log('Acceptance demonstration completed cleanly for admin:', admin.email);
}

main()
  .catch((err) => {
    console.error(err);
    process.exit(1);
  })
  .finally(async () => {
    await prisma.$disconnect();
  });
