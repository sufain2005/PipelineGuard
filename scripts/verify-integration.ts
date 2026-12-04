import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { existsSync } from 'node:fs';
import { resolve } from 'node:path';
import { spawn } from 'node:child_process';
import { prisma } from '../packages/db/dist/index.js';
import {
  buildReleaseEvidenceBundle,
  signHmacSha256,
} from '../packages/security/dist/index.js';
import {
  handleEvaluatePolicyJob,
  processSingleDurableJob,
  recoverStaleProcessingJobs,
  runRealScannersOnScanRun,
} from '../apps/worker/dist/processor.js';

if (existsSync('.env')) {
  process.loadEnvFile('.env');
}

const PORT = 3108;
const BASE_URL = `http://127.0.0.1:${PORT}`;
const DEMO_PASS = 'PipelineGuard!Demo2026';

async function waitForServer(timeoutMs = 30_000): Promise<void> {
  const start = Date.now();
  while (Date.now() - start < timeoutMs) {
    try {
      const res = await fetch(`${BASE_URL}/api/health`);
      if (res.ok || res.status === 503) return;
    } catch {
      // retry
    }
    await new Promise((r) => setTimeout(r, 400));
  }
  throw new Error(`Next.js integration server failed to start on ${BASE_URL}`);
}

async function signInAndGetCookie(email: string): Promise<string> {
  const res = await fetch(`${BASE_URL}/api/auth/sign-in/email`, {
    method: 'POST',
    headers: { 'content-type': 'application/json', origin: BASE_URL },
    body: JSON.stringify({ email, password: DEMO_PASS }),
  });
  assert.equal(res.status, 200, `Login failed for ${email}: HTTP ${res.status}`);
  const setCookie = res.headers.getSetCookie?.() ?? [];
  const joined = setCookie.map((c) => c.split(';')[0]).join('; ');
  assert.ok(joined.length > 0, `No session cookie returned for ${email}`);
  return joined;
}

async function main() {
  // Force dedicated webhook & CI secrets for integration test process even if blank in local .env
  const webhookSecret = process.env.GITHUB_WEBHOOK_SECRET || 'pg-int-webhook-secret-123456';
  const ciSecret = process.env.CI_INGEST_HMAC_SECRET || 'pg-int-ci-secret-123456';

  let serverLog = '';
  const server = spawn(process.execPath, [resolve('node_modules/next/dist/bin/next'), 'start', '-p', String(PORT)], {
    cwd: resolve('apps/web'),
    env: {
      ...process.env,
      PORT: String(PORT),
      BETTER_AUTH_URL: BASE_URL,
      NEXT_PUBLIC_APP_URL: BASE_URL,
      GITHUB_WEBHOOK_SECRET: webhookSecret,
      CI_INGEST_HMAC_SECRET: ciSecret,
    },
    stdio: ['ignore', 'pipe', 'pipe'],
  });
  server.stdout.on('data', (d) => { serverLog += String(d); });
  server.stderr.on('data', (d) => { serverLog += String(d); });

  const cleanupProjectIds: string[] = [];
  const cleanupDeliveryIds: string[] = [];
  const cleanupJobKeys: string[] = [];

  try {
    try {
      await waitForServer();
    } catch (err) {
      throw new Error(`${err instanceof Error ? err.message : String(err)}\nServer output:\n${serverLog}`);
    }

    const org = await prisma.organisation.findUniqueOrThrow({ where: { slug: 'busyaavaga' } });

    // 1. Live 4-Role RBAC + MFA + Cross-Tenant Isolation
    console.log('[1/8] Verifying 4-role RBAC, Admin MFA enforcement, and cross-tenant isolation...');
    const [viewerCookie, analystCookie, maintainerCookie, adminCookie, outsiderCookie] = await Promise.all([
      signInAndGetCookie('viewer@busyaavaga.local'),
      signInAndGetCookie('analyst@busyaavaga.local'),
      signInAndGetCookie('maintainer@busyaavaga.local'),
      signInAndGetCookie('admin@busyaavaga.local'),
      signInAndGetCookie('outsider@acme-isolated.local'),
    ]);

    const viewerPolicyRes = await fetch(`${BASE_URL}/api/policies`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', origin: BASE_URL, cookie: viewerCookie },
      body: JSON.stringify({ yamlContent: 'version: 1\nname: ViewerHack\n' }),
    });
    assert.equal(viewerPolicyRes.status, 403, 'VIEWER must be blocked from editing policies');

    const analystDryRun = await fetch(`${BASE_URL}/api/policies/dry-run`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', origin: BASE_URL, cookie: analystCookie },
      body: JSON.stringify({ yamlContent: 'version: 1\nname: AnalystTest\n' }),
    });
    assert.equal(analystDryRun.status, 403, 'ANALYST must be blocked from policy:edit dry-run');

    const maintainerDryRun = await fetch(`${BASE_URL}/api/policies/dry-run`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', origin: BASE_URL, cookie: maintainerCookie },
      body: JSON.stringify({ yamlContent: 'version: 1\nname: MaintainerDryRun\nfailOnNewSeverities: [CRITICAL]\n' }),
    });
    assert.equal(maintainerDryRun.status, 200, 'MAINTAINER should execute policy dry-run');

    const crossTenantRes = await fetch(`${BASE_URL}/api/policies`, {
      headers: { cookie: outsiderCookie, 'x-organisation-id': org.id },
    });
    assert.equal(crossTenantRes.status, 403, 'Cross-tenant access must return 403');

    const adminSettingsCheck = await fetch(`${BASE_URL}/api/settings`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', origin: BASE_URL, cookie: adminCookie },
      body: JSON.stringify({
        action: 'UPDATE_ORG_SETTINGS',
        requireAdminMfa: true,
        retentionDays: 90,
        maxDailyScans: 250,
      }),
    });
    // Admin in seed has twoFactorEnabled: false while requireAdminMfa: true -> 403 MFA_ENROLLMENT_REQUIRED (unless user enabled 2FA manually)
    const adminUser = await prisma.user.findUniqueOrThrow({ where: { email: 'admin@busyaavaga.local' } });
    if (!adminUser.twoFactorEnabled) {
      assert.equal(adminSettingsCheck.status, 403, 'Admin without TOTP must hit MFA_ENROLLMENT_REQUIRED');
    } else {
      assert.equal(adminSettingsCheck.status, 200);
    }

    // 2. CSRF Origin enforcement on cookie mutations
    console.log('[2/8] Verifying CSRF Origin check...');
    const csrfBad = await fetch(`${BASE_URL}/api/policies/dry-run`, {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        origin: 'https://evil-attacker.example',
        'sec-fetch-site': 'cross-site',
        cookie: maintainerCookie,
      },
      body: JSON.stringify({ yamlContent: 'version: 1\nname: CsrfAttempt\n' }),
    });
    assert.equal(csrfBad.status, 403, 'Cross-site CSRF mutation must be rejected with 403');

    // Setup throwaway integration project + GitHub repo for isolated webhook / lifecycle / release tests
    const intProj = await prisma.project.create({
      data: {
        organisationId: org.id,
        name: `Stage 8 Integration Probe ${Date.now()}`,
        slug: `stage8-probe-${Date.now()}`,
        ecosystem: 'JS_TS',
        isDemo: false,
      },
    });
    cleanupProjectIds.push(intProj.id);

    const ghRepo = await prisma.repositoryConnection.create({
      data: {
        organisationId: org.id,
        projectId: intProj.id,
        provider: 'GITHUB',
        fullName: `busyaavaga/stage8-int-${Date.now()}`,
        defaultBranch: 'main',
        isDemo: false,
      },
    });

    // 3. Raw Webhook HMAC + Replay Dedup + Async 202 Queue + Worker Delivery
    console.log('[3/8] Verifying webhook signature, replay dedup, async 202 queue, and worker execution...');
    const badDelivId = `deliv-bad-${Date.now()}`;
    cleanupDeliveryIds.push(badDelivId);
    const badWh = await fetch(`${BASE_URL}/api/webhooks/github`, {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        'x-github-delivery': badDelivId,
        'x-github-event': 'push',
        'x-hub-signature-256': 'sha256=deadbeef',
      },
      body: JSON.stringify({ repository: { full_name: ghRepo.fullName } }),
    });
    assert.equal(badWh.status, 401);

    const delivId = `deliv-int-${Date.now()}`;
    cleanupDeliveryIds.push(delivId);
    cleanupJobKeys.push(`wh:${delivId}`);
    const commitSha = '8'.repeat(40);
    const pushBody = JSON.stringify({
      ref: 'refs/heads/main',
      after: commitSha,
      repository: { id: 999111, full_name: ghRepo.fullName },
      head_commit: { message: 'Stage 8 webhook commit', author: { name: 'CI', email: 'ci@local' } },
    });
    const whSig = signHmacSha256(pushBody, webhookSecret);
    const goodWh = await fetch(`${BASE_URL}/api/webhooks/github`, {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        'x-github-delivery': delivId,
        'x-github-event': 'push',
        'x-hub-signature-256': whSig,
      },
      body: pushBody,
    });
    assert.equal(goodWh.status, 202, 'Valid webhook must ack asynchronously with 202');

    const replayWh = await fetch(`${BASE_URL}/api/webhooks/github`, {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        'x-github-delivery': delivId,
        'x-github-event': 'push',
        'x-hub-signature-256': whSig,
      },
      body: pushBody,
    });
    assert.equal(replayWh.status, 200);
    const replayJson = (await replayWh.json()) as { status: string };
    assert.equal(replayJson.status, 'duplicate_ignored');

    // Run worker loop until queued webhook job is processed
    while (await processSingleDurableJob('stage8-int-worker')) {
      // drain
    }
    const commitRec = await prisma.commitRecord.findUnique({
      where: { repositoryId_sha: { repositoryId: ghRepo.id, sha: commitSha } },
    });
    assert.ok(commitRec, 'Worker must materialize CommitRecord asynchronously from webhook job');

    // 4. Malformed CI Payload Rejection
    console.log('[4/8] Verifying malformed CI ingest rejection...');
    const badCiBody = JSON.stringify({ malformed: true });
    const badCiRes = await fetch(`${BASE_URL}/api/ci/ingest`, {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        'x-pipelineguard-signature': signHmacSha256(badCiBody, ciSecret),
      },
      body: badCiBody,
    });
    assert.equal(badCiRes.status, 400);

    // 5. Provenance, Stale Commit Release Block, Passing Commit Gate + SHA-256 Evidence Bundle
    console.log('[5/8] Verifying provenance, stale-SHA block, passing gate, and downloadable SHA-256 bundle...');
    const digest = `sha256:${'a'.repeat(64)}`;
    const staleGateBody = JSON.stringify({
      repositoryFullName: ghRepo.fullName,
      commitSha: '9'.repeat(40),
      releaseTag: 'v8.0.0-blocked',
      artifactName: 'app.tar.gz',
      artifactDigest: digest,
      deploymentEnvironment: 'STAGING',
    });
    const staleRes = await fetch(`${BASE_URL}/api/releases/verify`, {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        'x-pipelineguard-signature': signHmacSha256(staleGateBody, ciSecret),
      },
      body: staleGateBody,
    });
    assert.equal(staleRes.status, 412, 'Release gate must block commit without VERIFIED_CI passing scan');

    const demoScan = await prisma.scanRun.create({
      data: {
        organisationId: org.id,
        projectId: intProj.id,
        repositoryId: ghRepo.id,
        commitSha,
        branch: 'main',
        provenance: 'DEMO_IMPORT',
        status: 'SUCCEEDED',
        policyStatus: 'INCOMPLETE',
        isDemo: true,
      },
    });
    await handleEvaluatePolicyJob(demoScan.id);
    const reloadedDemo = await prisma.scanRun.findUniqueOrThrow({ where: { id: demoScan.id } });
    assert.equal(reloadedDemo.policyStatus, 'INCOMPLETE', 'DEMO_IMPORT scan must never PASS policy gate');

    const passScan = await prisma.scanRun.create({
      data: {
        organisationId: org.id,
        projectId: intProj.id,
        repositoryId: ghRepo.id,
        commitSha,
        branch: 'main',
        provenance: 'VERIFIED_CI',
        workflowRunId: `wf-${Date.now()}`,
        status: 'SUCCEEDED',
        policyStatus: 'PASS',
        isDemo: false,
      },
    });
    const okGateBody = JSON.stringify({
      repositoryFullName: ghRepo.fullName,
      commitSha,
      releaseTag: 'v8.0.0-ok',
      artifactName: 'app.tar.gz',
      artifactDigest: digest,
      deploymentEnvironment: 'STAGING',
    });
    const okGateRes = await fetch(`${BASE_URL}/api/releases/verify`, {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        'x-pipelineguard-signature': signHmacSha256(okGateBody, ciSecret),
      },
      body: okGateBody,
    });
    assert.equal(okGateRes.status, 200);
    const okGateData = (await okGateRes.json()) as { release: { id: string }; evidenceBundleHash: string };
    assert.ok(okGateData.evidenceBundleHash.startsWith('sha256:'));
    assert.ok(passScan.id);

    const bundleRes = await fetch(`${BASE_URL}/api/releases/${okGateData.release.id}/bundle`, {
      headers: { cookie: viewerCookie },
    });
    assert.equal(bundleRes.status, 200);
    const bundleText = await bundleRes.text();
    const expectedBundleHash = `sha256:${createHash('sha256').update(bundleText, 'utf8').digest('hex')}`;
    assert.equal(bundleRes.headers.get('x-pipelineguard-bundle-sha256'), expectedBundleHash);

    // 6. Lifecycle, Exception Expiry, Redaction, & Real Workflow Scanner Execution
    console.log('[6/8] Verifying live lifecycle, expired exception flip, secret redaction, and workflow scanners...');
    const badScan = await prisma.scanRun.create({
      data: {
        organisationId: org.id,
        projectId: intProj.id,
        repositoryId: ghRepo.id,
        commitSha: '1'.repeat(40),
        branch: 'main',
        provenance: 'LOCAL_ISOLATED',
        status: 'QUEUED',
        policyStatus: 'INCOMPLETE',
        isDemo: false,
      },
    });
    cleanupJobKeys.push(`eval:${demoScan.id}`, `eval:${badScan.id}`);
    await runRealScannersOnScanRun(badScan.id, { localPath: resolve('fixtures/workflows-bad') });
    const badFinding = await prisma.finding.findFirstOrThrow({
      where: { repositoryId: ghRepo.id, category: 'PIPELINE' },
    });
    assert.ok(badFinding.dueDate, 'New finding must receive automatic severity SLA dueDate');

    const analystRecord = await prisma.user.findUniqueOrThrow({ where: { email: 'analyst@busyaavaga.local' } });
    const expiredExc = await prisma.securityException.create({
      data: {
        organisationId: org.id,
        projectId: intProj.id,
        findingId: badFinding.id,
        ruleId: badFinding.ruleId,
        scope: 'FINDING',
        scopeValue: badFinding.id,
        reason: 'Stage 8 expired exception test',
        status: 'APPROVED',
        requestedById: analystRecord.id,
        approvedById: analystRecord.id,
        approvedAt: new Date(Date.now() - 7200_000),
        expiresAt: new Date(Date.now() - 3600_000),
      },
    });
    await handleEvaluatePolicyJob(badScan.id);
    const reloadedExc = await prisma.securityException.findUniqueOrThrow({ where: { id: expiredExc.id } });
    assert.equal(reloadedExc.status, 'EXPIRED', 'Expired exception must transition to EXPIRED during policy eval');

    const redactionBundle = buildReleaseEvidenceBundle({
      generatedAt: new Date().toISOString(),
      organisation: { id: org.id, name: org.name, slug: org.slug },
      repository: { id: ghRepo.id, fullName: ghRepo.fullName, defaultBranch: 'main' },
      release: {
        id: 'r',
        releaseTag: 'v1',
        commitSha,
        artifactName: 'a.tgz',
        artifactDigest: digest,
        provenanceUri: null,
        deploymentEnvironment: 'STAGING',
        gateOutcome: 'APPROVED',
        deploymentOutcome: 'DEPLOYED',
        approvedByEmail: null,
        approvedAt: null,
        isOverride: false,
        overrideReason: null,
        overrideExpiresAt: null,
        notes: 'ghp_FAKE0123456789abcdef0123456789abcdef',
      },
      verificationScan: null,
      auditTrail: [],
    });
    assert.ok(!redactionBundle.serializedJson.includes('ghp_FAKE0123456789abcdef0123456789abcdef'));

    // 7. Worker Crash / Restart Recovery
    console.log('[7/8] Verifying stale PROCESSING lock recovery...');
    const staleKey = `stage8-stale-${Date.now()}`;
    cleanupJobKeys.push(staleKey);
    const staleJob = await prisma.durableJob.create({
      data: {
        organisationId: org.id,
        type: 'RETENTION_SWEEP',
        idempotencyKey: staleKey,
        payloadJson: { stage8: true },
        status: 'PROCESSING',
        attempts: 1,
        lockedAt: new Date(Date.now() - 10 * 60_000),
        lockedBy: 'dead-worker',
      },
    });
    const recovered = await recoverStaleProcessingJobs(5 * 60_000);
    assert.ok(recovered >= 1);
    const recoveredJob = await prisma.durableJob.findUniqueOrThrow({ where: { id: staleJob.id } });
    assert.equal(recoveredJob.status, 'FAILED');

    // 8. PostgreSQL AuditLog Immutability Trigger
    console.log('[8/8] Verifying PostgreSQL AuditLog append-only trigger...');
    const latestAudit = await prisma.auditLog.findFirstOrThrow({ orderBy: { createdAt: 'desc' } });
    await assert.rejects(
      prisma.$executeRawUnsafe(`DELETE FROM "AuditLog" WHERE id = $1`, latestAudit.id),
      /AuditLog is append-only/,
    );

    console.log('ALL STAGE 8 POSTGRESQL + HTTP INTEGRATION CHECKS PASSED (8/8).');
  } finally {
    for (const pid of cleanupProjectIds) {
      await prisma.project.deleteMany({ where: { id: pid } }).catch(() => undefined);
    }
    if (cleanupDeliveryIds.length > 0) {
      await prisma.webhookDelivery.deleteMany({ where: { deliveryId: { in: cleanupDeliveryIds } } }).catch(() => undefined);
    }
    if (cleanupJobKeys.length > 0) {
      await prisma.durableJob.deleteMany({ where: { idempotencyKey: { in: cleanupJobKeys } } }).catch(() => undefined);
    }
    server.kill();
    await prisma.$disconnect();
  }
}

main().catch((err) => {
  console.error('Stage 8 integration suite failed:', err);
  process.exit(1);
});
