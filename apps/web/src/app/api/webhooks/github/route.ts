import { createHash } from 'node:crypto';
import { NextRequest } from 'next/server';
import { appendAuditLog, prisma, type Prisma } from '@pipelineguard/db';
import { verifyHmacSha256Signature } from '@pipelineguard/security';
import { checkRateLimit } from '@/lib/rate-limit';

/**
 * GitHub App Webhook Endpoint.
 * - Verifies HMAC-SHA256 signature (`X-Hub-Signature-256`) before processing
 * - Deduplicates `X-GitHub-Delivery` IDs against replay attacks
 * - Validates GitHub installation ownership & connected repository
 * - Updates Commits & Pull Requests and queues durable processing (no heavy sync work in handler)
 */
export async function POST(req: NextRequest) {
  const rl = checkRateLimit(`gh-webhook:${req.headers.get('x-forwarded-for') ?? 'local'}`, 120, 60_000);
  if (!rl.allowed) {
    return Response.json({ error: 'Webhook rate limit exceeded' }, { status: 429 });
  }

  const webhookSecret = process.env.GITHUB_WEBHOOK_SECRET;
  if (!webhookSecret) {
    return Response.json({ error: 'GITHUB_WEBHOOK_SECRET not configured' }, { status: 503 });
  }

  const rawBody = await req.text();
  const signature = req.headers.get('x-hub-signature-256');
  const deliveryId = req.headers.get('x-github-delivery');
  const event = req.headers.get('x-github-event') || 'unknown';
  const payloadHash = createHash('sha256').update(rawBody).digest('hex');

  if (!deliveryId) {
    return Response.json({ error: 'Missing X-GitHub-Delivery header' }, { status: 400 });
  }

  const sigValid = verifyHmacSha256Signature(rawBody, signature, webhookSecret);
  if (!sigValid) {
    await prisma.webhookDelivery.upsert({
      where: { deliveryId },
      create: {
        deliveryId,
        event,
        signatureValid: false,
        status: 'REJECTED',
        payloadHash,
        errorMessage: 'Invalid X-Hub-Signature-256',
      },
      update: {},
    });
    return Response.json({ error: 'Invalid webhook signature' }, { status: 401 });
  }

  // Deduplicate replay deliveries
  const existingDelivery = await prisma.webhookDelivery.findUnique({ where: { deliveryId } });
  if (existingDelivery) {
    return Response.json({ status: 'duplicate_ignored', deliveryId }, { status: 200 });
  }

  let payload: Record<string, unknown>;
  try {
    payload = JSON.parse(rawBody) as Record<string, unknown>;
  } catch {
    return Response.json({ error: 'Invalid JSON body' }, { status: 400 });
  }

  const repoObj = payload.repository as { id?: number; full_name?: string } | undefined;
  const repoFullName = repoObj?.full_name ?? null;
  const installationObj = payload.installation as { id?: number } | undefined;
  const installationIdStr = installationObj?.id ? String(installationObj.id) : null;

  await prisma.webhookDelivery.create({
    data: {
      deliveryId,
      event,
      repositoryFullName: repoFullName,
      signatureValid: true,
      status: 'PROCESSED',
      payloadHash,
      processedAt: new Date(),
    },
  });

  if (!repoFullName) {
    return Response.json({ status: 'ignored_no_repo', event }, { status: 200 });
  }

  const repo = await prisma.repositoryConnection.findFirst({
    where: { fullName: repoFullName },
    include: { installation: true },
  });

  if (!repo) {
    return Response.json({ status: 'unconnected_repository', repository: repoFullName }, { status: 202 });
  }

  // Validate installation ownership if repository is bound to a specific GitHub installation
  if (repo.installation && installationIdStr && repo.installation.installationId !== installationIdStr) {
    return Response.json({ error: 'Installation ID mismatch for connected repository' }, { status: 403 });
  }

  if (event === 'push' && typeof payload.after === 'string') {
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
  } else if (event === 'pull_request' && payload.pull_request && typeof payload.pull_request === 'object') {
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
    if (typeof pr.number === 'number' && pr.head?.sha) {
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
    }
  }

  await appendAuditLog({
    organisationId: repo.organisationId,
    action: `GITHUB_WEBHOOK_${event.toUpperCase()}`,
    targetType: 'RepositoryConnection',
    targetId: repo.id,
    metadata: { deliveryId, repository: repoFullName } as Prisma.InputJsonValue as Record<string, unknown>,
  });

  return Response.json({ status: 'processed', deliveryId, event }, { status: 200 });
}
