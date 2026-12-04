import { createHash } from 'node:crypto';
import { NextRequest } from 'next/server';
import { appendAuditLog, prisma, type Prisma } from '@pipelineguard/db';
import { verifyHmacSha256Signature } from '@pipelineguard/security';
import { checkRateLimit } from '@/lib/rate-limit';

/**
 * GitHub App Webhook Endpoint (Store -> Ack -> Async Worker).
 * - Verifies HMAC-SHA256 signature (`X-Hub-Signature-256`) over the raw body
 * - Deduplicates `X-GitHub-Delivery` IDs against replay attacks
 * - Validates GitHub installation ownership & connected repository
 * - Persists `WebhookDelivery` (`QUEUED`) and enqueues `PROCESS_GITHUB_WEBHOOK` returning 202 immediately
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

  let organisationId: string | null = null;
  let repositoryId: string | null = null;

  if (repoFullName) {
    const repo = await prisma.repositoryConnection.findFirst({
      where: { fullName: repoFullName },
      include: { installation: true },
    });

    if (!repo) {
      await prisma.webhookDelivery.create({
        data: {
          deliveryId,
          event,
          repositoryFullName: repoFullName,
          signatureValid: true,
          status: 'PROCESSED',
          payloadHash,
          errorMessage: 'Repository is not connected in PipelineGuard',
          processedAt: new Date(),
        },
      });
      return Response.json({ status: 'unconnected_repository', repository: repoFullName }, { status: 202 });
    }

    if (repo.installation && installationIdStr && repo.installation.installationId !== installationIdStr) {
      await prisma.webhookDelivery.create({
        data: {
          deliveryId,
          event,
          repositoryFullName: repoFullName,
          signatureValid: true,
          status: 'REJECTED',
          payloadHash,
          errorMessage: 'Installation ID mismatch for connected repository',
        },
      });
      return Response.json({ error: 'Installation ID mismatch for connected repository' }, { status: 403 });
    }

    organisationId = repo.organisationId;
    repositoryId = repo.id;
  } else if (installationIdStr) {
    const installation = await prisma.gitHubInstallation.findUnique({
      where: { installationId: installationIdStr },
    });
    if (!installation) {
      await prisma.webhookDelivery.create({
        data: {
          deliveryId,
          event,
          signatureValid: true,
          status: 'PROCESSED',
          payloadHash,
          errorMessage: 'Installation not mapped to an organisation',
          processedAt: new Date(),
        },
      });
      return Response.json({ status: 'unmapped_installation', event }, { status: 202 });
    }
    organisationId = installation.organisationId;
  } else {
    await prisma.webhookDelivery.create({
      data: {
        deliveryId,
        event,
        signatureValid: true,
        status: 'PROCESSED',
        payloadHash,
        processedAt: new Date(),
      },
    });
    return Response.json({ status: 'ignored_no_target', event }, { status: 202 });
  }

  await prisma.webhookDelivery.create({
    data: {
      deliveryId,
      event,
      repositoryFullName: repoFullName,
      signatureValid: true,
      status: 'QUEUED',
      payloadHash,
    },
  });

  await prisma.durableJob.create({
    data: {
      organisationId,
      type: 'PROCESS_GITHUB_WEBHOOK',
      idempotencyKey: `wh:${deliveryId}`,
      payloadJson: {
        deliveryId,
        event,
        organisationId,
        repositoryId,
        repositoryFullName: repoFullName,
        installationId: installationIdStr,
        payload,
      } as Prisma.InputJsonValue,
    },
  });

  await appendAuditLog({
    organisationId,
    action: `GITHUB_WEBHOOK_QUEUED_${event.toUpperCase()}`,
    targetType: repositoryId ? 'RepositoryConnection' : 'GitHubInstallation',
    targetId: repositoryId ?? installationIdStr ?? deliveryId,
    metadata: { deliveryId, repository: repoFullName } as Prisma.InputJsonValue as Record<string, unknown>,
  });

  return Response.json({ status: 'queued', deliveryId, event }, { status: 202 });
}
