import { NextRequest } from 'next/server';
import { appendAuditLog, prisma } from '@pipelineguard/db';
import {
  decryptSecret,
  exchangeInstallationToken,
  signGitHubAppJwt,
  verifyGitHubRepoAccess,
} from '@pipelineguard/security';
import { z } from 'zod';
import { authErrorResponse, requireOrgPermission } from '@/lib/rbac';

const VerifyRepoSchema = z.object({
  repositoryId: z.string().min(1),
  installationId: z.string().regex(/^\d+$/).optional(),
});

/**
 * Verifies live GitHub App installation access for a connected repository, updates
 * `webhookVerified` / `githubRepoId` / `lastSyncedAt`, and records an audit entry.
 */
export async function POST(req: NextRequest) {
  try {
    const ctx = await requireOrgPermission('integration:manage');
    const body = await req.json();
    const parsed = VerifyRepoSchema.safeParse(body);
    if (!parsed.success) {
      return Response.json({ error: 'Invalid verification request', details: parsed.error.flatten() }, { status: 400 });
    }

    const repo = await prisma.repositoryConnection.findFirst({
      where: { id: parsed.data.repositoryId, organisationId: ctx.organisation.id },
      include: { installation: true },
    });
    if (!repo) {
      return Response.json({ error: 'Repository connection not found in this organisation.' }, { status: 404 });
    }

    const appConfig = await prisma.integrationConfig.findFirst({
      where: { organisationId: ctx.organisation.id, type: 'GITHUB_APP', isEnabled: true },
      orderBy: { updatedAt: 'desc' },
    });
    const publicCfg = (appConfig?.publicConfigJson ?? {}) as { appId?: string; installationId?: string };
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

    const installationId =
      parsed.data.installationId ||
      repo.installation?.installationId ||
      publicCfg.installationId ||
      '';

    if (!appId || !privateKey || !installationId) {
      return Response.json(
        {
          error:
            'GitHub App ID, private key, and numeric installation ID are required (configure in /integrations or .env).',
        },
        { status: 400 },
      );
    }

    const appJwt = signGitHubAppJwt(appId, privateKey);
    const { token, permissions } = await exchangeInstallationToken(appJwt, installationId);
    const access = await verifyGitHubRepoAccess(token, repo.fullName);

    if (!access.accessible) {
      if (appConfig) {
        await prisma.integrationConfig.update({
          where: { id: appConfig.id },
          data: { lastError: access.error ?? 'Repository access denied by GitHub' },
        });
      }
      return Response.json(
        { error: access.error ?? 'GitHub App does not have access to this repository.' },
        { status: 403 },
      );
    }

    const installation = await prisma.gitHubInstallation.upsert({
      where: { installationId },
      create: {
        organisationId: ctx.organisation.id,
        installationId,
        accountLogin: repo.fullName.split('/')[0] ?? 'github-org',
        accountType: 'Organization',
        status: 'ACTIVE',
      },
      update: { status: 'ACTIVE' },
    });

    const updatedRepo = await prisma.repositoryConnection.update({
      where: { id: repo.id },
      data: {
        installationRefId: installation.id,
        githubRepoId: access.githubRepoId ?? repo.githubRepoId,
        defaultBranch: access.defaultBranch ?? repo.defaultBranch,
        webhookVerified: true,
        lastSyncedAt: new Date(),
      },
    });

    if (appConfig) {
      await prisma.integrationConfig.update({
        where: { id: appConfig.id },
        data: { lastVerifiedAt: new Date(), lastError: null },
      });
    }

    await appendAuditLog({
      organisationId: ctx.organisation.id,
      actorUserId: ctx.user.id,
      actorEmail: ctx.user.email,
      actorRole: ctx.effectiveRole,
      action: 'GITHUB_REPO_ACCESS_VERIFIED',
      targetType: 'RepositoryConnection',
      targetId: repo.id,
      metadata: { fullName: repo.fullName, installationId, permissions },
    });

    return Response.json({ repository: updatedRepo, permissions });
  } catch (err) {
    return authErrorResponse(err);
  }
}
