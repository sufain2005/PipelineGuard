import { NextRequest } from 'next/server';
import { appendAuditLog, prisma, type Prisma } from '@pipelineguard/db';
import { encryptSecret } from '@pipelineguard/security';
import { z } from 'zod';
import { authErrorResponse, requireOrgPermission } from '@/lib/rbac';

const SaveIntegrationSchema = z.object({
  type: z.enum(['GITHUB_APP', 'SENTINEL_DESK', 'SLACK_WEBHOOK']),
  name: z.string().min(2).max(80),
  isEnabled: z.boolean(),
  publicConfig: z.record(z.string(), z.unknown()).default({}),
  secretValue: z.string().min(4).max(8192).optional(),
});

export async function GET() {
  try {
    const ctx = await requireOrgPermission('dashboard:view');
    const rows = await prisma.integrationConfig.findMany({
      where: { organisationId: ctx.organisation.id },
      select: {
        id: true,
        type: true,
        name: true,
        isEnabled: true,
        publicConfigJson: true,
        secretKeyVersion: true,
        lastVerifiedAt: true,
        lastError: true,
        updatedAt: true,
      },
      orderBy: { updatedAt: 'desc' },
    });
    // Never return ciphertext/plaintext secret values to browser
    return Response.json({
      integrations: rows.map((r) => ({
        ...r,
        hasSecretConfigured: Boolean(r.secretKeyVersion),
      })),
    });
  } catch (err) {
    return authErrorResponse(err);
  }
}

export async function POST(req: NextRequest) {
  try {
    // Requires ORG_ADMIN + TOTP MFA when requireAdminMfa is true
    const ctx = await requireOrgPermission('integration:manage');
    const body = await req.json();
    const parsed = SaveIntegrationSchema.safeParse(body);
    if (!parsed.success) {
      return Response.json({ error: 'Invalid integration payload', details: parsed.error.flatten() }, { status: 400 });
    }

    let encryptedFields: {
      encryptedSecretCiphertext?: string;
      encryptedSecretIv?: string;
      encryptedSecretTag?: string;
      secretKeyVersion?: string;
    } = {};

    if (parsed.data.secretValue) {
      const enc = encryptSecret(parsed.data.secretValue);
      encryptedFields = {
        encryptedSecretCiphertext: enc.ciphertext,
        encryptedSecretIv: enc.iv,
        encryptedSecretTag: enc.tag,
        secretKeyVersion: enc.keyVersion,
      };
    }

    const saved = await prisma.integrationConfig.upsert({
      where: {
        organisationId_type_name: {
          organisationId: ctx.organisation.id,
          type: parsed.data.type,
          name: parsed.data.name,
        },
      },
      create: {
        organisationId: ctx.organisation.id,
        type: parsed.data.type,
        name: parsed.data.name,
        isEnabled: parsed.data.isEnabled,
        publicConfigJson: parsed.data.publicConfig as Prisma.InputJsonValue,
        ...encryptedFields,
      },
      update: {
        isEnabled: parsed.data.isEnabled,
        publicConfigJson: parsed.data.publicConfig as Prisma.InputJsonValue,
        ...encryptedFields,
      },
      select: {
        id: true,
        type: true,
        name: true,
        isEnabled: true,
        publicConfigJson: true,
        secretKeyVersion: true,
        updatedAt: true,
      },
    });

    await appendAuditLog({
      organisationId: ctx.organisation.id,
      actorUserId: ctx.user.id,
      actorEmail: ctx.user.email,
      actorRole: ctx.effectiveRole,
      action: 'INTEGRATION_UPDATED',
      targetType: 'IntegrationConfig',
      targetId: saved.id,
      metadata: {
        type: saved.type,
        name: saved.name,
        isEnabled: saved.isEnabled,
        secretRotated: Boolean(parsed.data.secretValue),
      },
    });

    return Response.json({ integration: saved });
  } catch (err) {
    return authErrorResponse(err);
  }
}
