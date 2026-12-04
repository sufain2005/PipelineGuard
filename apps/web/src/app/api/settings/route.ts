import { NextRequest } from 'next/server';
import { appendAuditLog, prisma } from '@pipelineguard/db';
import { decryptSecret, encryptSecret } from '@pipelineguard/security';
import { ROLES } from '@pipelineguard/shared';
import { z } from 'zod';
import { authErrorResponse, requireOrgPermission } from '@/lib/rbac';

const SettingsActionSchema = z.discriminatedUnion('action', [
  z.object({
    action: z.literal('UPDATE_ORG_SETTINGS'),
    requireAdminMfa: z.boolean(),
    retentionDays: z.number().int().min(7).max(3650),
    maxDailyScans: z.number().int().min(1).max(10000),
  }),
  z.object({
    action: z.literal('UPSERT_MEMBER'),
    email: z.string().email(),
    role: z.enum(ROLES),
  }),
  z.object({
    action: z.literal('REMOVE_MEMBER'),
    memberId: z.string().min(1),
  }),
  z.object({
    action: z.literal('ROTATE_INTEGRATION_SECRET'),
    integrationId: z.string().min(1),
    newSecret: z.string().min(4).max(8192).optional(),
  }),
]);

export async function POST(req: NextRequest) {
  try {
    const body = await req.json();
    const parsed = SettingsActionSchema.safeParse(body);
    if (!parsed.success) {
      return Response.json(
        { error: 'Invalid settings payload', details: parsed.error.flatten() },
        { status: 400 },
      );
    }

    const data = parsed.data;

    if (data.action === 'UPDATE_ORG_SETTINGS') {
      const ctx = await requireOrgPermission('retention:manage');
      const updated = await prisma.organisation.update({
        where: { id: ctx.organisation.id },
        data: {
          requireAdminMfa: data.requireAdminMfa,
          retentionDays: data.retentionDays,
          maxDailyScans: data.maxDailyScans,
        },
      });
      await appendAuditLog({
        organisationId: ctx.organisation.id,
        actorUserId: ctx.user.id,
        actorEmail: ctx.user.email,
        actorRole: ctx.effectiveRole,
        action: 'ORGANISATION_SETTINGS_UPDATED',
        targetType: 'Organisation',
        targetId: ctx.organisation.id,
        metadata: {
          requireAdminMfa: data.requireAdminMfa,
          retentionDays: data.retentionDays,
          maxDailyScans: data.maxDailyScans,
        },
      });
      return Response.json({ organisation: updated });
    }

    if (data.action === 'UPSERT_MEMBER') {
      const ctx = await requireOrgPermission('member:manage');
      const user = await prisma.user.findUnique({ where: { email: data.email.trim().toLowerCase() } });
      if (!user) {
        return Response.json(
          { error: `No registered user found with email ${data.email}. Have them sign up on /auth first.` },
          { status: 404 },
        );
      }

      if (user.id === ctx.user.id && data.role !== 'ORG_ADMIN') {
        const adminCount = await prisma.organisationMember.count({
          where: { organisationId: ctx.organisation.id, role: 'ORG_ADMIN' },
        });
        if (adminCount <= 1) {
          return Response.json(
            { error: 'Cannot demote the last Organisation Admin.' },
            { status: 400 },
          );
        }
      }

      const member = await prisma.organisationMember.upsert({
        where: {
          organisationId_userId: { organisationId: ctx.organisation.id, userId: user.id },
        },
        create: {
          organisationId: ctx.organisation.id,
          userId: user.id,
          role: data.role,
        },
        update: { role: data.role },
      });

      await appendAuditLog({
        organisationId: ctx.organisation.id,
        actorUserId: ctx.user.id,
        actorEmail: ctx.user.email,
        actorRole: ctx.effectiveRole,
        action: 'MEMBER_ROLE_UPDATED',
        targetType: 'OrganisationMember',
        targetId: member.id,
        metadata: { targetEmail: user.email, role: data.role },
      });

      return Response.json({ member });
    }

    if (data.action === 'REMOVE_MEMBER') {
      const ctx = await requireOrgPermission('member:manage');
      const target = await prisma.organisationMember.findFirst({
        where: { id: data.memberId, organisationId: ctx.organisation.id },
        include: { user: { select: { email: true } } },
      });
      if (!target) {
        return Response.json({ error: 'Member not found in active organisation.' }, { status: 404 });
      }
      if (target.role === 'ORG_ADMIN') {
        const adminCount = await prisma.organisationMember.count({
          where: { organisationId: ctx.organisation.id, role: 'ORG_ADMIN' },
        });
        if (adminCount <= 1) {
          return Response.json(
            { error: 'Cannot remove the last Organisation Admin.' },
            { status: 400 },
          );
        }
      }

      await prisma.organisationMember.delete({ where: { id: target.id } });
      await appendAuditLog({
        organisationId: ctx.organisation.id,
        actorUserId: ctx.user.id,
        actorEmail: ctx.user.email,
        actorRole: ctx.effectiveRole,
        action: 'MEMBER_REMOVED',
        targetType: 'OrganisationMember',
        targetId: target.id,
        metadata: { removedEmail: target.user.email },
      });
      return Response.json({ removed: true });
    }

    // ROTATE_INTEGRATION_SECRET
    const ctx = await requireOrgPermission('integration:manage');
    const cfg = await prisma.integrationConfig.findFirst({
      where: { id: data.integrationId, organisationId: ctx.organisation.id },
    });
    if (!cfg) {
      return Response.json({ error: 'Integration not found in active organisation.' }, { status: 404 });
    }

    let plaintext = data.newSecret;
    if (!plaintext) {
      if (!cfg.encryptedSecretCiphertext || !cfg.encryptedSecretIv || !cfg.encryptedSecretTag || !cfg.secretKeyVersion) {
        return Response.json(
          { error: 'No stored secret to re-encrypt. Provide a new secret value.' },
          { status: 400 },
        );
      }
      plaintext = decryptSecret({
        ciphertext: cfg.encryptedSecretCiphertext,
        iv: cfg.encryptedSecretIv,
        tag: cfg.encryptedSecretTag,
        keyVersion: cfg.secretKeyVersion,
      });
    }

    const rotated = encryptSecret(plaintext);
    const updated = await prisma.integrationConfig.update({
      where: { id: cfg.id },
      data: {
        encryptedSecretCiphertext: rotated.ciphertext,
        encryptedSecretIv: rotated.iv,
        encryptedSecretTag: rotated.tag,
        secretKeyVersion: rotated.keyVersion,
      },
      select: { id: true, name: true, secretKeyVersion: true, updatedAt: true },
    });

    await appendAuditLog({
      organisationId: ctx.organisation.id,
      actorUserId: ctx.user.id,
      actorEmail: ctx.user.email,
      actorRole: ctx.effectiveRole,
      action: 'INTEGRATION_SECRET_ROTATED',
      targetType: 'IntegrationConfig',
      targetId: cfg.id,
      metadata: {
        name: cfg.name,
        newKeyVersion: rotated.keyVersion,
        secretReplaced: Boolean(data.newSecret),
      },
    });

    return Response.json({ integration: updated });
  } catch (err) {
    return authErrorResponse(err);
  }
}
