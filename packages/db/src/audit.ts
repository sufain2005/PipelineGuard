import { createHash } from 'node:crypto';
import type { Prisma, Role } from '@prisma/client';
import { redactUnknown } from '@pipelineguard/shared';
import { prisma } from './index.js';

export interface AppendAuditInput {
  organisationId?: string | null;
  actorUserId?: string | null;
  actorEmail?: string | null;
  actorRole?: Role | null;
  action: string;
  targetType: string;
  targetId?: string | null;
  ipAddress?: string | null;
  userAgent?: string | null;
  metadata?: Record<string, unknown>;
}

export function computeAuditEntryHash(payload: {
  prevHash: string | null;
  organisationId: string | null;
  actorUserId: string | null;
  action: string;
  targetType: string;
  targetId: string | null;
  metadataJson: unknown;
  createdAtIso: string;
}): string {
  const canonical = JSON.stringify({
    prevHash: payload.prevHash ?? 'GENESIS',
    organisationId: payload.organisationId,
    actorUserId: payload.actorUserId,
    action: payload.action,
    targetType: payload.targetType,
    targetId: payload.targetId,
    metadataJson: payload.metadataJson,
    createdAtIso: payload.createdAtIso,
  });
  return createHash('sha256').update(canonical).digest('hex');
}

/**
 * Appends an immutable, hash-chained audit record.
 * Database triggers prevent UPDATE/DELETE on AuditLog.
 */
export async function appendAuditLog(
  input: AppendAuditInput,
  tx?: Prisma.TransactionClient,
) {
  const client = tx ?? prisma;
  const latest = await client.auditLog.findFirst({
    where: input.organisationId ? { organisationId: input.organisationId } : undefined,
    orderBy: [{ createdAt: 'desc' }, { id: 'desc' }],
    select: { entryHash: true },
  });

  const createdAt = new Date();
  const safeMetadata = redactUnknown(input.metadata ?? {}) as Prisma.InputJsonValue;
  const prevHash = latest?.entryHash ?? null;
  const entryHash = computeAuditEntryHash({
    prevHash,
    organisationId: input.organisationId ?? null,
    actorUserId: input.actorUserId ?? null,
    action: input.action,
    targetType: input.targetType,
    targetId: input.targetId ?? null,
    metadataJson: safeMetadata,
    createdAtIso: createdAt.toISOString(),
  });

  return client.auditLog.create({
    data: {
      organisationId: input.organisationId ?? null,
      actorUserId: input.actorUserId ?? null,
      actorEmail: input.actorEmail ?? null,
      actorRole: input.actorRole ?? null,
      action: input.action,
      targetType: input.targetType,
      targetId: input.targetId ?? null,
      ipAddress: input.ipAddress ?? null,
      userAgent: input.userAgent ?? null,
      metadataJson: safeMetadata,
      prevHash,
      entryHash,
      createdAt,
    },
  });
}
