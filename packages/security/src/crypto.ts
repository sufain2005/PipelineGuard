import { createCipheriv, createDecipheriv, createHmac, randomBytes, timingSafeEqual } from 'node:crypto';

export interface EncryptedSecret {
  ciphertext: string;
  iv: string;
  tag: string;
  keyVersion: string;
}

function loadMasterKey(version: string, env: Record<string, string | undefined> = process.env): Buffer {
  const envName = `ENCRYPTION_KEY_${version.toUpperCase()}`;
  const raw = env[envName];
  if (!raw || !/^[0-9a-fA-F]{64}$/.test(raw)) {
    throw new Error(`Missing or invalid 32-byte hex key in ${envName}`);
  }
  return Buffer.from(raw, 'hex');
}

export function encryptSecret(
  plaintext: string,
  env: Record<string, string | undefined> = process.env,
): EncryptedSecret {
  const keyVersion = env.ACTIVE_ENCRYPTION_KEY_VERSION || 'v1';
  const key = loadMasterKey(keyVersion, env);
  const iv = randomBytes(12);
  const cipher = createCipheriv('aes-256-gcm', key, iv);
  const encrypted = Buffer.concat([cipher.update(plaintext, 'utf8'), cipher.final()]);
  const tag = cipher.getAuthTag();
  return {
    ciphertext: encrypted.toString('base64'),
    iv: iv.toString('base64'),
    tag: tag.toString('base64'),
    keyVersion,
  };
}

export function decryptSecret(
  payload: EncryptedSecret,
  env: Record<string, string | undefined> = process.env,
): string {
  const key = loadMasterKey(payload.keyVersion, env);
  const decipher = createDecipheriv('aes-256-gcm', key, Buffer.from(payload.iv, 'base64'));
  decipher.setAuthTag(Buffer.from(payload.tag, 'base64'));
  const decrypted = Buffer.concat([
    decipher.update(Buffer.from(payload.ciphertext, 'base64')),
    decipher.final(),
  ]);
  return decrypted.toString('utf8');
}

/**
 * Verifies GitHub X-Hub-Signature-256 or PipelineGuard X-PipelineGuard-Signature
 * using constant-time comparison.
 */
export function verifyHmacSha256Signature(
  rawBody: string | Buffer,
  signatureHeader: string | null | undefined,
  secret: string,
  prefix = 'sha256=',
): boolean {
  if (!signatureHeader || !secret) return false;
  if (!signatureHeader.startsWith(prefix)) return false;

  const providedHex = signatureHeader.slice(prefix.length);
  if (!/^[0-9a-fA-F]{64}$/.test(providedHex)) return false;

  const expectedHex = createHmac('sha256', secret).update(rawBody).digest('hex');
  const providedBuf = Buffer.from(providedHex, 'hex');
  const expectedBuf = Buffer.from(expectedHex, 'hex');
  if (providedBuf.length !== expectedBuf.length) return false;

  return timingSafeEqual(providedBuf, expectedBuf);
}

export function signHmacSha256(rawBody: string | Buffer, secret: string, prefix = 'sha256='): string {
  const hex = createHmac('sha256', secret).update(rawBody).digest('hex');
  return `${prefix}${hex}`;
}
