import { createPublicKey, createSign, verify as cryptoVerify, type JsonWebKey } from 'node:crypto';
import { inflateRawSync } from 'node:zlib';
import type { PolicyOutcome, ScannerName, Severity } from '@pipelineguard/shared';
import type { StrictReportFormat } from './report-validator.js';

const REPO_SLUG_REGEX = /^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+$/;
const GITHUB_API_BASE = 'https://api.github.com';
const GITHUB_OIDC_ISSUER = 'https://token.actions.githubusercontent.com';

function toBase64Url(input: Buffer | string): string {
  const buf = typeof input === 'string' ? Buffer.from(input, 'utf8') : input;
  return buf.toString('base64').replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

function fromBase64Url(input: string): Buffer {
  const padLen = (4 - (input.length % 4)) % 4;
  const normalized = input.replace(/-/g, '+').replace(/_/g, '/') + '='.repeat(padLen);
  return Buffer.from(normalized, 'base64');
}

function githubHeaders(token: string): Record<string, string> {
  return {
    accept: 'application/vnd.github+json',
    authorization: `Bearer ${token}`,
    'x-github-api-version': '2022-11-28',
    'user-agent': 'PipelineGuard-DevSecOps-App/1.0',
  };
}

export function decodeGitHubPrivateKey(rawOrBase64: string): string {
  const trimmed = rawOrBase64.trim();
  if (!trimmed) {
    throw new Error('GitHub App private key is empty.');
  }
  const pem = trimmed.startsWith('-----BEGIN')
    ? trimmed
    : Buffer.from(trimmed, 'base64').toString('utf8').trim();
  if (!pem.includes('-----BEGIN') || !pem.includes('PRIVATE KEY-----')) {
    throw new Error('Invalid GitHub App PEM private key format.');
  }
  return pem;
}

export function signGitHubAppJwt(
  appId: string,
  privateKeyPemOrBase64: string,
  nowEpochSeconds = Math.floor(Date.now() / 1000),
): string {
  if (!appId || !/^\d+$/.test(appId.trim())) {
    throw new Error('GitHub App ID must be numeric.');
  }
  const pem = decodeGitHubPrivateKey(privateKeyPemOrBase64);
  const header = toBase64Url(JSON.stringify({ alg: 'RS256', typ: 'JWT' }));
  const payload = toBase64Url(
    JSON.stringify({
      iat: nowEpochSeconds - 60,
      exp: nowEpochSeconds + 540,
      iss: appId.trim(),
    }),
  );
  const signingInput = `${header}.${payload}`;
  const signer = createSign('RSA-SHA256');
  signer.update(signingInput);
  signer.end();
  const signature = toBase64Url(signer.sign(pem));
  return `${signingInput}.${signature}`;
}

export async function exchangeInstallationToken(
  appJwt: string,
  installationId: string,
  fetchImpl: typeof fetch = fetch,
): Promise<{
  token: string;
  expiresAt: string;
  permissions: Record<string, string>;
  repositorySelection: string;
}> {
  if (!/^\d+$/.test(installationId.trim())) {
    throw new Error('GitHub installation ID must be numeric.');
  }
  const res = await fetchImpl(
    `${GITHUB_API_BASE}/app/installations/${encodeURIComponent(installationId.trim())}/access_tokens`,
    {
      method: 'POST',
      headers: githubHeaders(appJwt),
      signal: AbortSignal.timeout(10_000),
    },
  );
  if (!res.ok) {
    const body = await res.text().catch(() => '');
    throw new Error(`GitHub installation token exchange failed (${res.status}): ${body.slice(0, 200)}`);
  }
  const data = (await res.json()) as {
    token?: string;
    expires_at?: string;
    permissions?: Record<string, string>;
    repository_selection?: string;
  };
  if (!data.token) {
    throw new Error('GitHub installation token response did not contain a token.');
  }
  return {
    token: data.token,
    expiresAt: data.expires_at ?? new Date(Date.now() + 3600_000).toISOString(),
    permissions: data.permissions ?? {},
    repositorySelection: data.repository_selection ?? 'selected',
  };
}

export async function verifyGitHubRepoAccess(
  installationToken: string,
  fullName: string,
  fetchImpl: typeof fetch = fetch,
): Promise<{
  accessible: boolean;
  githubRepoId?: string;
  defaultBranch?: string;
  privateRepo?: boolean;
  permissions?: Record<string, boolean>;
  error?: string;
}> {
  if (!REPO_SLUG_REGEX.test(fullName)) {
    return { accessible: false, error: 'Invalid GitHub repository full name.' };
  }
  const res = await fetchImpl(`${GITHUB_API_BASE}/repos/${fullName}`, {
    method: 'GET',
    headers: githubHeaders(installationToken),
    signal: AbortSignal.timeout(10_000),
  });
  if (!res.ok) {
    return { accessible: false, error: `GitHub API returned HTTP ${res.status} for ${fullName}` };
  }
  const data = (await res.json()) as {
    id?: number;
    default_branch?: string;
    private?: boolean;
    permissions?: Record<string, boolean>;
  };
  return {
    accessible: true,
    githubRepoId: data.id ? String(data.id) : undefined,
    defaultBranch: data.default_branch ?? 'main',
    privateRepo: Boolean(data.private),
    permissions: data.permissions,
  };
}

export interface ExtractedArtifactReport {
  fileName: string;
  format: StrictReportFormat;
  scannerHint?: ScannerName;
  content: unknown;
}

export function inferReportFormatFromFileName(
  fileName: string,
): { format: StrictReportFormat; scannerHint?: ScannerName } | null {
  const lower = fileName.toLowerCase();
  if (lower.endsWith('gitleaks.json')) {
    return { format: 'GITLEAKS_JSON', scannerHint: 'GITLEAKS' };
  }
  if (lower.endsWith('zizmor.sarif') || lower.includes('zizmor')) {
    return { format: 'SARIF', scannerHint: 'ZIZMOR' };
  }
  if (lower.endsWith('actionlint.json')) {
    return { format: 'ACTIONLINT_JSON', scannerHint: 'ACTIONLINT' };
  }
  if (lower.endsWith('.sarif')) {
    return { format: 'SARIF', scannerHint: 'SEMGREP' };
  }
  if (lower.endsWith('trivy.json')) {
    return { format: 'TRIVY_JSON', scannerHint: 'TRIVY' };
  }
  if (lower.endsWith('sbom.cdx.json') || lower.endsWith('cyclonedx.json')) {
    return { format: 'CYCLONEDX_JSON', scannerHint: 'CYCLONEDX' };
  }
  if (lower.endsWith('dart-analyze.json')) {
    return { format: 'DART_ANALYZE_JSON', scannerHint: 'DART_ANALYZE' };
  }
  if (lower.endsWith('dart-pub-outdated.json')) {
    return { format: 'DART_PUB_OUTDATED_JSON', scannerHint: 'DART_PUB' };
  }
  return null;
}

/**
 * Pure-Node bounded ZIP extractor (supports Store=0 and Deflate=8) with strict limits
 * against zip bombs, path traversal, and non-report entries.
 */
export function extractReportsFromZipBuffer(
  zipBuffer: Buffer,
  options: { maxZipBytes?: number; maxEntries?: number; maxEntryBytes?: number; maxTotalBytes?: number } = {},
): ExtractedArtifactReport[] {
  const maxZipBytes = options.maxZipBytes ?? 15 * 1024 * 1024;
  const maxEntries = options.maxEntries ?? 25;
  const maxEntryBytes = options.maxEntryBytes ?? 5 * 1024 * 1024;
  const maxTotalBytes = options.maxTotalBytes ?? 20 * 1024 * 1024;

  if (zipBuffer.length === 0 || zipBuffer.length > maxZipBytes) {
    throw new Error(`Artifact ZIP exceeds bounds (${zipBuffer.length} bytes).`);
  }

  // Locate End of Central Directory (0x06054b50) scanning backwards from the tail
  const minOffset = Math.max(0, zipBuffer.length - 65_557);
  let eocdOffset = -1;
  for (let pos = zipBuffer.length - 22; pos >= minOffset; pos--) {
    if (zipBuffer.readUInt32LE(pos) === 0x06054b50) {
      eocdOffset = pos;
      break;
    }
  }
  if (eocdOffset === -1) {
    throw new Error('Invalid ZIP archive: EOCD header not found.');
  }

  const totalEntries = zipBuffer.readUInt16LE(eocdOffset + 10);
  const centralDirOffset = zipBuffer.readUInt32LE(eocdOffset + 16);
  if (totalEntries > maxEntries) {
    throw new Error(`Artifact ZIP has too many entries (${totalEntries} > ${maxEntries}).`);
  }

  const reports: ExtractedArtifactReport[] = [];
  let cursor = centralDirOffset;
  let totalUncompressed = 0;

  for (let i = 0; i < totalEntries; i++) {
    if (cursor + 46 > zipBuffer.length || zipBuffer.readUInt32LE(cursor) !== 0x02014b50) {
      throw new Error('Corrupt ZIP central directory entry.');
    }
    const compressionMethod = zipBuffer.readUInt16LE(cursor + 10);
    const compressedSize = zipBuffer.readUInt32LE(cursor + 20);
    const uncompressedSize = zipBuffer.readUInt32LE(cursor + 24);
    const fileNameLen = zipBuffer.readUInt16LE(cursor + 28);
    const extraLen = zipBuffer.readUInt16LE(cursor + 30);
    const commentLen = zipBuffer.readUInt16LE(cursor + 32);
    const localHeaderOffset = zipBuffer.readUInt32LE(cursor + 42);

    const fileName = zipBuffer.subarray(cursor + 46, cursor + 46 + fileNameLen).toString('utf8');
    cursor += 46 + fileNameLen + extraLen + commentLen;

    if (fileName.includes('..') || fileName.startsWith('/') || fileName.startsWith('\\')) {
      throw new Error(`Blocked unsafe ZIP entry path: ${fileName}`);
    }
    if (uncompressedSize > maxEntryBytes) {
      throw new Error(`ZIP entry "${fileName}" exceeds uncompressed size limit (${maxEntryBytes} bytes).`);
    }
    totalUncompressed += uncompressedSize;
    if (totalUncompressed > maxTotalBytes) {
      throw new Error(`ZIP uncompressed total exceeds ${maxTotalBytes} bytes.`);
    }

    const inferred = inferReportFormatFromFileName(fileName);
    if (!inferred) continue;

    if (localHeaderOffset + 30 > zipBuffer.length || zipBuffer.readUInt32LE(localHeaderOffset) !== 0x04034b50) {
      throw new Error(`Corrupt local file header for "${fileName}".`);
    }
    const localNameLen = zipBuffer.readUInt16LE(localHeaderOffset + 26);
    const localExtraLen = zipBuffer.readUInt16LE(localHeaderOffset + 28);
    const dataStart = localHeaderOffset + 30 + localNameLen + localExtraLen;
    const compressedSlice = zipBuffer.subarray(dataStart, dataStart + compressedSize);

    let inflated: Buffer;
    if (compressionMethod === 0) {
      inflated = compressedSlice;
    } else if (compressionMethod === 8) {
      inflated = inflateRawSync(compressedSlice, { maxOutputLength: maxEntryBytes });
    } else {
      throw new Error(`Unsupported ZIP compression method ${compressionMethod} for "${fileName}".`);
    }

    const parsedJson = JSON.parse(inflated.toString('utf8').replace(/^\uFEFF/, '')) as unknown;
    reports.push({
      fileName,
      format: inferred.format,
      scannerHint: inferred.scannerHint,
      content: parsedJson,
    });
  }

  return reports;
}

export async function fetchWorkflowRunReportsArchive(
  installationToken: string,
  fullName: string,
  workflowRunId: string,
  fetchImpl: typeof fetch = fetch,
): Promise<{ artifactId: string; artifactName: string; reports: ExtractedArtifactReport[] }> {
  if (!REPO_SLUG_REGEX.test(fullName)) {
    throw new Error('Invalid GitHub repository slug.');
  }
  const listRes = await fetchImpl(
    `${GITHUB_API_BASE}/repos/${fullName}/actions/runs/${encodeURIComponent(workflowRunId)}/artifacts`,
    {
      method: 'GET',
      headers: githubHeaders(installationToken),
      signal: AbortSignal.timeout(15_000),
    },
  );
  if (!listRes.ok) {
    throw new Error(`Failed to list GitHub Actions artifacts (${listRes.status}).`);
  }

  const listJson = (await listRes.json()) as {
    artifacts?: Array<{
      id: number;
      name: string;
      expired?: boolean;
      size_in_bytes?: number;
      archive_download_url?: string;
    }>;
  };
  const candidate = (listJson.artifacts ?? []).find(
    (a) => !a.expired && /^pipelineguard/i.test(a.name) && Boolean(a.archive_download_url),
  );
  if (!candidate?.archive_download_url) {
    throw new Error(`No non-expired pipelineguard* artifact found on workflow run ${workflowRunId}.`);
  }
  if ((candidate.size_in_bytes ?? 0) > 15 * 1024 * 1024) {
    throw new Error(`Artifact "${candidate.name}" exceeds 15 MiB limit.`);
  }

  const dlRes = await fetchImpl(candidate.archive_download_url, {
    method: 'GET',
    headers: githubHeaders(installationToken),
    signal: AbortSignal.timeout(30_000),
  });
  if (!dlRes.ok) {
    throw new Error(`Failed to download artifact ZIP (${dlRes.status}).`);
  }
  const arrayBuf = await dlRes.arrayBuffer();
  const reports = extractReportsFromZipBuffer(Buffer.from(arrayBuf));
  return {
    artifactId: String(candidate.id),
    artifactName: candidate.name,
    reports,
  };
}

export function mapPolicyOutcomeToCheckConclusion(
  outcome: PolicyOutcome,
): 'success' | 'failure' | 'action_required' {
  switch (outcome) {
    case 'PASS':
      return 'success';
    case 'FAIL':
    case 'ERROR':
      return 'failure';
    case 'INCOMPLETE':
    case 'NOT_APPLICABLE':
    default:
      return 'action_required';
  }
}

export interface PublishCheckRunInput {
  scanRunId: string;
  commitSha: string;
  outcome: PolicyOutcome;
  summary: string;
  detailsUrl: string;
  findings: Array<{
    severity: Severity;
    category: string;
    title: string;
    filePath: string | null;
    lineStart: number | null;
  }>;
  scanners: Array<{
    scannerName: ScannerName;
    scannerVersion: string;
    status: string;
    findingCount: number;
  }>;
}

export function buildCheckRunPayload(input: PublishCheckRunInput) {
  const conclusion = mapPolicyOutcomeToCheckConclusion(input.outcome);
  const counts: Record<Severity, number> = {
    CRITICAL: 0,
    HIGH: 0,
    MEDIUM: 0,
    LOW: 0,
    INFO: 0,
  };
  for (const f of input.findings) {
    counts[f.severity] = (counts[f.severity] ?? 0) + 1;
  }

  const scannerLines = input.scanners
    .map((s) => `- **${s.scannerName}** (${s.scannerVersion}): ${s.status} (${s.findingCount} finding(s))`)
    .join('\n');

  const topFindings = input.findings
    .slice(0, 10)
    .map((f) => {
      const loc = f.filePath ? `${f.filePath}${f.lineStart ? `:${f.lineStart}` : ''}` : 'repository';
      return `- **[${f.severity}] (${f.category})** ${f.title.slice(0, 100)} — \`${loc}\``;
    })
    .join('\n');

  const text = [
    `### Severity Breakdown`,
    `| Critical | High | Medium | Low | Info |`,
    `| :---: | :---: | :---: | :---: | :---: |`,
    `| ${counts.CRITICAL} | ${counts.HIGH} | ${counts.MEDIUM} | ${counts.LOW} | ${counts.INFO} |`,
    '',
    `### Scanners Executed`,
    scannerLines || '_No scanner executions recorded._',
    '',
    topFindings ? `### Top Findings (Redacted)\n${topFindings}` : '### Findings\nNo blocking findings detected.',
    '',
    `[View full report and remediation steps in PipelineGuard](${input.detailsUrl})`,
  ].join('\n');

  return {
    name: 'pipelineguard/gate',
    head_sha: input.commitSha,
    status: 'completed' as const,
    conclusion,
    details_url: input.detailsUrl,
    external_id: input.scanRunId,
    output: {
      title: `PipelineGuard Gate: ${input.outcome} (${counts.CRITICAL} critical, ${counts.HIGH} high)`,
      summary: input.summary,
      text,
    },
  };
}

export async function publishGitHubCheckRun(
  installationToken: string,
  fullName: string,
  input: PublishCheckRunInput,
  fetchImpl: typeof fetch = fetch,
): Promise<{ id: string; htmlUrl: string | null; conclusion: string }> {
  if (!REPO_SLUG_REGEX.test(fullName)) {
    throw new Error('Invalid GitHub repository full name.');
  }
  const body = buildCheckRunPayload(input);
  const res = await fetchImpl(`${GITHUB_API_BASE}/repos/${fullName}/check-runs`, {
    method: 'POST',
    headers: {
      ...githubHeaders(installationToken),
      'content-type': 'application/json',
    },
    body: JSON.stringify(body),
    signal: AbortSignal.timeout(10_000),
  });
  if (!res.ok) {
    const errText = await res.text().catch(() => '');
    throw new Error(`GitHub Check Run API failed (${res.status}): ${errText.slice(0, 200)}`);
  }
  const data = (await res.json()) as {
    id?: number;
    html_url?: string;
    conclusion?: string;
  };
  return {
    id: data.id ? String(data.id) : 'unknown',
    htmlUrl: data.html_url ?? null,
    conclusion: data.conclusion ?? body.conclusion,
  };
}

export interface JsonWebKeyWithKid extends JsonWebKey {
  kid?: string;
  alg?: string;
  use?: string;
}

export interface VerifiedGitHubOidcClaims {
  repository: string;
  sha: string;
  ref: string;
  runId: string;
  workflowRef: string | null;
  eventName: string | null;
  actor: string | null;
  repositoryVisibility: string | null;
}

export async function verifyGitHubOidcToken(
  bearerToken: string,
  expectedAudience: string,
  fetchImpl: typeof fetch = fetch,
  overrideJwks?: { keys: JsonWebKeyWithKid[] },
  nowEpochSeconds = Math.floor(Date.now() / 1000),
): Promise<VerifiedGitHubOidcClaims> {
  const parts = bearerToken.trim().split('.');
  if (parts.length !== 3) {
    throw new Error('Malformed OIDC JWT.');
  }
  const [headerB64, payloadB64, sigB64] = parts as [string, string, string];
  const header = JSON.parse(fromBase64Url(headerB64).toString('utf8')) as {
    alg?: string;
    kid?: string;
  };
  if (header.alg !== 'RS256' || !header.kid) {
    throw new Error('Unsupported OIDC JWT algorithm or missing kid.');
  }

  let jwks = overrideJwks;
  if (!jwks) {
    const res = await fetchImpl(`${GITHUB_OIDC_ISSUER}/.well-known/jwks`, {
      signal: AbortSignal.timeout(8000),
    });
    if (!res.ok) {
      throw new Error(`Failed to fetch GitHub OIDC JWKS (${res.status}).`);
    }
    jwks = (await res.json()) as { keys: JsonWebKeyWithKid[] };
  }

  const matchingKey = jwks.keys.find((k) => k.kid === header.kid);
  if (!matchingKey) {
    throw new Error('OIDC JWT kid did not match GitHub JWKS.');
  }

  const publicKey = createPublicKey({
    key: matchingKey,
    format: 'jwk',
  });
  const sigValid = cryptoVerify(
    'RSA-SHA256',
    Buffer.from(`${headerB64}.${payloadB64}`, 'utf8'),
    publicKey,
    fromBase64Url(sigB64),
  );
  if (!sigValid) {
    throw new Error('Invalid OIDC JWT signature.');
  }

  const claims = JSON.parse(fromBase64Url(payloadB64).toString('utf8')) as Record<string, unknown>;
  if (claims.iss !== GITHUB_OIDC_ISSUER) {
    throw new Error('Invalid OIDC issuer.');
  }
  const audMatch = Array.isArray(claims.aud)
    ? claims.aud.includes(expectedAudience)
    : claims.aud === expectedAudience;
  if (!audMatch) {
    throw new Error('OIDC audience mismatch.');
  }
  if (typeof claims.exp !== 'number' || claims.exp <= nowEpochSeconds) {
    throw new Error('OIDC token expired.');
  }
  if (typeof claims.nbf === 'number' && claims.nbf > nowEpochSeconds + 30) {
    throw new Error('OIDC token not valid yet.');
  }

  const repository = String(claims.repository ?? '');
  const sha = String(claims.sha ?? '');
  const runId = String(claims.run_id ?? '');
  if (!REPO_SLUG_REGEX.test(repository) || !/^[0-9a-fA-F]{40}$/.test(sha) || !runId) {
    throw new Error('OIDC claims missing verified repository, sha, or run_id.');
  }

  return {
    repository,
    sha,
    ref: String(claims.ref ?? ''),
    runId,
    workflowRef: typeof claims.workflow_ref === 'string' ? claims.workflow_ref : null,
    eventName: typeof claims.event_name === 'string' ? claims.event_name : null,
    actor: typeof claims.actor === 'string' ? claims.actor : null,
    repositoryVisibility: typeof claims.repository_visibility === 'string' ? claims.repository_visibility : null,
  };
}
