export interface CsrfCheckResult {
  allowed: boolean;
  reason?: string;
}

const MUTATING_METHODS = new Set(['POST', 'PUT', 'PATCH', 'DELETE']);

/**
 * Verifies same-origin guarantees for cookie-authenticated API mutations.
 * Machine-to-machine endpoints signed with HMAC/Bearer signatures bypass cookie CSRF checks.
 */
export function validateCsrfOrigin(params: {
  method: string;
  pathname: string;
  originHeader: string | null;
  refererHeader: string | null;
  hostHeader: string | null;
  secFetchSite: string | null;
  hasMachineAuthHeader: boolean;
  allowedOriginHosts?: string[];
}): CsrfCheckResult {
  const method = params.method.toUpperCase();
  if (!MUTATING_METHODS.has(method)) {
    return { allowed: true };
  }

  // Machine-signed webhook / CI endpoints authenticate via HMAC or OIDC Bearer JWT, not browser cookies
  if (
    params.pathname.startsWith('/api/webhooks/github') ||
    params.pathname.startsWith('/api/ci/ingest') ||
    (params.pathname.startsWith('/api/releases/verify') && params.hasMachineAuthHeader)
  ) {
    return { allowed: true };
  }

  if (params.secFetchSite && params.secFetchSite.toLowerCase() === 'cross-site') {
    return { allowed: false, reason: 'Blocked cross-site browser mutation request (Sec-Fetch-Site).' };
  }

  const expectedHosts = new Set<string>();
  if (params.hostHeader) expectedHosts.add(params.hostHeader.toLowerCase());
  for (const h of params.allowedOriginHosts ?? []) {
    if (h) expectedHosts.add(h.toLowerCase());
  }

  const candidateUrl = params.originHeader ?? params.refererHeader;
  if (candidateUrl) {
    try {
      const parsed = new URL(candidateUrl);
      if (expectedHosts.size > 0 && !expectedHosts.has(parsed.host.toLowerCase())) {
        return {
          allowed: false,
          reason: `CSRF origin host "${parsed.host}" does not match server host.`,
        };
      }
    } catch {
      return { allowed: false, reason: 'Invalid Origin or Referer header.' };
    }
  }

  return { allowed: true };
}
