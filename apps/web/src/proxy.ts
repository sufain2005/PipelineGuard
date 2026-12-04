import { NextResponse, type NextRequest } from 'next/server';
import { logSafe } from '@pipelineguard/shared';
import { checkRateLimit } from '@/lib/rate-limit';
import { validateCsrfOrigin } from '@/lib/request-security';

function parseHost(urlStr: string | undefined): string | null {
  if (!urlStr) return null;
  try {
    return new URL(urlStr).host;
  } catch {
    return null;
  }
}

export function proxy(request: NextRequest) {
  const requestId = request.headers.get('x-request-id') || crypto.randomUUID();
  const pathname = request.nextUrl.pathname;

  if (pathname.startsWith('/api/')) {
    const allowedHosts = [
      parseHost(process.env.BETTER_AUTH_URL),
      parseHost(process.env.NEXT_PUBLIC_APP_URL),
    ].filter((h): h is string => Boolean(h));

    const csrf = validateCsrfOrigin({
      method: request.method,
      pathname,
      originHeader: request.headers.get('origin'),
      refererHeader: request.headers.get('referer'),
      hostHeader: request.headers.get('x-forwarded-host') ?? request.headers.get('host'),
      secFetchSite: request.headers.get('sec-fetch-site'),
      hasMachineAuthHeader: Boolean(
        request.headers.get('x-pipelineguard-signature') || request.headers.get('authorization'),
      ),
      allowedOriginHosts: allowedHosts,
    });

    if (!csrf.allowed) {
      logSafe('warn', 'CSRF check blocked request', { requestId, pathname, reason: csrf.reason });
      return NextResponse.json(
        { error: csrf.reason ?? 'Forbidden cross-origin request', requestId },
        { status: 403, headers: { 'x-request-id': requestId } },
      );
    }

    if (['POST', 'PUT', 'PATCH', 'DELETE'].includes(request.method.toUpperCase())) {
      const clientIp =
        request.headers.get('x-forwarded-for')?.split(',')[0]?.trim() || 'local';
      const rl = checkRateLimit(`api-mut:${clientIp}`, 180, 60_000);
      if (!rl.allowed) {
        return NextResponse.json(
          { error: 'Too many requests; retry shortly.', requestId },
          {
            status: 429,
            headers: {
              'x-request-id': requestId,
              'retry-after': String(Math.max(1, Math.ceil((rl.resetAt - Date.now()) / 1000))),
            },
          },
        );
      }
    }
  }

  const requestHeaders = new Headers(request.headers);
  requestHeaders.set('x-request-id', requestId);
  const response = NextResponse.next({
    request: { headers: requestHeaders },
  });
  response.headers.set('x-request-id', requestId);
  return response;
}

export const config = {
  matcher: ['/api/:path*', '/((?!_next/static|_next/image|favicon.ico).*)'],
};
