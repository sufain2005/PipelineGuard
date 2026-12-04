import { betterAuth } from 'better-auth';
import { prismaAdapter } from 'better-auth/adapters/prisma';
import { nextCookies } from 'better-auth/next-js';
import { twoFactor } from 'better-auth/plugins';
import { prisma } from '@pipelineguard/db';

const authSecret =
  process.env.BETTER_AUTH_SECRET ||
  (process.env.NODE_ENV !== 'production'
    ? 'pipelineguard-local-dev-only-secret-change-in-env-32chars'
    : undefined);

export const auth = betterAuth({
  appName: 'PipelineGuard',
  secret: authSecret,
  baseURL: process.env.BETTER_AUTH_URL || 'http://localhost:3000',
  trustedOrigins: (request) => {
    const allowed = new Set<string>([
      'http://localhost:3000',
      'http://127.0.0.1:3000',
      ...(process.env.BETTER_AUTH_URL ? [process.env.BETTER_AUTH_URL] : []),
    ]);
    if (process.env.NODE_ENV !== 'production' && request) {
      const origin = request.headers.get('origin');
      if (
        origin &&
        /^http:\/\/(localhost|127\.0\.0\.1|192\.168\.\d+\.\d+|10\.\d+\.\d+\.\d+)(:\d+)?$/.test(
          origin,
        )
      ) {
        allowed.add(origin);
      }
    }
    return Array.from(allowed);
  },
  database: prismaAdapter(prisma, {
    provider: 'postgresql',
  }),
  emailAndPassword: {
    enabled: true,
    minPasswordLength: 10,
    maxPasswordLength: 128,
  },
  session: {
    expiresIn: 60 * 60 * 24 * 7, // 7 days
    updateAge: 60 * 60 * 24, // refresh daily
    cookieCache: {
      enabled: true,
      maxAge: 60 * 5,
    },
  },
  rateLimit: {
    enabled: true,
    window: 60,
    max: 30,
    customRules: {
      '/sign-in/email': { window: 60, max: 8 },
      '/sign-up/email': { window: 60, max: 5 },
      '/two-factor/*': { window: 60, max: 10 },
    },
  },
  advanced: {
    useSecureCookies: (process.env.BETTER_AUTH_URL || '').startsWith('https://'),
    cookiePrefix: 'pipelineguard',
  },
  plugins: [
    twoFactor({
      issuer: 'PipelineGuard',
      totpOptions: {
        digits: 6,
        period: 30,
      },
      backupCodeOptions: {
        amount: 8,
        length: 10,
      },
    }),
    nextCookies(),
  ],
});
