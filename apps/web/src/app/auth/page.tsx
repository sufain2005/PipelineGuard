'use client';

import Link from 'next/link';
import { useEffect, useState } from 'react';
import { ShieldCheck } from 'lucide-react';
import { authClient } from '@/lib/auth-client';

export default function AuthPage() {
  const { data: session, refetch } = authClient.useSession();

  const [mode, setMode] = useState<'signin' | 'signup'>('signin');
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [name, setName] = useState('');
  const [showPassword, setShowPassword] = useState(false);

  const [needsTotp, setNeedsTotp] = useState(false);
  const [totpCode, setTotpCode] = useState('');
  const [useBackupCode, setUseBackupCode] = useState(false);

  // MFA enrollment state
  const [mfaPassword, setMfaPassword] = useState('');
  const [totpUri, setTotpUri] = useState<string | null>(null);
  const [backupCodes, setBackupCodes] = useState<string[] | null>(null);
  const [verifyEnrollCode, setVerifyEnrollCode] = useState('');

  const [dbStatus, setDbStatus] = useState<'checking' | 'connected' | 'unavailable'>('checking');
  const [dbError, setDbError] = useState<string | null>(null);
  const [message, setMessage] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    fetch('/api/health')
      .then(async (res) => {
        const data = await res.json();
        if (res.ok && data.database === 'connected') {
          setDbStatus('connected');
        } else {
          setDbStatus('unavailable');
          setDbError(data.error || 'PostgreSQL is not reachable yet.');
        }
      })
      .catch(() => {
        setDbStatus('unavailable');
        setDbError('Cannot reach /api/health.');
      });
  }, []);

  async function handleAuthSubmit(e: React.FormEvent) {
    e.preventDefault();
    setError(null);
    setMessage(null);
    setBusy(true);
    try {
      if (mode === 'signin') {
        const res = await authClient.signIn.email({ email: email.trim(), password });
        if (res.error) {
          setError(res.error.message || `Sign in failed (HTTP ${res.error.status ?? 400}).`);
          return;
        }
        if ((res.data as { twoFactorRedirect?: boolean } | null)?.twoFactorRedirect) {
          setNeedsTotp(true);
          setMessage('Enter your 6-digit authenticator code (or a backup recovery code).');
          return;
        }
        window.location.assign('/');
      } else {
        const res = await authClient.signUp.email({
          email: email.trim(),
          password,
          name: name.trim(),
        });
        if (res.error) {
          setError(res.error.message || `Sign up failed (HTTP ${res.error.status ?? 400}).`);
          return;
        }
        setMessage('Account created! Redirecting to set up your organisation...');
        await refetch();
        window.location.assign('/');
      }
    } catch (err) {
      setError(
        err instanceof Error
          ? `Request error: ${err.message}`
          : 'Unable to reach authentication server. Ensure PostgreSQL and .env are configured.',
      );
    } finally {
      setBusy(false);
    }
  }

  async function handleVerifyTotp(e: React.FormEvent) {
    e.preventDefault();
    setError(null);
    setBusy(true);
    try {
      const res = useBackupCode
        ? await authClient.twoFactor.verifyBackupCode({ code: totpCode.trim() })
        : await authClient.twoFactor.verifyTotp({ code: totpCode.trim() });

      if (res.error) {
        setError(res.error.message || 'Invalid verification code.');
        return;
      }
      window.location.assign('/');
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Two-factor verification failed.');
    } finally {
      setBusy(false);
    }
  }

  async function handleEnableMfa(e: React.FormEvent) {
    e.preventDefault();
    setError(null);
    setMessage(null);
    setBusy(true);
    try {
      const res = await authClient.twoFactor.enable({ password: mfaPassword });
      if (res.error) {
        setError(res.error.message || 'Could not initiate MFA enrollment.');
        return;
      }
      if (res.data && 'totpURI' in res.data) {
        setTotpUri(res.data.totpURI);
        setBackupCodes(res.data.backupCodes);
        setMessage('Add the TOTP secret URI below to your authenticator app, save your backup codes, then confirm with a 6-digit code.');
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to start MFA enrollment.');
    } finally {
      setBusy(false);
    }
  }

  async function handleConfirmMfaEnrollment(e: React.FormEvent) {
    e.preventDefault();
    setError(null);
    setBusy(true);
    try {
      const res = await authClient.twoFactor.verifyTotp({ code: verifyEnrollCode.trim() });
      if (res.error) {
        setError(res.error.message || 'Verification failed.');
        return;
      }
      setMessage('TOTP Two-Factor Authentication is now active on your account.');
      setTotpUri(null);
      await refetch();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'MFA confirmation failed.');
    } finally {
      setBusy(false);
    }
  }

  async function handleDemoSignIn(demoEmail: string) {
    setError(null);
    setMessage(null);
    setEmail(demoEmail);
    setPassword('PipelineGuard!Demo2026');
    setBusy(true);
    try {
      const res = await authClient.signIn.email({
        email: demoEmail,
        password: 'PipelineGuard!Demo2026',
      });
      if (res.error) {
        setError(res.error.message || `Sign in failed (HTTP ${res.error.status ?? 400}).`);
        return;
      }
      if ((res.data as { twoFactorRedirect?: boolean } | null)?.twoFactorRedirect) {
        setNeedsTotp(true);
        setMessage('Enter your 6-digit authenticator code (or a backup recovery code).');
        return;
      }
      window.location.assign('/');
    } catch (err) {
      setError(
        err instanceof Error
          ? `Request error: ${err.message}`
          : 'Unable to reach authentication server.',
      );
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="mx-auto max-w-xl px-4 py-10">
      <div className="mb-6 flex items-center justify-between">
        <Link href="/" className="inline-flex items-center gap-2 text-lg font-bold text-white">
          <ShieldCheck className="h-6 w-6 text-sky-400" />
          PipelineGuard
        </Link>
        {session?.user && (
          <Link href="/" className="text-sm text-sky-400 hover:underline">
            Go to Dashboard
          </Link>
        )}
      </div>

      {dbStatus === 'unavailable' && (
        <div role="alert" className="mb-4 rounded-xl border border-amber-500/40 bg-amber-950/35 p-4 text-xs text-amber-100">
          <p className="font-semibold text-amber-300">Database Not Connected Yet</p>
          <p className="mt-1">
            Sign in and Sign up require PostgreSQL + <code>.env</code>. Create{' '}
            <code>d:\PipelineGuard\.env</code> from <code>.env.example</code>, set{' '}
            <code>DATABASE_URL</code> &amp; <code>DIRECT_MIGRATION_URL</code>, then run{' '}
            <code>npm run db:migrate &amp;&amp; npm run db:seed</code>.
          </p>
          {dbError && <p className="mt-1 text-amber-200/75">Details: {dbError}</p>}
        </div>
      )}

      {error && (
        <div role="alert" className="mb-4 rounded-lg border border-rose-500/40 bg-rose-950/40 p-3 text-sm text-rose-200">
          {error}
        </div>
      )}
      {message && (
        <div role="status" className="mb-4 rounded-lg border border-emerald-500/40 bg-emerald-950/40 p-3 text-sm text-emerald-200">
          {message}
        </div>
      )}

      {session?.user ? (
        <section className="space-y-6 rounded-xl border border-slate-800 bg-slate-900/80 p-6">
          <div>
            <h1 className="text-xl font-bold text-white">Account &amp; Administrator MFA</h1>
            <p className="mt-1 text-sm text-slate-300">
              Signed in as <strong>{session.user.email}</strong>
            </p>
            <p className="mt-1 text-xs text-slate-400">
              Two-Factor Status:{' '}
              {(session.user as { twoFactorEnabled?: boolean }).twoFactorEnabled ? (
                <span className="font-semibold text-emerald-300">Enabled (TOTP Active)</span>
              ) : (
                <span className="font-semibold text-amber-300">Not Enrolled (Required for Org Admins)</span>
              )}
            </p>
          </div>

          {!(session.user as { twoFactorEnabled?: boolean }).twoFactorEnabled && (
            <form onSubmit={handleEnableMfa} className="space-y-4 border-t border-slate-800 pt-4">
              <h2 className="text-base font-semibold text-white">Enroll TOTP Authenticator</h2>
              <div>
                <label htmlFor="mfa-pw" className="block text-sm font-medium text-slate-200">
                  Confirm current password
                </label>
                <input
                  id="mfa-pw"
                  type="password"
                  autoComplete="current-password"
                  required
                  value={mfaPassword}
                  onChange={(e) => setMfaPassword(e.target.value)}
                  className="mt-1.5 min-h-[44px] w-full rounded-lg border border-slate-700 bg-slate-950 px-3 text-sm text-white"
                />
              </div>
              <button
                type="submit"
                disabled={busy}
                className="min-h-[44px] rounded-lg bg-sky-600 px-4 text-sm font-semibold text-white hover:bg-sky-500 disabled:opacity-50"
              >
                Generate MFA Secret &amp; Recovery Codes
              </button>
            </form>
          )}

          {totpUri && (
            <div className="space-y-4 rounded-lg border border-sky-500/30 bg-slate-950 p-4">
              <p className="text-xs font-semibold uppercase tracking-wide text-sky-300">
                Authenticator Setup URI
              </p>
              <code className="block break-all rounded bg-slate-900 p-2 text-xs text-slate-200">
                {totpUri}
              </code>
              {backupCodes && (
                <div>
                  <p className="text-xs font-semibold uppercase tracking-wide text-amber-300">
                    One-Time Backup Recovery Codes (Store Safely)
                  </p>
                  <div className="mt-2 grid grid-cols-2 gap-1 font-mono text-xs text-slate-200">
                    {backupCodes.map((c) => (
                      <span key={c} className="rounded bg-slate-900 px-2 py-1">
                        {c}
                      </span>
                    ))}
                  </div>
                </div>
              )}
              <form onSubmit={handleConfirmMfaEnrollment} className="space-y-3">
                <label htmlFor="enroll-code" className="block text-sm font-medium text-slate-200">
                  Enter 6-digit code to activate MFA
                </label>
                <input
                  id="enroll-code"
                  type="text"
                  inputMode="numeric"
                  autoComplete="one-time-code"
                  required
                  value={verifyEnrollCode}
                  onChange={(e) => setVerifyEnrollCode(e.target.value)}
                  className="min-h-[44px] w-full rounded-lg border border-slate-700 bg-slate-900 px-3 text-sm text-white"
                />
                <button
                  type="submit"
                  disabled={busy}
                  className="min-h-[44px] rounded-lg bg-emerald-600 px-4 text-sm font-semibold text-white hover:bg-emerald-500"
                >
                  Confirm &amp; Enable MFA
                </button>
              </form>
            </div>
          )}
        </section>
      ) : needsTotp ? (
        <form
          onSubmit={handleVerifyTotp}
          className="space-y-4 rounded-xl border border-slate-800 bg-slate-900/80 p-6"
        >
          <h1 className="text-xl font-bold text-white">Two-Factor Verification</h1>
          <div>
            <label htmlFor="totp-code" className="block text-sm font-medium text-slate-200">
              {useBackupCode ? 'Backup recovery code' : '6-digit authenticator code'}
            </label>
            <input
              id="totp-code"
              type="text"
              inputMode={useBackupCode ? 'text' : 'numeric'}
              autoComplete="one-time-code"
              required
              value={totpCode}
              onChange={(e) => setTotpCode(e.target.value)}
              className="mt-1.5 min-h-[44px] w-full rounded-lg border border-slate-700 bg-slate-950 px-3 text-sm text-white"
            />
          </div>
          <div className="flex flex-wrap items-center justify-between gap-3">
            <button
              type="submit"
              disabled={busy}
              className="min-h-[44px] rounded-lg bg-sky-600 px-4 text-sm font-semibold text-white hover:bg-sky-500"
            >
              Verify &amp; Continue
            </button>
            <button
              type="button"
              onClick={() => setUseBackupCode((v) => !v)}
              className="text-xs text-sky-400 hover:underline"
            >
              {useBackupCode ? 'Use authenticator app instead' : 'Use a backup recovery code'}
            </button>
          </div>
        </form>
      ) : (
        <div className="space-y-6">
          <form
            onSubmit={handleAuthSubmit}
            className="space-y-4 rounded-xl border border-slate-800 bg-slate-900/80 p-6"
          >
            <div className="flex items-center justify-between">
              <h1 className="text-xl font-bold text-white">
                {mode === 'signin' ? 'Sign in to PipelineGuard' : 'Create Account'}
              </h1>
              <button
                type="button"
                onClick={() => {
                  setMode(mode === 'signin' ? 'signup' : 'signin');
                  setError(null);
                }}
                className="text-xs text-sky-400 hover:underline"
              >
                {mode === 'signin' ? 'Need an account? Sign up' : 'Already have an account? Sign in'}
              </button>
            </div>

            {mode === 'signup' && (
              <div>
                <label htmlFor="auth-name" className="block text-sm font-medium text-slate-200">
                  Full name
                </label>
                <input
                  id="auth-name"
                  type="text"
                  autoComplete="name"
                  required
                  value={name}
                  onChange={(e) => setName(e.target.value)}
                  className="mt-1.5 min-h-[44px] w-full rounded-lg border border-slate-700 bg-slate-950 px-3 text-sm text-white"
                />
              </div>
            )}

            <div>
              <label htmlFor="auth-email" className="block text-sm font-medium text-slate-200">
                Email address
              </label>
              <input
                id="auth-email"
                type="email"
                autoComplete="username"
                autoCorrect="off"
                autoCapitalize="none"
                spellCheck={false}
                required
                value={email}
                onChange={(e) => setEmail(e.target.value)}
                className="mt-1.5 min-h-[44px] w-full rounded-lg border border-slate-700 bg-slate-950 px-3 text-sm text-white"
              />
            </div>

            <div>
              <div className="flex items-center justify-between">
                <label htmlFor="auth-password" className="block text-sm font-medium text-slate-200">
                  Password
                </label>
                <button
                  type="button"
                  aria-pressed={showPassword}
                  onClick={() => setShowPassword((v) => !v)}
                  className="text-xs text-sky-400 hover:underline"
                >
                  {showPassword ? 'Hide' : 'Show'}
                </button>
              </div>
              <input
                id="auth-password"
                type={showPassword ? 'text' : 'password'}
                autoComplete={mode === 'signin' ? 'current-password' : 'new-password'}
                minLength={10}
                required
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                className="mt-1.5 min-h-[44px] w-full rounded-lg border border-slate-700 bg-slate-950 px-3 text-sm text-white"
              />
              {mode === 'signup' && (
                <p className="mt-1 text-xs text-slate-400">Minimum 10 characters.</p>
              )}
            </div>

            <button
              type="submit"
              disabled={busy}
              className="min-h-[44px] w-full rounded-lg bg-sky-600 px-4 text-sm font-semibold text-white hover:bg-sky-500 disabled:opacity-50"
            >
              {busy ? 'Working...' : mode === 'signin' ? 'Sign in' : 'Create Account'}
            </button>
          </form>

          <section className="rounded-xl border border-amber-500/30 bg-amber-950/20 p-4 text-xs text-amber-100">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <h2 className="font-semibold text-amber-300">
                Local Seeded Demo Accounts (After running db:seed)
              </h2>
              {mode === 'signin' && (
                <div className="flex flex-wrap gap-2">
                  <button
                    type="button"
                    disabled={busy}
                    onClick={() => handleDemoSignIn('admin@busyaavaga.local')}
                    className="rounded border border-emerald-400/40 bg-emerald-500/20 px-2.5 py-1 text-xs font-semibold text-emerald-200 hover:bg-emerald-500/30 disabled:opacity-50"
                  >
                    One-Click Demo Admin Sign In
                  </button>
                  <button
                    type="button"
                    onClick={() => {
                      setEmail('admin@busyaavaga.local');
                      setPassword('PipelineGuard!Demo2026');
                    }}
                    className="rounded border border-amber-400/40 bg-amber-500/20 px-2.5 py-1 text-xs font-semibold text-amber-200 hover:bg-amber-500/30"
                  >
                    Fill Only
                  </button>
                </div>
              )}
            </div>
            <ul className="mt-2 space-y-1">
              <li><code>admin@busyaavaga.local</code> (ORG_ADMIN)</li>
              <li><code>maintainer@busyaavaga.local</code> (MAINTAINER)</li>
              <li><code>analyst@busyaavaga.local</code> (ANALYST)</li>
              <li><code>viewer@busyaavaga.local</code> (VIEWER)</li>
              <li><code>outsider@acme-isolated.local</code> (Separate Tenant ORG_ADMIN)</li>
            </ul>
            <p className="mt-2 text-amber-200/80">
              Demo Password: <code>PipelineGuard!Demo2026</code>
            </p>
          </section>
        </div>
      )}
    </div>
  );
}
