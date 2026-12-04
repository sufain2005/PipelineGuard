'use client';

import Link from 'next/link';
import { usePathname, useRouter } from 'next/navigation';
import { useState } from 'react';
import {
  Activity,
  FileCheck2,
  FolderGit2,
  History,
  LayoutDashboard,
  Menu,
  PlugZap,
  ScanSearch,
  Settings,
  ShieldAlert,
  ShieldCheck,
  ShieldOff,
  X,
} from 'lucide-react';
import { authClient } from '@/lib/auth-client';
import type { PageContext } from '@/lib/page-context';

const NAV_ITEMS = [
  { href: '/', label: 'Overview', icon: LayoutDashboard },
  { href: '/repositories', label: 'Repositories', icon: FolderGit2 },
  { href: '/scans', label: 'Scan Runs', icon: ScanSearch },
  { href: '/findings', label: 'Findings', icon: ShieldAlert },
  { href: '/exceptions', label: 'Exceptions', icon: ShieldOff },
  { href: '/policies', label: 'Policies', icon: ShieldCheck },
  { href: '/releases', label: 'Releases', icon: FileCheck2 },
  { href: '/integrations', label: 'Integrations', icon: PlugZap },
  { href: '/settings', label: 'Settings', icon: Settings },
  { href: '/health', label: 'Health', icon: Activity },
  { href: '/audit', label: 'Audit History', icon: History },
] as const;

export function AppShell({
  ctx,
  title,
  subtitle,
  children,
}: {
  ctx: PageContext;
  title: string;
  subtitle?: string;
  children: React.ReactNode;
}) {
  const pathname = usePathname();
  const router = useRouter();
  const [mobileOpen, setMobileOpen] = useState(false);
  const [newOrgName, setNewOrgName] = useState('');
  const [newOrgErr, setNewOrgErr] = useState<string | null>(null);
  const [creatingOrg, setCreatingOrg] = useState(false);

  async function handleCreateOrg(e: React.FormEvent) {
    e.preventDefault();
    setNewOrgErr(null);
    setCreatingOrg(true);
    try {
      const slug = newOrgName
        .toLowerCase()
        .replace(/[^a-z0-9]+/g, '-')
        .replace(/^-|-$/g, '');
      const res = await fetch('/api/organisations', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ name: newOrgName.trim(), slug }),
      });
      const data = await res.json();
      if (!res.ok) {
        setNewOrgErr(data.error || 'Could not create organisation.');
        return;
      }
      router.refresh();
    } catch {
      setNewOrgErr('Network error while creating organisation.');
    } finally {
      setCreatingOrg(false);
    }
  }

  async function handleSignOut() {
    await authClient.signOut();
    router.push('/auth');
    router.refresh();
  }

  return (
    <div className="min-h-dvh bg-[#070b14] text-slate-100">
      <header className="sticky top-0 z-30 border-b border-slate-800 bg-[#0b1220]/95 backdrop-blur">
        <div className="mx-auto flex max-w-7xl items-center justify-between gap-4 px-4 py-3">
          <div className="flex items-center gap-3">
            <button
              type="button"
              className="inline-flex min-h-[44px] min-w-[44px] items-center justify-center rounded-lg border border-slate-700 bg-slate-900 text-slate-200 lg:hidden"
              aria-expanded={mobileOpen}
              aria-controls="pg-primary-nav"
              aria-label={mobileOpen ? 'Close navigation menu' : 'Open navigation menu'}
              onClick={() => setMobileOpen((v) => !v)}
            >
              {mobileOpen ? <X className="h-5 w-5" /> : <Menu className="h-5 w-5" />}
            </button>

            <Link href="/" className="flex items-center gap-2 font-bold tracking-tight text-white">
              <span className="flex h-8 w-8 items-center justify-center rounded-lg bg-sky-500/20 text-sky-400 ring-1 ring-sky-400/40">
                <ShieldCheck className="h-5 w-5" />
              </span>
              <span>PipelineGuard</span>
            </Link>

            {ctx.organisation && (
              <span className="hidden rounded-md border border-slate-700 bg-slate-900 px-2.5 py-1 text-xs text-slate-300 sm:inline-block">
                {ctx.organisation.name} · <strong className="text-sky-300">{ctx.role}</strong>
              </span>
            )}
          </div>

          <div className="flex items-center gap-3">
            {ctx.user ? (
              <>
                <Link
                  href="/auth"
                  className="hidden text-xs text-slate-300 hover:text-white sm:inline-block"
                >
                  {ctx.user.email}
                  {ctx.role === 'ORG_ADMIN' && !ctx.user.twoFactorEnabled && (
                    <span className="ml-2 rounded bg-amber-500/20 px-1.5 py-0.5 text-amber-300">
                      MFA Required
                    </span>
                  )}
                </Link>
                <button
                  type="button"
                  onClick={handleSignOut}
                  className="min-h-[38px] rounded-lg border border-slate-700 bg-slate-900 px-3 text-xs font-medium text-slate-200 hover:bg-slate-800"
                >
                  Sign out
                </button>
              </>
            ) : (
              <Link
                href="/auth"
                className="inline-flex min-h-[38px] items-center rounded-lg bg-sky-600 px-3.5 text-xs font-semibold text-white hover:bg-sky-500"
              >
                Sign in
              </Link>
            )}
          </div>
        </div>

        <nav
          id="pg-primary-nav"
          aria-label="Primary"
          className={`${mobileOpen ? 'block' : 'hidden'} border-t border-slate-800 bg-[#0b1220] lg:block`}
        >
          <ul className="mx-auto flex max-w-7xl flex-col gap-1 px-4 py-2 lg:flex-row lg:flex-wrap lg:items-center">
            {NAV_ITEMS.map((item) => {
              if (item.href === '/audit' && ctx.role === 'VIEWER') {
                return null;
              }
              const active = pathname === item.href;
              const Icon = item.icon;
              return (
                <li key={item.href}>
                  <Link
                    href={item.href}
                    aria-current={active ? 'page' : undefined}
                    onClick={() => setMobileOpen(false)}
                    className={`flex min-h-[40px] items-center gap-2 rounded-lg px-3 py-1.5 text-sm font-medium transition ${
                      active
                        ? 'bg-sky-500/15 text-sky-300 ring-1 ring-sky-400/40'
                        : 'text-slate-300 hover:bg-slate-800/80 hover:text-white'
                    }`}
                  >
                    <Icon className="h-4 w-4 shrink-0" aria-hidden="true" />
                    <span>{item.label}</span>
                  </Link>
                </li>
              );
            })}
          </ul>
        </nav>
      </header>

      <main className="mx-auto max-w-7xl px-4 py-6">
        <div className="mb-6 flex flex-col gap-2 border-b border-slate-800 pb-4 sm:flex-row sm:items-end sm:justify-between">
          <div>
            <h1 className="text-2xl font-bold tracking-tight text-white">{title}</h1>
            {subtitle && <p className="mt-1 text-sm text-slate-400">{subtitle}</p>}
          </div>
        </div>

        {ctx.status === 'DB_UNAVAILABLE' ? (
          <section
            role="status"
            className="rounded-xl border border-amber-500/40 bg-amber-950/30 p-6 text-amber-100"
          >
            <h2 className="text-lg font-semibold text-amber-300">
              Database Unavailable — Local Setup Needed
            </h2>
            <p className="mt-2 text-sm text-amber-100/90">
              PipelineGuard cannot reach PostgreSQL right now. Copy{' '}
              <code className="rounded bg-slate-900 px-1.5 py-0.5">.env.example</code> to{' '}
              <code className="rounded bg-slate-900 px-1.5 py-0.5">.env</code>, configure your
              PostgreSQL credentials, and run{' '}
              <code className="rounded bg-slate-900 px-1.5 py-0.5">
                npm run db:migrate && npm run db:seed
              </code>
              .
            </p>
            <p className="mt-2 text-xs text-amber-200/75">Details: {ctx.errorMessage}</p>
          </section>
        ) : ctx.status === 'UNAUTHENTICATED' ? (
          <section className="rounded-xl border border-slate-800 bg-slate-900/70 p-6">
            <h2 className="text-lg font-semibold text-white">Sign in required</h2>
            <p className="mt-2 text-sm text-slate-300">
              PipelineGuard enforces organisation and project access on every page and API
              endpoint. Sign in with your account (or use the local seeded demo credentials) to
              continue.
            </p>
            <Link
              href="/auth"
              className="mt-4 inline-flex min-h-[44px] items-center rounded-lg bg-sky-600 px-4 text-sm font-semibold text-white hover:bg-sky-500"
            >
              Go to Sign In &amp; MFA
            </Link>
          </section>
        ) : ctx.status === 'NO_ORG' ? (
          <section className="rounded-xl border border-slate-800 bg-slate-900/70 p-6">
            <h2 className="text-lg font-semibold text-white">Create Your Organisation</h2>
            <p className="mt-2 text-sm text-slate-300">
              Your account is signed in ({ctx.user?.email}), and you do not belong to an
              organisation yet. Create a new organisation to start connecting repositories.
            </p>
            {newOrgErr && (
              <p role="alert" className="mt-3 rounded bg-rose-950/50 p-2 text-xs text-rose-200">
                {newOrgErr}
              </p>
            )}
            <form onSubmit={handleCreateOrg} className="mt-4 flex flex-wrap items-end gap-3">
              <div>
                <label htmlFor="new-org-name" className="block text-xs font-medium text-slate-300">
                  Organisation Name
                </label>
                <input
                  id="new-org-name"
                  required
                  minLength={2}
                  value={newOrgName}
                  onChange={(e) => setNewOrgName(e.target.value)}
                  placeholder="BusYaavaga Team"
                  className="mt-1 min-h-[44px] w-72 rounded-lg border border-slate-700 bg-slate-950 px-3 text-sm text-white"
                />
              </div>
              <button
                type="submit"
                disabled={creatingOrg}
                className="min-h-[44px] rounded-lg bg-sky-600 px-4 text-sm font-semibold text-white hover:bg-sky-500 disabled:opacity-50"
              >
                {creatingOrg ? 'Creating...' : 'Create Organisation'}
              </button>
            </form>
          </section>
        ) : (
          children
        )}
      </main>
    </div>
  );
}
