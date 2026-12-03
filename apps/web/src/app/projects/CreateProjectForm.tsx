'use client';

import { useRouter } from 'next/navigation';
import { useState } from 'react';

export function CreateProjectForm({ canManage }: { canManage: boolean }) {
  const router = useRouter();
  const [name, setName] = useState('');
  const [slug, setSlug] = useState('');
  const [ecosystem, setEcosystem] = useState<'JS_TS' | 'FLUTTER_DART' | 'MIXED'>('JS_TS');
  const [repoFullName, setRepoFullName] = useState('');
  const [defaultBranch, setDefaultBranch] = useState('main');
  const [error, setError] = useState<string | null>(null);
  const [success, setSuccess] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  if (!canManage) {
    return (
      <div className="rounded-xl border border-slate-800 bg-slate-900/60 p-4 text-xs text-slate-400">
        Only Maintainers and Organisation Admins can connect new projects and repositories.
      </div>
    );
  }

  async function handleSubmit(e: React.FormEvent) {
    e.preventDefault();
    setError(null);
    setSuccess(null);
    setBusy(true);
    try {
      const res = await fetch('/api/projects', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({
          name,
          slug: slug || name.toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-|-$/g, ''),
          ecosystem,
          defaultBranch,
          repoFullName: repoFullName.trim() || undefined,
        }),
      });
      const data = await res.json();
      if (!res.ok) {
        setError(data.error || 'Failed to create project');
        return;
      }
      setSuccess(`Project "${data.project.name}" connected.`);
      setName('');
      setSlug('');
      setRepoFullName('');
      router.refresh();
    } finally {
      setBusy(false);
    }
  }

  return (
    <form
      onSubmit={handleSubmit}
      className="space-y-4 rounded-xl border border-slate-800 bg-slate-900/80 p-5"
    >
      <h2 className="text-base font-semibold text-white">Connect Project &amp; Repository</h2>

      {error && (
        <div role="alert" className="rounded-lg border border-rose-500/40 bg-rose-950/40 p-2.5 text-xs text-rose-200">
          {error}
        </div>
      )}
      {success && (
        <div role="status" className="rounded-lg border border-emerald-500/40 bg-emerald-950/40 p-2.5 text-xs text-emerald-200">
          {success}
        </div>
      )}

      <div className="grid gap-4 sm:grid-cols-2">
        <div>
          <label htmlFor="proj-name" className="block text-xs font-medium text-slate-200">
            Project Name
          </label>
          <input
            id="proj-name"
            type="text"
            required
            value={name}
            onChange={(e) => setName(e.target.value)}
            placeholder="BusYaavaga Driver App"
            className="mt-1 min-h-[44px] w-full rounded-lg border border-slate-700 bg-slate-950 px-3 text-sm text-white"
          />
        </div>

        <div>
          <label htmlFor="proj-slug" className="block text-xs font-medium text-slate-200">
            Slug (lowercase)
          </label>
          <input
            id="proj-slug"
            type="text"
            value={slug}
            onChange={(e) => setSlug(e.target.value)}
            placeholder="busyaavaga-driver-app"
            autoCorrect="off"
            autoCapitalize="none"
            className="mt-1 min-h-[44px] w-full rounded-lg border border-slate-700 bg-slate-950 px-3 text-sm text-white"
          />
        </div>

        <div>
          <label htmlFor="proj-eco" className="block text-xs font-medium text-slate-200">
            Ecosystem &amp; Scanner Profile
          </label>
          <select
            id="proj-eco"
            value={ecosystem}
            onChange={(e) => setEcosystem(e.target.value as 'JS_TS' | 'FLUTTER_DART' | 'MIXED')}
            className="mt-1 min-h-[44px] w-full rounded-lg border border-slate-700 bg-slate-950 px-3 text-sm text-white"
          >
            <option value="JS_TS">JavaScript / TypeScript (Gitleaks + Semgrep + Trivy)</option>
            <option value="FLUTTER_DART">Flutter / Dart (Gitleaks + Trivy + dart analyze)</option>
            <option value="MIXED">Mixed Monorepo</option>
          </select>
        </div>

        <div>
          <label htmlFor="proj-repo" className="block text-xs font-medium text-slate-200">
            GitHub Repository (owner/repo)
          </label>
          <input
            id="proj-repo"
            type="text"
            value={repoFullName}
            onChange={(e) => setRepoFullName(e.target.value)}
            placeholder="sufain/busyaavaga-api"
            autoCorrect="off"
            autoCapitalize="none"
            spellCheck={false}
            className="mt-1 min-h-[44px] w-full rounded-lg border border-slate-700 bg-slate-950 px-3 text-sm text-white"
          />
        </div>
      </div>

      <div className="flex items-end justify-between gap-4">
        <div className="w-48">
          <label htmlFor="proj-branch" className="block text-xs font-medium text-slate-200">
            Default Branch
          </label>
          <input
            id="proj-branch"
            type="text"
            value={defaultBranch}
            onChange={(e) => setDefaultBranch(e.target.value)}
            className="mt-1 min-h-[44px] w-full rounded-lg border border-slate-700 bg-slate-950 px-3 text-sm text-white"
          />
        </div>

        <button
          type="submit"
          disabled={busy}
          className="min-h-[44px] rounded-lg bg-sky-600 px-5 text-sm font-semibold text-white hover:bg-sky-500 disabled:opacity-50"
        >
          {busy ? 'Connecting...' : 'Connect Project'}
        </button>
      </div>
    </form>
  );
}
