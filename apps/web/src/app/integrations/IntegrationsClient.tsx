'use client';

import { useRouter } from 'next/navigation';
import { useState } from 'react';

export function IntegrationsClient({
  canManage,
  mfaMissing,
  repositories = [],
}: {
  canManage: boolean;
  mfaMissing: boolean;
  repositories?: Array<{
    id: string;
    fullName: string;
    provider: string;
    webhookVerified: boolean;
    installationId: string | null;
  }>;
}) {
  const router = useRouter();
  const [type, setType] = useState<'GITHUB_APP' | 'SENTINEL_DESK' | 'SLACK_WEBHOOK'>('GITHUB_APP');
  const [name, setName] = useState('Primary GitHub App');
  const [isEnabled, setIsEnabled] = useState(true);
  const [endpointOrAppId, setEndpointOrAppId] = useState('');
  const [installationIdInput, setInstallationIdInput] = useState('');
  const [selectedRepoId, setSelectedRepoId] = useState(repositories[0]?.id ?? '');
  const [secretValue, setSecretValue] = useState('');
  const [error, setError] = useState<string | null>(null);
  const [msg, setMsg] = useState<string | null>(null);

  if (!canManage) {
    return (
      <div className="rounded-xl border border-slate-800 bg-slate-900/60 p-4 text-xs text-slate-400">
        Only Organisation Admins with enrolled TOTP MFA can configure encrypted integration credentials.
      </div>
    );
  }

  async function save(e: React.FormEvent) {
    e.preventDefault();
    setError(null);
    setMsg(null);
    const res = await fetch('/api/integrations', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({
        type,
        name,
        isEnabled,
        publicConfig:
          type === 'GITHUB_APP'
            ? { appId: endpointOrAppId }
            : { endpointUrl: endpointOrAppId },
        secretValue: secretValue.trim() || undefined,
      }),
    });
    const data = await res.json();
    if (!res.ok) {
      setError(data.error || 'Failed to save integration.');
      return;
    }
    setSecretValue('');
    setMsg(`Integration "${data.integration.name}" saved with AES-256-GCM secret encryption.`);
    router.refresh();
  }

  return (
    <form onSubmit={save} className="space-y-4 rounded-xl border border-slate-800 bg-slate-900/75 p-5">
      <h2 className="text-base font-semibold text-white">Configure Encrypted Integration</h2>
      {mfaMissing && (
        <div className="rounded-lg border border-amber-500/40 bg-amber-950/40 p-3 text-xs text-amber-200">
          Administrator MFA is required before saving integration secrets. Enroll in TOTP MFA on the{' '}
          <a href="/auth" className="underline">Account &amp; MFA page</a>.
        </div>
      )}
      {error && <div role="alert" className="rounded bg-rose-950/50 p-2.5 text-xs text-rose-200">{error}</div>}
      {msg && <div role="status" className="rounded bg-emerald-950/50 p-2.5 text-xs text-emerald-200">{msg}</div>}

      <div className="grid gap-3 sm:grid-cols-2">
        <div>
          <label htmlFor="int-type" className="block text-xs text-slate-300">Integration Type</label>
          <select
            id="int-type"
            value={type}
            onChange={(e) => setType(e.target.value as 'GITHUB_APP' | 'SENTINEL_DESK' | 'SLACK_WEBHOOK')}
            className="mt-1 min-h-[40px] w-full rounded border border-slate-700 bg-slate-950 px-2.5 text-xs text-white"
          >
            <option value="GITHUB_APP">GitHub App</option>
            <option value="SENTINEL_DESK">Sentinel Desk Export (Optional)</option>
            <option value="SLACK_WEBHOOK">Webhook Notification</option>
          </select>
        </div>
        <div>
          <label htmlFor="int-name" className="block text-xs text-slate-300">Display Name</label>
          <input
            id="int-name"
            required
            value={name}
            onChange={(e) => setName(e.target.value)}
            className="mt-1 min-h-[40px] w-full rounded border border-slate-700 bg-slate-950 px-2.5 text-xs text-white"
          />
        </div>
        <div>
          <label htmlFor="int-pub" className="block text-xs text-slate-300">
            {type === 'GITHUB_APP' ? 'GitHub App ID' : 'Endpoint URL'}
          </label>
          <input
            id="int-pub"
            value={endpointOrAppId}
            onChange={(e) => setEndpointOrAppId(e.target.value)}
            placeholder={type === 'GITHUB_APP' ? '123456' : 'https://sentinel.example.local/api/events'}
            className="mt-1 min-h-[40px] w-full rounded border border-slate-700 bg-slate-950 px-2.5 text-xs text-white"
          />
        </div>
        <div>
          <label htmlFor="int-sec" className="block text-xs text-slate-300">
            Secret / API Key (Encrypted at rest with AES-256-GCM)
          </label>
          <input
            id="int-sec"
            type="password"
            value={secretValue}
            onChange={(e) => setSecretValue(e.target.value)}
            placeholder="Leave blank to keep existing secret"
            className="mt-1 min-h-[40px] w-full rounded border border-slate-700 bg-slate-950 px-2.5 text-xs text-white"
          />
        </div>
      </div>

      <label className="inline-flex items-center gap-2 text-xs text-slate-200">
        <input
          type="checkbox"
          checked={isEnabled}
          onChange={(e) => setIsEnabled(e.target.checked)}
        />
        Enable integration
      </label>

      <div>
        <button
          type="submit"
          className="min-h-[44px] rounded-lg bg-sky-600 px-4 text-sm font-semibold text-white hover:bg-sky-500"
        >
          Save Encrypted Integration
        </button>
      </div>

      {repositories.length > 0 && (
        <div className="mt-4 border-t border-slate-800 pt-4">
          <h3 className="text-sm font-semibold text-white">Verify Per-Repository GitHub App Access</h3>
          <p className="mt-1 text-xs text-slate-400">
            Confirms installation access for the selected repository before trusting webhooks or publishing{' '}
            <code>pipelineguard/gate</code> check runs.
          </p>
          <div className="mt-3 grid gap-3 sm:grid-cols-3">
            <select
              aria-label="Repository to verify"
              value={selectedRepoId}
              onChange={(e) => setSelectedRepoId(e.target.value)}
              className="min-h-[40px] rounded border border-slate-700 bg-slate-950 px-2.5 text-xs text-white"
            >
              {repositories.map((r) => (
                <option key={r.id} value={r.id}>
                  {r.fullName} ({r.webhookVerified ? 'Verified' : 'Unverified'})
                </option>
              ))}
            </select>
            <input
              aria-label="GitHub Installation ID"
              value={installationIdInput}
              onChange={(e) => setInstallationIdInput(e.target.value)}
              placeholder="Numeric Installation ID (optional)"
              className="min-h-[40px] rounded border border-slate-700 bg-slate-950 px-2.5 text-xs text-white"
            />
            <button
              type="button"
              onClick={async () => {
                setError(null);
                setMsg(null);
                const res = await fetch('/api/integrations/github/verify', {
                  method: 'POST',
                  headers: { 'content-type': 'application/json' },
                  body: JSON.stringify({
                    repositoryId: selectedRepoId,
                    installationId: installationIdInput.trim() || undefined,
                  }),
                });
                const data = await res.json();
                if (!res.ok) {
                  setError(data.error || 'Repository verification failed.');
                  return;
                }
                setMsg(`Verified GitHub App access for ${data.repository.fullName}.`);
                router.refresh();
              }}
              className="min-h-[40px] rounded-lg border border-sky-500/50 bg-sky-950/60 px-3 text-xs font-semibold text-sky-200 hover:bg-sky-900/60"
            >
              Verify GitHub App &amp; Repo Access
            </button>
          </div>
        </div>
      )}
    </form>
  );
}
