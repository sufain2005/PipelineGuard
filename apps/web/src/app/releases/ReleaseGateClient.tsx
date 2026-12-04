'use client';

import { useRouter } from 'next/navigation';
import { useState } from 'react';

export function ReleaseGateClient({
  repositories,
  canApprove,
  canEmergencyOverride = false,
}: {
  repositories: Array<{ id: string; fullName: string }>;
  canApprove: boolean;
  canEmergencyOverride?: boolean;
}) {
  const router = useRouter();
  const [repoFullName, setRepoFullName] = useState(repositories[0]?.fullName ?? '');
  const [commitSha, setCommitSha] = useState('');
  const [releaseTag, setReleaseTag] = useState('');
  const [artifactName, setArtifactName] = useState('');
  const [artifactDigest, setArtifactDigest] = useState('');
  const [env, setEnv] = useState<'PRODUCTION' | 'STAGING'>('PRODUCTION');
  const [emergencyOverride, setEmergencyOverride] = useState(false);
  const [overrideReason, setOverrideReason] = useState('');
  const [overrideHours, setOverrideHours] = useState('24');
  const [message, setMessage] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  if (!canApprove || repositories.length === 0) return null;

  async function submitGate(e: React.FormEvent) {
    e.preventDefault();
    setMessage(null);
    setError(null);
    const overrideExpiresAt = emergencyOverride
      ? new Date(Date.now() + Number(overrideHours) * 3600_000).toISOString()
      : undefined;
    const res = await fetch('/api/releases/verify', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({
        repositoryFullName: repoFullName,
        commitSha: commitSha.trim(),
        releaseTag: releaseTag.trim(),
        artifactName: artifactName.trim(),
        artifactDigest: artifactDigest.trim(),
        deploymentEnvironment: env,
        approveNow: true,
        ...(emergencyOverride
          ? {
              emergencyOverride: true,
              overrideReason: overrideReason.trim(),
              overrideExpiresAt,
            }
          : {}),
      }),
    });
    const data = await res.json();
    if (!res.ok) {
      setError(data.reason || data.error || 'Gate blocked.');
      router.refresh();
      return;
    }
    setMessage(`Release gate verified and approved (${data.release.releaseTag}).`);
    router.refresh();
  }

  return (
    <form onSubmit={submitGate} className="space-y-4 rounded-xl border border-slate-800 bg-slate-900/75 p-5">
      <h2 className="text-base font-semibold text-white">
        Verify &amp; Approve Release Gate
      </h2>
      <p className="text-xs text-slate-400">
        Binds a release tag and SHA-256 artifact digest to an exact commit SHA with a passing{' '}
        <code className="text-slate-200">VERIFIED_CI</code> scan. Stale results from older commits
        are rejected. Automatic production rollback is disabled by default.
      </p>

      {error && (
        <div role="alert" className="rounded bg-rose-950/50 p-2.5 text-xs text-rose-200">
          {error}
        </div>
      )}
      {message && (
        <div role="status" className="rounded bg-emerald-950/50 p-2.5 text-xs text-emerald-200">
          {message}
        </div>
      )}

      <div className="grid gap-3 sm:grid-cols-3">
        <div>
          <label htmlFor="rel-repo" className="block text-xs text-slate-300">Repository</label>
          <select
            id="rel-repo"
            value={repoFullName}
            onChange={(e) => setRepoFullName(e.target.value)}
            className="mt-1 min-h-[40px] w-full rounded border border-slate-700 bg-slate-950 px-2.5 text-xs text-white"
          >
            {repositories.map((r) => (
              <option key={r.id} value={r.fullName}>{r.fullName}</option>
            ))}
          </select>
        </div>
        <div>
          <label htmlFor="rel-tag" className="block text-xs text-slate-300">Release Tag</label>
          <input
            id="rel-tag"
            required
            placeholder="v1.0.0"
            value={releaseTag}
            onChange={(e) => setReleaseTag(e.target.value)}
            className="mt-1 min-h-[40px] w-full rounded border border-slate-700 bg-slate-950 px-2.5 text-xs text-white"
          />
        </div>
        <div>
          <label htmlFor="rel-env" className="block text-xs text-slate-300">Environment</label>
          <select
            id="rel-env"
            value={env}
            onChange={(e) => setEnv(e.target.value as 'PRODUCTION' | 'STAGING')}
            className="mt-1 min-h-[40px] w-full rounded border border-slate-700 bg-slate-950 px-2.5 text-xs text-white"
          >
            <option value="PRODUCTION">PRODUCTION</option>
            <option value="STAGING">STAGING</option>
          </select>
        </div>
        <div>
          <label htmlFor="rel-sha" className="block text-xs text-slate-300">Full 40-char Commit SHA</label>
          <input
            id="rel-sha"
            required
            placeholder="40 hex characters"
            value={commitSha}
            onChange={(e) => setCommitSha(e.target.value)}
            className="mt-1 min-h-[40px] w-full rounded border border-slate-700 bg-slate-950 px-2.5 font-mono text-xs text-white"
          />
        </div>
        <div>
          <label htmlFor="rel-art" className="block text-xs text-slate-300">Artifact Name</label>
          <input
            id="rel-art"
            required
            placeholder="app-release.tar.gz"
            value={artifactName}
            onChange={(e) => setArtifactName(e.target.value)}
            className="mt-1 min-h-[40px] w-full rounded border border-slate-700 bg-slate-950 px-2.5 text-xs text-white"
          />
        </div>
        <div>
          <label htmlFor="rel-dig" className="block text-xs text-slate-300">Artifact SHA-256 Digest</label>
          <input
            id="rel-dig"
            required
            placeholder="sha256:..."
            value={artifactDigest}
            onChange={(e) => setArtifactDigest(e.target.value)}
            className="mt-1 min-h-[40px] w-full rounded border border-slate-700 bg-slate-950 px-2.5 font-mono text-xs text-white"
          />
        </div>
      </div>

      {canEmergencyOverride && (
        <div className="rounded-lg border border-amber-500/30 bg-amber-950/20 p-3 text-xs">
          <label className="inline-flex items-center gap-2 font-semibold text-amber-200">
            <input
              type="checkbox"
              checked={emergencyOverride}
              onChange={(e) => setEmergencyOverride(e.target.checked)}
            />
            Org Admin Emergency Override (Requires MFA, Written Reason, &amp; Expiry &lt;= 7 days)
          </label>
          {emergencyOverride && (
            <div className="mt-3 grid gap-3 sm:grid-cols-3">
              <div className="sm:col-span-2">
                <label htmlFor="rel-ovr-reason" className="block text-amber-200">
                  Override Justification (min 15 characters)
                </label>
                <input
                  id="rel-ovr-reason"
                  required
                  minLength={15}
                  value={overrideReason}
                  onChange={(e) => setOverrideReason(e.target.value)}
                  placeholder="Incident ticket ID & justification for emergency hotfix release"
                  className="mt-1 min-h-[38px] w-full rounded border border-slate-700 bg-slate-950 px-2.5 text-white"
                />
              </div>
              <div>
                <label htmlFor="rel-ovr-hrs" className="block text-amber-200">
                  Expires After (Hours, max 168)
                </label>
                <input
                  id="rel-ovr-hrs"
                  type="number"
                  min={1}
                  max={168}
                  value={overrideHours}
                  onChange={(e) => setOverrideHours(e.target.value)}
                  className="mt-1 min-h-[38px] w-full rounded border border-slate-700 bg-slate-950 px-2.5 text-white"
                />
              </div>
            </div>
          )}
        </div>
      )}

      <button
        type="submit"
        className="min-h-[44px] rounded-lg bg-emerald-600 px-4 text-sm font-semibold text-white hover:bg-emerald-500"
      >
        {emergencyOverride ? 'Issue Audited Emergency Override' : 'Verify Passing Scan & Approve Release'}
      </button>
    </form>
  );
}
