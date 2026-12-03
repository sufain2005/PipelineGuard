'use client';

import { useRouter } from 'next/navigation';
import { useState } from 'react';

export function PolicyEditorClient({
  projects,
  initialYaml,
  exceptions,
  canEditPolicy,
  canRequestException,
  canApproveException,
}: {
  projects: Array<{ id: string; name: string }>;
  initialYaml: string;
  exceptions: Array<{
    id: string;
    scope: string;
    scopeValue: string;
    reason: string;
    status: string;
    expiresAtIso: string;
  }>;
  canEditPolicy: boolean;
  canRequestException: boolean;
  canApproveException: boolean;
}) {
  const router = useRouter();
  const [yamlContent, setYamlContent] = useState(initialYaml);
  const [projectId, setProjectId] = useState('');
  const [policyMsg, setPolicyMsg] = useState<string | null>(null);
  const [policyErr, setPolicyErr] = useState<string | null>(null);

  const [excProjectId, setExcProjectId] = useState(projects[0]?.id ?? '');
  const [excScope, setExcScope] = useState<'RULE' | 'PATH' | 'FINDING'>('RULE');
  const [excScopeValue, setExcScopeValue] = useState('');
  const [excReason, setExcReason] = useState('');
  const [excDays, setExcDays] = useState('14');
  const [excMsg, setExcMsg] = useState<string | null>(null);

  async function submitPolicy(e: React.FormEvent) {
    e.preventDefault();
    setPolicyMsg(null);
    setPolicyErr(null);
    const res = await fetch('/api/policies', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({
        projectId: projectId || null,
        yamlContent,
        activateImmediately: true,
      }),
    });
    const data = await res.json();
    if (!res.ok) {
      setPolicyErr(data.error || 'Failed to save policy.');
      return;
    }
    setPolicyMsg(`Policy v${data.policy.version} ("${data.policy.name}") approved and activated.`);
    router.refresh();
  }

  async function submitException(e: React.FormEvent) {
    e.preventDefault();
    setExcMsg(null);
    const expiresAt = new Date(Date.now() + Number(excDays) * 86_400_000).toISOString();
    const res = await fetch('/api/exceptions', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({
        projectId: excProjectId,
        scope: excScope,
        scopeValue: excScopeValue,
        reason: excReason,
        expiresAt,
      }),
    });
    const data = await res.json();
    if (!res.ok) {
      setExcMsg(data.error || 'Failed to request exception.');
      return;
    }
    setExcMsg('Exception request submitted (PENDING approval).');
    setExcScopeValue('');
    setExcReason('');
    router.refresh();
  }

  async function decideException(exceptionId: string, decision: 'APPROVED' | 'REJECTED' | 'REVOKED') {
    await fetch('/api/exceptions', {
      method: 'PATCH',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ exceptionId, decision }),
    });
    router.refresh();
  }

  return (
    <div className="space-y-8">
      <section className="rounded-xl border border-slate-800 bg-slate-900/75 p-5">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <h2 className="text-base font-semibold text-white">Versioned Policy-as-Code Editor</h2>
          <span className="rounded bg-sky-500/15 px-2.5 py-1 text-xs text-sky-300">
            Tamper Guard: PR branches cannot weaken approved policies
          </span>
        </div>

        <p className="mt-2 text-xs text-slate-400">
          Note: The PipelineGuard dashboard alone cannot block a GitHub merge. Enable GitHub Branch
          Protection / Rulesets requiring the PipelineGuard check run to block PR merges.
        </p>

        {policyErr && (
          <div role="alert" className="mt-3 rounded bg-rose-950/50 p-2.5 text-xs text-rose-200">
            {policyErr}
          </div>
        )}
        {policyMsg && (
          <div role="status" className="mt-3 rounded bg-emerald-950/50 p-2.5 text-xs text-emerald-200">
            {policyMsg}
          </div>
        )}

        <form onSubmit={submitPolicy} className="mt-4 space-y-3">
          <div>
            <label htmlFor="pol-proj" className="block text-xs font-medium text-slate-300">
              Scope (Organisation-wide or specific Project)
            </label>
            <select
              id="pol-proj"
              value={projectId}
              onChange={(e) => setProjectId(e.target.value)}
              disabled={!canEditPolicy}
              className="mt-1 min-h-[40px] w-full max-w-md rounded-lg border border-slate-700 bg-slate-950 px-3 text-xs text-white"
            >
              <option value="">Organisation-wide Default Policy</option>
              {projects.map((p) => (
                <option key={p.id} value={p.id}>
                  Project: {p.name}
                </option>
              ))}
            </select>
          </div>

          <div>
            <label htmlFor="pol-yaml" className="block text-xs font-medium text-slate-300">
              Policy YAML Configuration
            </label>
            <textarea
              id="pol-yaml"
              rows={11}
              value={yamlContent}
              onChange={(e) => setYamlContent(e.target.value)}
              readOnly={!canEditPolicy}
              className="mt-1 w-full rounded-lg border border-slate-700 bg-slate-950 p-3 font-mono text-xs text-slate-200"
            />
          </div>

          {canEditPolicy && (
            <button
              type="submit"
              className="min-h-[44px] rounded-lg bg-sky-600 px-4 text-sm font-semibold text-white hover:bg-sky-500"
            >
              Validate, Approve &amp; Publish New Policy Version
            </button>
          )}
        </form>
      </section>

      <section className="space-y-4 rounded-xl border border-slate-800 bg-slate-900/75 p-5">
        <h2 className="text-base font-semibold text-white">Expiring Security Exceptions</h2>

        {canRequestException && projects.length > 0 && (
          <form onSubmit={submitException} className="grid gap-3 rounded-lg border border-slate-800 bg-slate-950/60 p-4 sm:grid-cols-5">
            <div>
              <label htmlFor="exc-proj" className="block text-xs text-slate-300">
                Project
              </label>
              <select
                id="exc-proj"
                value={excProjectId}
                onChange={(e) => setExcProjectId(e.target.value)}
                className="mt-1 min-h-[40px] w-full rounded border border-slate-700 bg-slate-900 px-2 text-xs text-white"
              >
                {projects.map((p) => (
                  <option key={p.id} value={p.id}>
                    {p.name}
                  </option>
                ))}
              </select>
            </div>
            <div>
              <label htmlFor="exc-scope" className="block text-xs text-slate-300">
                Scope
              </label>
              <select
                id="exc-scope"
                value={excScope}
                onChange={(e) => setExcScope(e.target.value as 'RULE' | 'PATH' | 'FINDING')}
                className="mt-1 min-h-[40px] w-full rounded border border-slate-700 bg-slate-900 px-2 text-xs text-white"
              >
                <option value="RULE">Rule ID</option>
                <option value="PATH">File Path Prefix</option>
                <option value="FINDING">Finding ID</option>
              </select>
            </div>
            <div>
              <label htmlFor="exc-val" className="block text-xs text-slate-300">
                Scope Value
              </label>
              <input
                id="exc-val"
                required
                value={excScopeValue}
                onChange={(e) => setExcScopeValue(e.target.value)}
                placeholder="CVE-2024-..."
                className="mt-1 min-h-[40px] w-full rounded border border-slate-700 bg-slate-900 px-2 text-xs text-white"
              />
            </div>
            <div>
              <label htmlFor="exc-days" className="block text-xs text-slate-300">
                Expiry (Days)
              </label>
              <input
                id="exc-days"
                type="number"
                min={1}
                max={180}
                value={excDays}
                onChange={(e) => setExcDays(e.target.value)}
                className="mt-1 min-h-[40px] w-full rounded border border-slate-700 bg-slate-900 px-2 text-xs text-white"
              />
            </div>
            <div className="flex items-end">
              <button
                type="submit"
                className="min-h-[40px] w-full rounded bg-sky-600 px-3 text-xs font-semibold text-white hover:bg-sky-500"
              >
                Request Exception
              </button>
            </div>
            <div className="sm:col-span-5">
              <label htmlFor="exc-reason" className="block text-xs text-slate-300">
                Business / Compensating Control Justification (min 10 chars)
              </label>
              <input
                id="exc-reason"
                required
                minLength={10}
                value={excReason}
                onChange={(e) => setExcReason(e.target.value)}
                placeholder="Explain compensating control and remediation timeline..."
                className="mt-1 min-h-[40px] w-full rounded border border-slate-700 bg-slate-900 px-2.5 text-xs text-white"
              />
            </div>
            {excMsg && <p className="text-xs text-emerald-300 sm:col-span-5">{excMsg}</p>}
          </form>
        )}

        <div className="space-y-2">
          {exceptions.length === 0 ? (
            <p className="text-xs text-slate-400">No exceptions configured.</p>
          ) : (
            exceptions.map((ex) => (
              <div
                key={ex.id}
                className="flex flex-wrap items-center justify-between gap-3 rounded-lg border border-slate-800 bg-slate-950/70 p-3 text-xs"
              >
                <div>
                  <div className="font-semibold text-white">
                    [{ex.scope}] {ex.scopeValue} ·{' '}
                    <span className="text-sky-300">{ex.status}</span>
                  </div>
                  <p className="mt-0.5 text-slate-400">{ex.reason}</p>
                  <p className="mt-0.5 text-[11px] text-slate-500">
                    Expires: {new Date(ex.expiresAtIso).toLocaleDateString()}
                  </p>
                </div>
                {canApproveException && ex.status === 'PENDING' && (
                  <div className="flex gap-2">
                    <button
                      type="button"
                      onClick={() => decideException(ex.id, 'APPROVED')}
                      className="rounded bg-emerald-600 px-3 py-1.5 font-semibold text-white"
                    >
                      Approve
                    </button>
                    <button
                      type="button"
                      onClick={() => decideException(ex.id, 'REJECTED')}
                      className="rounded bg-rose-600 px-3 py-1.5 font-semibold text-white"
                    >
                      Reject
                    </button>
                  </div>
                )}
              </div>
            ))
          )}
        </div>
      </section>
    </div>
  );
}
