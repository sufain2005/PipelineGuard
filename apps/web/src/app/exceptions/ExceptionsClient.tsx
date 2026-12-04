'use client';

import { useRouter } from 'next/navigation';
import { useState } from 'react';
import { DemoBadge } from '@/components/StatusBadges';

export interface ExceptionRow {
  id: string;
  projectName: string;
  isDemo: boolean;
  scope: string;
  scopeValue: string;
  reason: string;
  effectiveStatus: string;
  requestedByEmail: string;
  approvedByEmail: string | null;
  expiresAtIso: string;
  findingTitle: string | null;
}

const STATUS_STYLE: Record<string, string> = {
  APPROVED: 'border-emerald-500/40 bg-emerald-500/15 text-emerald-200',
  PENDING: 'border-amber-500/40 bg-amber-500/15 text-amber-200',
  EXPIRED: 'border-rose-500/40 bg-rose-500/15 text-rose-200',
  REJECTED: 'border-slate-600 bg-slate-800 text-slate-300',
  REVOKED: 'border-rose-500/40 bg-rose-950/50 text-rose-300',
};

export function ExceptionsClient({
  projects,
  openFindings,
  exceptions,
  canRequest,
  canApprove,
}: {
  projects: Array<{ id: string; name: string }>;
  openFindings: Array<{ id: string; projectId: string; title: string; ruleId: string }>;
  exceptions: ExceptionRow[];
  canRequest: boolean;
  canApprove: boolean;
}) {
  const router = useRouter();
  const [projectId, setProjectId] = useState(projects[0]?.id ?? '');
  const [scope, setScope] = useState<'RULE' | 'PATH' | 'FINDING'>('RULE');
  const [scopeValue, setScopeValue] = useState('');
  const [findingId, setFindingId] = useState('');
  const [reason, setReason] = useState('');
  const [days, setDays] = useState('14');
  const [statusFilter, setStatusFilter] = useState('ALL');
  const [error, setError] = useState<string | null>(null);
  const [msg, setMsg] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  const projectFindings = openFindings.filter((f) => f.projectId === projectId);

  async function submitRequest(e: React.FormEvent) {
    e.preventDefault();
    setError(null);
    setMsg(null);
    setBusy(true);
    try {
      const expiresAt = new Date(Date.now() + Number(days) * 86_400_000).toISOString();
      const res = await fetch('/api/exceptions', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({
          projectId,
          scope,
          findingId: scope === 'FINDING' ? findingId || scopeValue : undefined,
          scopeValue: scope === 'FINDING' ? findingId || scopeValue : scopeValue,
          reason,
          expiresAt,
        }),
      });
      const data = await res.json();
      if (!res.ok) {
        setError(data.error || 'Failed to submit exception request.');
        return;
      }
      setMsg('Exception requested (status: PENDING approval).');
      setScopeValue('');
      setReason('');
      router.refresh();
    } finally {
      setBusy(false);
    }
  }

  async function decide(exceptionId: string, decision: 'APPROVED' | 'REJECTED' | 'REVOKED') {
    setError(null);
    setBusy(true);
    try {
      const res = await fetch('/api/exceptions', {
        method: 'PATCH',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ exceptionId, decision }),
      });
      const data = await res.json();
      if (!res.ok) {
        setError(data.error || 'Action failed.');
        return;
      }
      router.refresh();
    } finally {
      setBusy(false);
    }
  }

  const filtered = exceptions.filter((e) =>
    statusFilter === 'ALL' ? true : e.effectiveStatus === statusFilter,
  );

  return (
    <div className="space-y-6">
      {canRequest && projects.length > 0 && (
        <form
          onSubmit={submitRequest}
          className="space-y-4 rounded-xl border border-slate-800 bg-slate-900/75 p-5"
        >
          <h2 className="text-base font-semibold text-white">Request New Exception</h2>
          {error && (
            <div role="alert" className="rounded bg-rose-950/50 p-2.5 text-xs text-rose-200">
              {error}
            </div>
          )}
          {msg && (
            <div role="status" className="rounded bg-emerald-950/50 p-2.5 text-xs text-emerald-200">
              {msg}
            </div>
          )}

          <div className="grid gap-3 sm:grid-cols-4">
            <div>
              <label htmlFor="ex-proj" className="block text-xs text-slate-300">
                Project / Repository
              </label>
              <select
                id="ex-proj"
                value={projectId}
                onChange={(e) => setProjectId(e.target.value)}
                className="mt-1 min-h-[42px] w-full rounded border border-slate-700 bg-slate-950 px-2.5 text-xs text-white"
              >
                {projects.map((p) => (
                  <option key={p.id} value={p.id}>
                    {p.name}
                  </option>
                ))}
              </select>
            </div>

            <div>
              <label htmlFor="ex-scope" className="block text-xs text-slate-300">
                Scope Type
              </label>
              <select
                id="ex-scope"
                value={scope}
                onChange={(e) => setScope(e.target.value as 'RULE' | 'PATH' | 'FINDING')}
                className="mt-1 min-h-[42px] w-full rounded border border-slate-700 bg-slate-950 px-2.5 text-xs text-white"
              >
                <option value="RULE">Rule ID</option>
                <option value="PATH">File Path Prefix</option>
                <option value="FINDING">Specific Finding</option>
              </select>
            </div>

            <div>
              {scope === 'FINDING' && projectFindings.length > 0 ? (
                <>
                  <label htmlFor="ex-finding" className="block text-xs text-slate-300">
                    Open Finding
                  </label>
                  <select
                    id="ex-finding"
                    value={findingId}
                    onChange={(e) => setFindingId(e.target.value)}
                    required
                    className="mt-1 min-h-[42px] w-full rounded border border-slate-700 bg-slate-950 px-2.5 text-xs text-white"
                  >
                    <option value="">Select finding...</option>
                    {projectFindings.map((f) => (
                      <option key={f.id} value={f.id}>
                        {f.ruleId}: {f.title.slice(0, 48)}
                      </option>
                    ))}
                  </select>
                </>
              ) : (
                <>
                  <label htmlFor="ex-val" className="block text-xs text-slate-300">
                    Scope Value
                  </label>
                  <input
                    id="ex-val"
                    required
                    value={scopeValue}
                    onChange={(e) => setScopeValue(e.target.value)}
                    placeholder={scope === 'PATH' ? 'src/legacy/' : 'CVE-2024-...'}
                    className="mt-1 min-h-[42px] w-full rounded border border-slate-700 bg-slate-950 px-2.5 text-xs text-white"
                  />
                </>
              )}
            </div>

            <div>
              <label htmlFor="ex-days" className="block text-xs text-slate-300">
                Expires In (Days)
              </label>
              <input
                id="ex-days"
                type="number"
                min={1}
                max={180}
                required
                value={days}
                onChange={(e) => setDays(e.target.value)}
                className="mt-1 min-h-[42px] w-full rounded border border-slate-700 bg-slate-950 px-2.5 text-xs text-white"
              />
            </div>
          </div>

          <div>
            <label htmlFor="ex-reason" className="block text-xs text-slate-300">
              Reason &amp; Compensating Control (min 10 characters)
            </label>
            <input
              id="ex-reason"
              required
              minLength={10}
              value={reason}
              onChange={(e) => setReason(e.target.value)}
              placeholder="Explain why risk is temporarily accepted and when it will be fixed..."
              className="mt-1 min-h-[42px] w-full rounded border border-slate-700 bg-slate-950 px-3 text-xs text-white"
            />
          </div>

          <button
            type="submit"
            disabled={busy}
            className="min-h-[44px] rounded-lg bg-sky-600 px-4 text-sm font-semibold text-white hover:bg-sky-500 disabled:opacity-50"
          >
            {busy ? 'Submitting...' : 'Submit Exception Request'}
          </button>
        </form>
      )}

      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="flex items-center gap-2">
          <label htmlFor="ex-filter" className="text-xs font-medium text-slate-300">
            Filter State
          </label>
          <select
            id="ex-filter"
            value={statusFilter}
            onChange={(e) => setStatusFilter(e.target.value)}
            className="min-h-[38px] rounded-lg border border-slate-700 bg-slate-950 px-2.5 text-xs text-white"
          >
            <option value="ALL">All States</option>
            <option value="PENDING">Pending</option>
            <option value="APPROVED">Approved (Active)</option>
            <option value="EXPIRED">Expired</option>
            <option value="REJECTED">Rejected</option>
            <option value="REVOKED">Revoked</option>
          </select>
        </div>
        <span className="text-xs text-slate-400">
          Showing {filtered.length} of {exceptions.length} exception(s)
        </span>
      </div>

      {filtered.length === 0 ? (
        <div className="rounded-xl border border-slate-800 bg-slate-900/60 p-8 text-center text-sm text-slate-400">
          No exceptions match this state filter.
        </div>
      ) : (
        <div className="pg-table-region" tabIndex={0} role="region" aria-label="Security exceptions">
          <table className="pg-table pg-table-responsive">
            <thead>
              <tr>
                <th scope="col">Project &amp; Scope</th>
                <th scope="col">Reason</th>
                <th scope="col">Requested / Approved By</th>
                <th scope="col">Expiry</th>
                <th scope="col">State / Actions</th>
              </tr>
            </thead>
            <tbody>
              {filtered.map((ex) => (
                <tr key={ex.id}>
                  <th scope="row" className="font-medium text-white">
                    <div>{ex.projectName}</div>
                    <div className="mt-1 font-mono text-xs text-sky-300">
                      [{ex.scope}] {ex.scopeValue}
                    </div>
                    {ex.findingTitle && (
                      <div className="mt-0.5 text-xs font-normal text-slate-400">{ex.findingTitle}</div>
                    )}
                    <div className="mt-1">
                      <DemoBadge isDemo={ex.isDemo} />
                    </div>
                  </th>
                  <td data-label="Reason" className="max-w-sm text-xs text-slate-300">
                    {ex.reason}
                  </td>
                  <td data-label="Requested / Approved By" className="text-xs text-slate-300">
                    <div>Req: {ex.requestedByEmail}</div>
                    <div className="text-slate-400">
                      App: {ex.approvedByEmail ?? 'Awaiting approver'}
                    </div>
                  </td>
                  <td data-label="Expiry" className="font-mono text-xs text-slate-300">
                    {ex.expiresAtIso.slice(0, 10)}
                  </td>
                  <td data-label="State / Actions" className="space-y-2 text-xs">
                    <span
                      className={`inline-flex rounded-md border px-2 py-0.5 font-semibold ${STATUS_STYLE[ex.effectiveStatus] ?? STATUS_STYLE.PENDING}`}
                    >
                      {ex.effectiveStatus}
                    </span>
                    {canApprove && ex.effectiveStatus === 'PENDING' && (
                      <div className="flex gap-2">
                        <button
                          type="button"
                          disabled={busy}
                          onClick={() => decide(ex.id, 'APPROVED')}
                          className="rounded bg-emerald-600 px-2.5 py-1 font-semibold text-white hover:bg-emerald-500"
                        >
                          Approve
                        </button>
                        <button
                          type="button"
                          disabled={busy}
                          onClick={() => decide(ex.id, 'REJECTED')}
                          className="rounded bg-rose-600 px-2.5 py-1 font-semibold text-white hover:bg-rose-500"
                        >
                          Reject
                        </button>
                      </div>
                    )}
                    {canApprove && ex.effectiveStatus === 'APPROVED' && (
                      <div>
                        <button
                          type="button"
                          disabled={busy}
                          onClick={() => decide(ex.id, 'REVOKED')}
                          className="rounded border border-rose-500/40 bg-rose-500/10 px-2.5 py-1 font-semibold text-rose-200 hover:bg-rose-500/20"
                        >
                          Revoke
                        </button>
                      </div>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
}
