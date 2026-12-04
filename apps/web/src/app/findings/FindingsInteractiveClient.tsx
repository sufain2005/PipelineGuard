'use client';

import Link from 'next/link';
import { useRouter } from 'next/navigation';
import { useRef, useState } from 'react';
import { DemoBadge, ProvenanceBadge, SeverityBadge } from '@/components/StatusBadges';

export interface FindingItem {
  id: string;
  projectId: string;
  repositoryName: string;
  fingerprint: string;
  scannerName: string;
  category: string;
  isSecurityFinding: boolean;
  ruleId: string;
  title: string;
  description: string;
  remediationGuidance: string;
  severity: string;
  filePath: string | null;
  lineStart: number | null;
  packageName: string | null;
  packageVersion: string | null;
  fixedVersion: string | null;
  status: string;
  lifecycleState: string;
  provenance: string;
  isDemo: boolean;
  assigneeEmail: string | null;
  assigneeId: string | null;
  dueDateIso: string | null;
  slaHealth: string;
  suppressionReason: string | null;
  suppressionExpiresAtIso: string | null;
  comments: Array<{ id: string; authorEmail: string; body: string; createdAtIso: string }>;
  patches: Array<{
    id: string;
    branchName: string;
    diffText: string;
    approvalStatus: string;
    testStatus: string;
  }>;
}

export function FindingsInteractiveClient({
  findings,
  members,
  canTriage,
  canSuppress,
  canApprovePatch,
}: {
  findings: FindingItem[];
  members: Array<{ id: string; email: string; role: string }>;
  canTriage: boolean;
  canSuppress: boolean;
  canApprovePatch: boolean;
}) {
  const router = useRouter();
  const dialogRef = useRef<HTMLDialogElement>(null);

  const [severityFilter, setSeverityFilter] = useState('ALL');
  const [statusFilter, setStatusFilter] = useState('OPEN_GROUP');
  const [selected, setSelected] = useState<FindingItem | null>(null);

  const [nextStatus, setNextStatus] = useState('OPEN');
  const [assigneeId, setAssigneeId] = useState('');
  const [dueDate, setDueDate] = useState('');
  const [comment, setComment] = useState('');
  const [suppressionReason, setSuppressionReason] = useState('');
  const [suppressionExpiresAt, setSuppressionExpiresAt] = useState('');
  const [feedback, setFeedback] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  function openFinding(item: FindingItem) {
    setSelected(item);
    setNextStatus(item.status);
    setAssigneeId(item.assigneeId ?? '');
    setDueDate(item.dueDateIso ? item.dueDateIso.slice(0, 10) : '');
    setComment('');
    setSuppressionReason(item.suppressionReason ?? '');
    setSuppressionExpiresAt(item.suppressionExpiresAtIso ? item.suppressionExpiresAtIso.slice(0, 10) : '');
    setFeedback(null);
    dialogRef.current?.showModal();
  }

  function closeDialog() {
    dialogRef.current?.close();
    setSelected(null);
  }

  async function saveTriage(e: React.FormEvent) {
    e.preventDefault();
    if (!selected) return;
    setBusy(true);
    setFeedback(null);
    try {
      const isSuppression = nextStatus === 'ACCEPTED_RISK' || nextStatus === 'FALSE_POSITIVE';
      const res = await fetch(`/api/findings/${selected.id}/triage`, {
        method: 'PATCH',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({
          status: nextStatus,
          assigneeId: assigneeId || null,
          dueDate: dueDate ? new Date(dueDate).toISOString() : null,
          comment: comment.trim() || undefined,
          ...(isSuppression
            ? {
                suppressionReason: suppressionReason.trim(),
                suppressionExpiresAt: suppressionExpiresAt
                  ? new Date(`${suppressionExpiresAt}T23:59:59.000Z`).toISOString()
                  : undefined,
              }
            : {}),
        }),
      });
      const data = await res.json();
      if (!res.ok) {
        setFeedback(data.error || 'Triage failed.');
        return;
      }
      setFeedback('Finding updated.');
      router.refresh();
      closeDialog();
    } finally {
      setBusy(false);
    }
  }

  async function proposePatch() {
    if (!selected) return;
    setBusy(true);
    setFeedback(null);
    try {
      const res = await fetch(`/api/findings/${selected.id}/triage`, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ action: 'PROPOSE' }),
      });
      const data = await res.json();
      if (!res.ok) {
        setFeedback(data.error || 'Failed to propose patch');
        return;
      }
      setFeedback(data.safetyNotice || 'Candidate patch proposed for human review.');
      router.refresh();
    } finally {
      setBusy(false);
    }
  }

  async function decidePatch(patchId: string, action: 'APPROVE' | 'REJECT') {
    if (!selected) return;
    setBusy(true);
    try {
      const res = await fetch(`/api/findings/${selected.id}/triage`, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ action, patchId }),
      });
      if (res.ok) {
        setFeedback(`Patch ${action.toLowerCase()}d.`);
        router.refresh();
      }
    } finally {
      setBusy(false);
    }
  }

  const filtered = findings.filter((f) => {
    if (severityFilter !== 'ALL' && f.severity !== severityFilter) return false;
    if (
      statusFilter === 'OPEN_GROUP' &&
      f.status !== 'OPEN' &&
      f.status !== 'IN_PROGRESS' &&
      f.status !== 'REOPENED'
    ) {
      return false;
    }
    if (statusFilter === 'IN_PROGRESS' && f.status !== 'IN_PROGRESS') return false;
    if (statusFilter === 'RESOLVED' && f.status !== 'RESOLVED') return false;
    if (statusFilter === 'ACCEPTED' && f.status !== 'ACCEPTED_RISK' && f.status !== 'FALSE_POSITIVE') {
      return false;
    }
    return true;
  });

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center gap-3 rounded-xl border border-slate-800 bg-slate-900/70 p-4">
        <div>
          <label htmlFor="flt-sev" className="mr-2 text-xs font-medium text-slate-300">
            Severity
          </label>
          <select
            id="flt-sev"
            value={severityFilter}
            onChange={(e) => setSeverityFilter(e.target.value)}
            className="min-h-[40px] rounded-lg border border-slate-700 bg-slate-950 px-2.5 text-xs text-white"
          >
            <option value="ALL">All Severities</option>
            <option value="CRITICAL">CRITICAL</option>
            <option value="HIGH">HIGH</option>
            <option value="MEDIUM">MEDIUM</option>
            <option value="LOW">LOW</option>
            <option value="INFO">INFO</option>
          </select>
        </div>

        <div>
          <label htmlFor="flt-status" className="mr-2 text-xs font-medium text-slate-300">
            Status
          </label>
          <select
            id="flt-status"
            value={statusFilter}
            onChange={(e) => setStatusFilter(e.target.value)}
            className="min-h-[40px] rounded-lg border border-slate-700 bg-slate-950 px-2.5 text-xs text-white"
          >
            <option value="OPEN_GROUP">Open, In Progress &amp; Reopened</option>
            <option value="IN_PROGRESS">In Progress Only</option>
            <option value="RESOLVED">Resolved</option>
            <option value="ACCEPTED">Accepted Risk / False Positive</option>
            <option value="ALL">All Statuses</option>
          </select>
        </div>

        <span className="ml-auto text-xs text-slate-400">
          Showing {filtered.length} of {findings.length} normalised finding(s)
        </span>
      </div>

      {filtered.length === 0 ? (
        <div className="rounded-xl border border-slate-800 bg-slate-900/60 p-8 text-center text-sm text-slate-400">
          No findings match the selected filter criteria.
        </div>
      ) : (
        <div className="pg-table-region" tabIndex={0} role="region" aria-label="Security findings table">
          <table className="pg-table pg-table-responsive">
            <thead>
              <tr>
                <th scope="col">Finding</th>
                <th scope="col">Severity &amp; Type</th>
                <th scope="col">Location / Package</th>
                <th scope="col">Lifecycle</th>
                <th scope="col">Assignee / Action</th>
              </tr>
            </thead>
            <tbody>
              {filtered.map((f) => (
                <tr key={f.id}>
                  <th scope="row" className="max-w-md font-medium text-white">
                    <Link href={`/findings/${f.id}`} className="hover:text-sky-300 hover:underline">
                      {f.title}
                    </Link>
                    <div className="mt-1 flex flex-wrap items-center gap-1.5 text-xs font-normal text-slate-400">
                      <span>{f.repositoryName}</span>
                      <span>·</span>
                      <span>{f.scannerName}</span>
                      <DemoBadge isDemo={f.isDemo} />
                      <ProvenanceBadge provenance={f.provenance} />
                    </div>
                  </th>
                  <td data-label="Severity & Type" className="space-y-1 text-xs">
                    <SeverityBadge severity={f.severity} />
                    <div className={f.isSecurityFinding ? 'text-rose-200' : 'text-sky-300'}>
                      {f.isSecurityFinding ? f.category : 'LINT_ANALYSIS (Non-security)'}
                    </div>
                  </td>
                  <td data-label="Location / Package" className="font-mono text-xs text-slate-300">
                    {f.filePath ? (
                      <div>
                        {f.filePath}
                        {f.lineStart ? `:${f.lineStart}` : ''}
                      </div>
                    ) : null}
                    {f.packageName ? (
                      <div className="text-amber-300">
                        {f.packageName}@{f.packageVersion}
                        {f.fixedVersion ? ` → ${f.fixedVersion}` : ''}
                      </div>
                    ) : null}
                  </td>
                  <td data-label="Lifecycle" className="text-xs">
                    <span className="rounded bg-slate-800 px-2 py-0.5 font-semibold text-slate-200">
                      {f.lifecycleState}
                    </span>
                    <div className="mt-1 text-slate-400">Status: {f.status}</div>
                    {f.dueDateIso && (
                      <div
                        className={
                          f.slaHealth === 'OVERDUE'
                            ? 'mt-0.5 font-semibold text-rose-400'
                            : f.slaHealth === 'DUE_SOON'
                              ? 'mt-0.5 text-amber-300'
                              : 'mt-0.5 text-slate-400'
                        }
                      >
                        SLA: {f.dueDateIso.slice(0, 10)} ({f.slaHealth})
                      </div>
                    )}
                  </td>
                  <td data-label="Assignee / Action" className="text-xs">
                    <div className="mb-1.5 text-slate-400">{f.assigneeEmail ?? 'Unassigned'}</div>
                    <div className="flex flex-wrap gap-2">
                      <button
                        type="button"
                        onClick={() => openFinding(f)}
                        className="min-h-[36px] rounded-lg border border-sky-500/40 bg-sky-500/15 px-3 text-xs font-semibold text-sky-200 hover:bg-sky-500/25"
                      >
                        Triage
                      </button>
                      <Link
                        href={`/findings/${f.id}`}
                        className="inline-flex min-h-[36px] items-center rounded-lg border border-slate-700 bg-slate-900 px-3 text-xs font-semibold text-slate-200 hover:bg-slate-800"
                      >
                        Full Detail
                      </Link>
                    </div>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}

      {/* Native accessible modal dialog */}
      <dialog ref={dialogRef} aria-labelledby="finding-dialog-title">
        {selected && (
          <div className="p-6">
            <div className="flex items-start justify-between gap-4 border-b border-slate-800 pb-3">
              <div>
                <h1 id="finding-dialog-title" className="text-lg font-bold text-white">
                  {selected.title}
                </h1>
                <p className="mt-1 text-xs text-slate-400">
                  Fingerprint: <code>{selected.fingerprint}</code> · Rule: <code>{selected.ruleId}</code>
                </p>
              </div>
              <button
                type="button"
                onClick={closeDialog}
                className="min-h-[36px] rounded-lg border border-slate-700 px-3 text-xs text-slate-300 hover:bg-slate-800"
              >
                Close
              </button>
            </div>

            {feedback && (
              <div role="status" className="mt-3 rounded-lg border border-sky-500/40 bg-sky-950/40 p-2.5 text-xs text-sky-200">
                {feedback}
              </div>
            )}

            <div className="mt-4 space-y-4 text-sm">
              <div>
                <h2 className="text-xs font-semibold uppercase tracking-wide text-slate-400">
                  Description (Redacted &amp; Safely Escaped)
                </h2>
                <p className="mt-1 rounded-lg bg-slate-950 p-3 text-xs text-slate-200">
                  {selected.description}
                </p>
              </div>

              <div>
                <h2 className="text-xs font-semibold uppercase tracking-wide text-emerald-400">
                  Remediation Guidance
                </h2>
                <p className="mt-1 rounded-lg border border-emerald-500/20 bg-emerald-950/20 p-3 text-xs text-emerald-100">
                  {selected.remediationGuidance}
                </p>
              </div>

              {canTriage && (
                <form onSubmit={saveTriage} className="space-y-3 border-t border-slate-800 pt-4">
                  <h2 className="text-xs font-semibold uppercase tracking-wide text-slate-300">
                    Triage &amp; Assignment
                  </h2>
                  <div className="grid gap-3 sm:grid-cols-3">
                    <div>
                      <label htmlFor="tri-status" className="block text-xs text-slate-300">
                        Status
                      </label>
                      <select
                        id="tri-status"
                        value={nextStatus}
                        onChange={(e) => setNextStatus(e.target.value)}
                        className="mt-1 min-h-[40px] w-full rounded-lg border border-slate-700 bg-slate-950 px-2 text-xs text-white"
                      >
                        <option value="OPEN">OPEN</option>
                        <option value="IN_PROGRESS">IN_PROGRESS</option>
                        <option value="REOPENED">REOPENED</option>
                        <option value="RESOLVED">RESOLVED</option>
                        <option value="ACCEPTED_RISK" disabled={!canSuppress}>
                          ACCEPTED_RISK {canSuppress ? '' : '(Maintainer/Admin only)'}
                        </option>
                        <option value="FALSE_POSITIVE" disabled={!canSuppress}>
                          FALSE_POSITIVE {canSuppress ? '' : '(Maintainer/Admin only)'}
                        </option>
                      </select>
                    </div>
                    <div>
                      <label htmlFor="tri-assign" className="block text-xs text-slate-300">
                        Assignee
                      </label>
                      <select
                        id="tri-assign"
                        value={assigneeId}
                        onChange={(e) => setAssigneeId(e.target.value)}
                        className="mt-1 min-h-[40px] w-full rounded-lg border border-slate-700 bg-slate-950 px-2 text-xs text-white"
                      >
                        <option value="">Unassigned</option>
                        {members.map((m) => (
                          <option key={m.id} value={m.id}>
                            {m.email} ({m.role})
                          </option>
                        ))}
                      </select>
                    </div>
                    <div>
                      <label htmlFor="tri-due" className="block text-xs text-slate-300">
                        Due Date
                      </label>
                      <input
                        id="tri-due"
                        type="date"
                        value={dueDate}
                        onChange={(e) => setDueDate(e.target.value)}
                        className="mt-1 min-h-[40px] w-full rounded-lg border border-slate-700 bg-slate-950 px-2 text-xs text-white"
                      />
                    </div>
                  </div>
                  {(nextStatus === 'ACCEPTED_RISK' || nextStatus === 'FALSE_POSITIVE') && (
                    <div className="grid gap-3 rounded-lg border border-amber-500/30 bg-amber-950/20 p-3 sm:grid-cols-2">
                      <div>
                        <label htmlFor="tri-sup-reason" className="block text-xs text-amber-200">
                          Suppression Reason (Required, min 10 chars)
                        </label>
                        <input
                          id="tri-sup-reason"
                          required
                          minLength={10}
                          value={suppressionReason}
                          onChange={(e) => setSuppressionReason(e.target.value)}
                          placeholder="Why is this risk accepted or false positive?"
                          className="mt-1 min-h-[38px] w-full rounded border border-slate-700 bg-slate-950 px-2 text-xs text-white"
                        />
                      </div>
                      <div>
                        <label htmlFor="tri-sup-exp" className="block text-xs text-amber-200">
                          Suppression Expiry Date (Required)
                        </label>
                        <input
                          id="tri-sup-exp"
                          type="date"
                          required
                          value={suppressionExpiresAt}
                          onChange={(e) => setSuppressionExpiresAt(e.target.value)}
                          className="mt-1 min-h-[38px] w-full rounded border border-slate-700 bg-slate-950 px-2 text-xs text-white"
                        />
                      </div>
                    </div>
                  )}
                  <div>
                    <label htmlFor="tri-comment" className="block text-xs text-slate-300">
                      Add Comment
                    </label>
                    <textarea
                      id="tri-comment"
                      rows={2}
                      value={comment}
                      onChange={(e) => setComment(e.target.value)}
                      placeholder="Document verification or remediation plan..."
                      className="mt-1 w-full rounded-lg border border-slate-700 bg-slate-950 p-2 text-xs text-white"
                    />
                  </div>
                  <div className="flex flex-wrap gap-2">
                    <button
                      type="submit"
                      disabled={busy}
                      className="min-h-[40px] rounded-lg bg-sky-600 px-4 text-xs font-semibold text-white hover:bg-sky-500"
                    >
                      Save Triage Decision
                    </button>
                    <button
                      type="button"
                      disabled={busy}
                      onClick={proposePatch}
                      className="min-h-[40px] rounded-lg border border-emerald-500/40 bg-emerald-500/15 px-4 text-xs font-semibold text-emerald-200 hover:bg-emerald-500/25"
                    >
                      Generate Reviewable Patch Diff
                    </button>
                  </div>
                </form>
              )}

              {selected.patches.length > 0 && (
                <div className="space-y-2 border-t border-slate-800 pt-3">
                  <h2 className="text-xs font-semibold uppercase tracking-wide text-slate-300">
                    Candidate Remediation Patches (Human Review Required)
                  </h2>
                  {selected.patches.map((p) => (
                    <div key={p.id} className="rounded-lg border border-slate-800 bg-slate-950 p-3 text-xs">
                      <div className="flex items-center justify-between">
                        <span className="font-mono text-sky-300">{p.branchName}</span>
                        <span className="font-semibold text-amber-300">{p.approvalStatus}</span>
                      </div>
                      <pre className="mt-2 overflow-x-auto rounded bg-slate-900 p-2 text-[11px] text-slate-200">
                        {p.diffText}
                      </pre>
                      {canApprovePatch && p.approvalStatus === 'PENDING_REVIEW' && (
                        <div className="mt-2 flex gap-2">
                          <button
                            type="button"
                            onClick={() => decidePatch(p.id, 'APPROVE')}
                            className="rounded bg-emerald-600 px-3 py-1 text-xs font-semibold text-white"
                          >
                            Approve Diff
                          </button>
                          <button
                            type="button"
                            onClick={() => decidePatch(p.id, 'REJECT')}
                            className="rounded bg-rose-600 px-3 py-1 text-xs font-semibold text-white"
                          >
                            Reject
                          </button>
                        </div>
                      )}
                    </div>
                  ))}
                </div>
              )}

              {selected.comments.length > 0 && (
                <div className="space-y-2 border-t border-slate-800 pt-3">
                  <h2 className="text-xs font-semibold uppercase tracking-wide text-slate-300">
                    Audit Comments
                  </h2>
                  {selected.comments.map((c) => (
                    <div key={c.id} className="rounded bg-slate-950 p-2 text-xs">
                      <span className="font-semibold text-slate-300">{c.authorEmail}</span>:{' '}
                      <span className="text-slate-200">{c.body}</span>
                    </div>
                  ))}
                </div>
              )}
            </div>
          </div>
        )}
      </dialog>
    </div>
  );
}
