'use client';

import { useRouter } from 'next/navigation';
import { useState } from 'react';

export function OpsActionsClient({
  failedJobs,
  canManageOps,
}: {
  failedJobs: Array<{ id: string; type: string; status: string; lastError: string | null; attempts: number }>;
  canManageOps: boolean;
}) {
  const router = useRouter();
  const [retentionResult, setRetentionResult] = useState<string | null>(null);

  async function retryJob(jobId: string) {
    await fetch('/api/ops/jobs', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ action: 'RETRY_JOB', jobId }),
    });
    router.refresh();
  }

  async function checkRetention() {
    const res = await fetch('/api/ops/jobs', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ action: 'RUN_RETENTION_PREVIEW' }),
    });
    const data = await res.json();
    if (res.ok) {
      setRetentionResult(
        `Retention window: ${data.retentionDays} days (cutoff ${data.cutoffIso}). Eligible scan runs: ${data.eligibleScanRunsForPurge}.`,
      );
    } else {
      setRetentionResult(data.error || 'Unable to inspect retention');
    }
  }

  return (
    <div className="space-y-4">
      {canManageOps && (
        <div className="flex flex-wrap items-center gap-3">
          <button
            type="button"
            onClick={checkRetention}
            className="min-h-[40px] rounded-lg border border-slate-700 bg-slate-900 px-3 text-xs font-semibold text-slate-200 hover:bg-slate-800"
          >
            Preview Retention Sweep
          </button>
          {retentionResult && <span className="text-xs text-sky-300">{retentionResult}</span>}
        </div>
      )}

      {failedJobs.length > 0 && (
        <div className="space-y-2">
          <h3 className="text-sm font-semibold text-rose-300">Failed / Dead-Letter Jobs</h3>
          {failedJobs.map((j) => (
            <div key={j.id} className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-rose-500/30 bg-rose-950/20 p-3 text-xs">
              <div>
                <strong>{j.type}</strong> · {j.status} (attempts: {j.attempts})
                {j.lastError && <div className="text-rose-200/80">{j.lastError}</div>}
              </div>
              {canManageOps && (
                <button
                  type="button"
                  onClick={() => retryJob(j.id)}
                  className="rounded bg-sky-600 px-3 py-1.5 font-semibold text-white"
                >
                  Retry Job
                </button>
              )}
            </div>
          ))}
        </div>
      )}
    </div>
  );
}
