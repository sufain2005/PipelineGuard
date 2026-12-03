'use client';

import { useState } from 'react';

export function AuditExportClient({ canExport }: { canExport: boolean }) {
  const [status, setStatus] = useState<string | null>(null);

  if (!canExport) return null;

  async function handleExport() {
    setStatus('Exporting...');
    const res = await fetch('/api/ops/jobs', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ action: 'EXPORT_AUDIT_JSON' }),
    });
    const data = await res.json();
    if (!res.ok) {
      setStatus(data.error || 'Export failed');
      return;
    }
    const blob = new Blob([JSON.stringify(data, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `pipelineguard-audit-${new Date().toISOString().slice(0, 10)}.json`;
    a.click();
    URL.revokeObjectURL(url);
    setStatus(`Exported ${data.count} audit record(s).`);
  }

  return (
    <div className="flex items-center gap-3">
      <button
        type="button"
        onClick={handleExport}
        className="min-h-[40px] rounded-lg border border-sky-500/40 bg-sky-500/15 px-3.5 text-xs font-semibold text-sky-200 hover:bg-sky-500/25"
      >
        Export Audit Log (JSON)
      </button>
      {status && <span className="text-xs text-slate-300">{status}</span>}
    </div>
  );
}
