'use client';

import { useRouter } from 'next/navigation';
import { useState } from 'react';

interface RepoOption {
  id: string;
  fullName: string;
}

const SAMPLE_TRIVY = JSON.stringify(
  {
    SchemaVersion: 2,
    Results: [
      {
        Target: 'package-lock.json',
        Type: 'npm',
        Vulnerabilities: [
          {
            VulnerabilityID: 'CVE-2025-DEMO-100',
            PkgName: 'express',
            InstalledVersion: '4.18.2',
            FixedVersion: '4.21.1',
            Severity: 'HIGH',
            Title: 'Demo sample vulnerability import',
          },
        ],
      },
    ],
  },
  null,
  2,
);

export function DemoImportForm({
  repositories,
  canImport,
}: {
  repositories: RepoOption[];
  canImport: boolean;
}) {
  const router = useRouter();
  const [repositoryId, setRepositoryId] = useState(repositories[0]?.id ?? '');
  const [format, setFormat] = useState('TRIVY_JSON');
  const [commitSha, setCommitSha] = useState('deadbeef1234');
  const [branch, setBranch] = useState('demo-import');
  const [reportJson, setReportJson] = useState(SAMPLE_TRIVY);
  const [error, setError] = useState<string | null>(null);
  const [result, setResult] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  if (!canImport || repositories.length === 0) return null;

  async function handleSubmit(e: React.FormEvent) {
    e.preventDefault();
    setError(null);
    setResult(null);
    setBusy(true);
    try {
      const res = await fetch('/api/scans/import-demo', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({
          repositoryId,
          format,
          commitSha,
          branch,
          reportJson,
        }),
      });
      const data = await res.json();
      if (!res.ok) {
        setError(data.error || 'Import failed.');
        return;
      }
      setResult(`Queued Demo Scan (${data.scanRunId}). Run the worker process to normalize findings.`);
      router.refresh();
    } finally {
      setBusy(false);
    }
  }

  return (
    <form
      onSubmit={handleSubmit}
      className="space-y-4 rounded-xl border border-amber-500/40 bg-amber-950/15 p-5"
    >
      <div className="flex flex-wrap items-center justify-between gap-2">
        <h2 className="text-base font-semibold text-amber-200">
          Import Demonstration Report (Unverified — DEMO_IMPORT)
        </h2>
        <span className="rounded bg-amber-500/20 px-2 py-0.5 text-xs font-semibold text-amber-300">
          Cannot satisfy production checks
        </span>
      </div>

      {error && (
        <div role="alert" className="rounded-lg border border-rose-500/40 bg-rose-950/40 p-2.5 text-xs text-rose-200">
          {error}
        </div>
      )}
      {result && (
        <div role="status" className="rounded-lg border border-emerald-500/40 bg-emerald-950/40 p-2.5 text-xs text-emerald-200">
          {result}
        </div>
      )}

      <div className="grid gap-3 sm:grid-cols-4">
        <div>
          <label htmlFor="imp-repo" className="block text-xs font-medium text-slate-200">
            Repository
          </label>
          <select
            id="imp-repo"
            value={repositoryId}
            onChange={(e) => setRepositoryId(e.target.value)}
            className="mt-1 min-h-[44px] w-full rounded-lg border border-slate-700 bg-slate-950 px-2.5 text-xs text-white"
          >
            {repositories.map((r) => (
              <option key={r.id} value={r.id}>
                {r.fullName}
              </option>
            ))}
          </select>
        </div>

        <div>
          <label htmlFor="imp-fmt" className="block text-xs font-medium text-slate-200">
            Report Format
          </label>
          <select
            id="imp-fmt"
            value={format}
            onChange={(e) => setFormat(e.target.value)}
            className="mt-1 min-h-[44px] w-full rounded-lg border border-slate-700 bg-slate-950 px-2.5 text-xs text-white"
          >
            <option value="TRIVY_JSON">Trivy JSON</option>
            <option value="GITLEAKS_JSON">Gitleaks JSON</option>
            <option value="SARIF">SARIF 2.1.0 (Semgrep / Trivy)</option>
            <option value="CYCLONEDX_JSON">CycloneDX SBOM JSON</option>
            <option value="DART_ANALYZE_JSON">dart analyze --format=json</option>
            <option value="DART_PUB_OUTDATED_JSON">dart pub outdated --json</option>
          </select>
        </div>

        <div>
          <label htmlFor="imp-sha" className="block text-xs font-medium text-slate-200">
            Commit Ref (Demo)
          </label>
          <input
            id="imp-sha"
            type="text"
            value={commitSha}
            onChange={(e) => setCommitSha(e.target.value)}
            className="mt-1 min-h-[44px] w-full rounded-lg border border-slate-700 bg-slate-950 px-2.5 text-xs text-white"
          />
        </div>

        <div>
          <label htmlFor="imp-branch" className="block text-xs font-medium text-slate-200">
            Branch
          </label>
          <input
            id="imp-branch"
            type="text"
            value={branch}
            onChange={(e) => setBranch(e.target.value)}
            className="mt-1 min-h-[44px] w-full rounded-lg border border-slate-700 bg-slate-950 px-2.5 text-xs text-white"
          />
        </div>
      </div>

      <div>
        <label htmlFor="imp-json" className="block text-xs font-medium text-slate-200">
          Scanner JSON / SARIF Payload (Size &amp; depth validated before queuing)
        </label>
        <textarea
          id="imp-json"
          rows={6}
          value={reportJson}
          onChange={(e) => setReportJson(e.target.value)}
          className="mt-1 w-full rounded-lg border border-slate-700 bg-slate-950 p-3 font-mono text-xs text-slate-200"
        />
      </div>

      <button
        type="submit"
        disabled={busy}
        className="min-h-[44px] rounded-lg bg-amber-600 px-4 text-sm font-semibold text-white hover:bg-amber-500 disabled:opacity-50"
      >
        {busy ? 'Queuing...' : 'Queue Demo Report Import'}
      </button>
    </form>
  );
}
