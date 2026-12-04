import React from 'react';

export function DemoBadge({ isDemo }: { isDemo?: boolean }) {
  if (!isDemo) return null;
  return (
    <span className="inline-flex items-center gap-1 rounded-md border border-amber-500/40 bg-amber-500/15 px-2 py-0.5 text-xs font-semibold text-amber-300">
      DEMO
    </span>
  );
}

export function ProvenanceBadge({ provenance }: { provenance: string }) {
  if (provenance === 'VERIFIED_CI') {
    return (
      <span className="inline-flex items-center rounded-md border border-emerald-500/40 bg-emerald-500/15 px-2 py-0.5 text-xs font-semibold text-emerald-300">
        VERIFIED_CI
      </span>
    );
  }
  if (provenance === 'LOCAL_ISOLATED') {
    return (
      <span className="inline-flex items-center rounded-md border border-sky-500/40 bg-sky-500/15 px-2 py-0.5 text-xs font-semibold text-sky-300">
        LOCAL_ISOLATED
      </span>
    );
  }
  return (
    <span className="inline-flex items-center rounded-md border border-amber-500/40 bg-amber-500/15 px-2 py-0.5 text-xs font-semibold text-amber-300">
      DEMO_IMPORT (Unverified)
    </span>
  );
}

export function SeverityBadge({ severity }: { severity: string }) {
  const styles: Record<string, string> = {
    CRITICAL: 'border-rose-500/50 bg-rose-500/20 text-rose-200',
    HIGH: 'border-orange-500/50 bg-orange-500/20 text-orange-200',
    MEDIUM: 'border-amber-500/50 bg-amber-500/20 text-amber-200',
    LOW: 'border-sky-500/50 bg-sky-500/20 text-sky-200',
    INFO: 'border-slate-500/50 bg-slate-500/20 text-slate-300',
  };
  return (
    <span
      className={`inline-flex items-center rounded-md border px-2 py-0.5 text-xs font-semibold ${styles[severity] ?? styles.INFO}`}
    >
      {severity}
    </span>
  );
}

export function PolicyOutcomeBadge({ outcome }: { outcome: string }) {
  const styles: Record<string, string> = {
    PASS: 'border-emerald-500/50 bg-emerald-500/20 text-emerald-200',
    FAIL: 'border-rose-500/50 bg-rose-500/20 text-rose-200',
    ERROR: 'border-purple-500/50 bg-purple-500/25 text-purple-200',
    INCOMPLETE: 'border-amber-500/50 bg-amber-500/20 text-amber-200',
    NOT_APPLICABLE: 'border-slate-500/50 bg-slate-500/20 text-slate-300',
    NOT_SCANNED: 'border-slate-600 bg-slate-800/80 text-slate-300',
    UNKNOWN: 'border-slate-600 bg-slate-800/80 text-slate-300',
  };
  const labels: Record<string, string> = {
    PASS: 'PASS',
    FAIL: 'FAIL',
    ERROR: 'ERROR',
    INCOMPLETE: 'INCOMPLETE',
    NOT_APPLICABLE: 'NOT_APPLICABLE',
    NOT_SCANNED: 'Not scanned',
    UNKNOWN: 'Unknown',
  };
  return (
    <span
      className={`inline-flex items-center rounded-md border px-2 py-0.5 text-xs font-semibold ${styles[outcome] ?? styles.UNKNOWN}`}
    >
      {labels[outcome] ?? outcome}
    </span>
  );
}
