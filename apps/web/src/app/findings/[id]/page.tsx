import Link from 'next/link';
import { prisma } from '@pipelineguard/db';
import { getSlaHealthStatus } from '@pipelineguard/security';
import { AppShell } from '@/components/AppShell';
import { DemoBadge, ProvenanceBadge, SeverityBadge } from '@/components/StatusBadges';
import { getPageContext } from '@/lib/page-context';

export const dynamic = 'force-dynamic';

function safeExternalHref(raw: string): string | null {
  try {
    const u = new URL(raw);
    if (u.protocol === 'https:' || u.protocol === 'http:') return u.toString();
    return null;
  } catch {
    return null;
  }
}

export default async function FindingDetailPage({
  params,
}: {
  params: Promise<{ id: string }>;
}) {
  const ctx = await getPageContext();
  if (ctx.status !== 'OK' || !ctx.organisation) {
    return (
      <AppShell ctx={ctx} title="Finding Detail">
        <div />
      </AppShell>
    );
  }

  const { id } = await params;
  const finding = await prisma.finding.findFirst({
    where: { id, organisationId: ctx.organisation.id },
    include: {
      repository: true,
      project: true,
      assignee: { select: { email: true, name: true } },
      occurrences: {
        include: {
          scanRun: { select: { id: true, branch: true, commitSha: true, provenance: true } },
          scannerExecution: { select: { scannerName: true, scannerVersion: true } },
        },
        orderBy: { detectedAt: 'desc' },
        take: 50,
      },
      comments: {
        include: { author: { select: { email: true } } },
        orderBy: { createdAt: 'desc' },
      },
      exceptions: {
        orderBy: { createdAt: 'desc' },
      },
      patches: {
        orderBy: { createdAt: 'desc' },
      },
    },
  });

  if (!finding) {
    return (
      <AppShell ctx={ctx} title="Finding Not Found">
        <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-6 text-sm text-slate-300">
          Finding not found in your active organisation.{' '}
          <Link href="/findings" className="text-sky-400 underline">
            Return to Findings
          </Link>
        </div>
      </AppShell>
    );
  }

  const references = Array.isArray(finding.referencesJson)
    ? finding.referencesJson.filter((r): r is string => typeof r === 'string')
    : [];

  return (
    <AppShell
      ctx={ctx}
      title={finding.title}
      subtitle={`${finding.repository.fullName} · Rule ${finding.ruleId}`}
    >
      <div className="space-y-8">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <Link href="/findings" className="text-xs font-medium text-sky-400 hover:underline">
            ← Back to Findings
          </Link>
          <div className="flex flex-wrap items-center gap-2">
            <DemoBadge isDemo={finding.isDemo} />
            <ProvenanceBadge provenance={finding.provenance} />
            <SeverityBadge severity={finding.severity} />
            <span className="rounded-md border border-slate-700 bg-slate-900 px-2 py-0.5 text-xs font-semibold text-slate-200">
              {finding.status} ({finding.lifecycleState})
            </span>
          </div>
        </div>

        {/* Timestamps & Metadata */}
        <section className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
          <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-4 text-xs">
            <p className="text-slate-400">Scanner &amp; Classification</p>
            <p className="mt-1 font-semibold text-white">{finding.scannerName}</p>
            <p className="mt-1 text-slate-400">
              {finding.isSecurityFinding ? finding.category : 'LINT_ANALYSIS (Non-security)'}
            </p>
          </div>
          <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-4 text-xs">
            <p className="text-slate-400">First Seen</p>
            <p className="mt-1 font-mono text-slate-200">{finding.firstSeenAt.toISOString()}</p>
            <p className="mt-1 text-slate-400">Fingerprint: <code>{finding.fingerprint}</code></p>
          </div>
          <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-4 text-xs">
            <p className="text-slate-400">Last Seen</p>
            <p className="mt-1 font-mono text-slate-200">{finding.lastSeenAt.toISOString()}</p>
            <p className="mt-1 text-slate-400">
              Owner: {finding.assignee?.email ?? 'Unassigned'}
            </p>
          </div>
          <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-4 text-xs">
            <p className="text-slate-400">Fixed On &amp; SLA Due Date</p>
            <p className="mt-1 font-mono text-emerald-300">
              {finding.resolvedAt ? finding.resolvedAt.toISOString() : 'Not fixed yet'}
            </p>
            {finding.dueDate && (
              <p
                className={
                  getSlaHealthStatus(finding.dueDate, finding.status) === 'OVERDUE'
                    ? 'mt-1 font-semibold text-rose-400'
                    : 'mt-1 text-amber-300'
                }
              >
                SLA Due: {finding.dueDate.toISOString().slice(0, 10)} ({getSlaHealthStatus(finding.dueDate, finding.status)})
              </p>
            )}
            {finding.suppressionReason && (
              <p className="mt-1 text-sky-300">
                Suppressed until {finding.suppressionExpiresAt?.toISOString().slice(0, 10) ?? 'N/A'}:{' '}
                {finding.suppressionReason}
              </p>
            )}
          </div>
        </section>

        {/* Plain-English Explanation & Remediation */}
        <div className="grid gap-6 lg:grid-cols-2">
          <section className="rounded-xl border border-slate-800 bg-slate-900/75 p-5">
            <h2 className="text-sm font-semibold uppercase tracking-wide text-slate-300">
              Plain-English Explanation
            </h2>
            <p className="mt-3 whitespace-pre-wrap text-sm text-slate-200">{finding.description}</p>
            {finding.filePath && (
              <div className="mt-4 rounded bg-slate-950 p-3 font-mono text-xs text-slate-300">
                Location: {finding.filePath}
                {finding.lineStart ? `:${finding.lineStart}` : ''}
              </div>
            )}
            {finding.packageName && (
              <div className="mt-2 rounded bg-slate-950 p-3 font-mono text-xs text-amber-300">
                Package: {finding.packageName}@{finding.packageVersion}
                {finding.fixedVersion ? ` (fixed in ${finding.fixedVersion})` : ''}
              </div>
            )}
          </section>

          <section className="rounded-xl border border-emerald-500/25 bg-emerald-950/15 p-5">
            <h2 className="text-sm font-semibold uppercase tracking-wide text-emerald-300">
              Remediation Guidance &amp; References
            </h2>
            <p className="mt-3 whitespace-pre-wrap text-sm text-emerald-100">
              {finding.remediationGuidance}
            </p>
            {references.length > 0 && (
              <ul className="mt-4 space-y-1 text-xs">
                {references.map((ref) => {
                  const safeUrl = safeExternalHref(ref);
                  return (
                    <li key={ref}>
                      {safeUrl ? (
                        <a
                          href={safeUrl}
                          target="_blank"
                          rel="noreferrer noopener"
                          className="text-sky-400 underline break-all"
                        >
                          {safeUrl}
                        </a>
                      ) : (
                        <span className="text-slate-400">{ref}</span>
                      )}
                    </li>
                  );
                })}
              </ul>
            )}
          </section>
        </div>

        {/* Full Occurrence History & Redacted Secret Evidence */}
        <section>
          <h2 className="mb-3 text-lg font-semibold text-white">
            Occurrence History ({finding.occurrences.length})
          </h2>
          {finding.occurrences.length === 0 ? (
            <div className="rounded-xl border border-slate-800 bg-slate-900/60 p-6 text-sm text-slate-400">
              No occurrence snapshots recorded.
            </div>
          ) : (
            <div className="pg-table-region" tabIndex={0} role="region" aria-label="Occurrence history">
              <table className="pg-table pg-table-responsive">
                <thead>
                  <tr>
                    <th scope="col">Scan Run</th>
                    <th scope="col">Commit / Branch</th>
                    <th scope="col">File &amp; Line (Safe Text)</th>
                    <th scope="col">Redacted Evidence</th>
                    <th scope="col">Detected At</th>
                  </tr>
                </thead>
                <tbody>
                  {finding.occurrences.map((occ) => (
                    <tr key={occ.id}>
                      <th scope="row" className="text-xs">
                        <Link href={`/scans/${occ.scanRun.id}`} className="font-semibold text-sky-300 hover:underline">
                          {occ.scannerExecution.scannerName} v{occ.scannerExecution.scannerVersion}
                        </Link>
                      </th>
                      <td data-label="Commit / Branch" className="text-xs text-slate-300">
                        <div>{occ.scanRun.branch}{occ.pullRequestNumber ? ` · PR #${occ.pullRequestNumber}` : ''}</div>
                        <code className="text-slate-400">{occ.commitSha.slice(0, 12)}</code>
                      </td>
                      <td data-label="File & Line" className="font-mono text-xs text-slate-200">
                        {occ.filePath ?? occ.packageName ?? 'N/A'}
                        {occ.lineStart ? `:${occ.lineStart}` : ''}
                      </td>
                      <td data-label="Redacted Evidence" className="max-w-xs">
                        <pre className="overflow-x-auto rounded bg-slate-950 p-2 font-mono text-[11px] text-amber-200">
                          {JSON.stringify(occ.rawEvidenceRedactedJson, null, 2)}
                        </pre>
                      </td>
                      <td data-label="Detected At" className="font-mono text-xs text-slate-400">
                        {occ.detectedAt.toISOString()}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </section>

        {/* Comments & Candidate Patches */}
        {(finding.comments.length > 0 || finding.patches.length > 0) && (
          <div className="grid gap-6 lg:grid-cols-2">
            <section className="rounded-xl border border-slate-800 bg-slate-900/70 p-5">
              <h2 className="text-sm font-semibold text-white">Triage Comments</h2>
              <div className="mt-3 space-y-2 text-xs">
                {finding.comments.map((c) => (
                  <div key={c.id} className="rounded bg-slate-950 p-3">
                    <span className="font-semibold text-sky-300">{c.author.email}</span>:{' '}
                    <span className="text-slate-200">{c.body}</span>
                  </div>
                ))}
              </div>
            </section>
            <section className="rounded-xl border border-slate-800 bg-slate-900/70 p-5">
              <h2 className="text-sm font-semibold text-white">Candidate Patch Diffs</h2>
              <div className="mt-3 space-y-2 text-xs">
                {finding.patches.map((p) => (
                  <div key={p.id} className="rounded bg-slate-950 p-3">
                    <div className="font-mono text-sky-300">
                      {p.branchName} · {p.approvalStatus}
                    </div>
                    <pre className="mt-2 overflow-x-auto text-[11px] text-slate-200">{p.diffText}</pre>
                  </div>
                ))}
              </div>
            </section>
          </div>
        )}
      </div>
    </AppShell>
  );
}
