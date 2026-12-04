'use client';

import { useRouter } from 'next/navigation';
import { useState } from 'react';

export function SettingsClient({
  initialRequireAdminMfa,
  initialRetentionDays,
  initialMaxDailyScans,
  members,
  integrations,
  canManageMembers,
  canManageRetention,
  canManageIntegrations,
  mfaMissing,
}: {
  initialRequireAdminMfa: boolean;
  initialRetentionDays: number;
  initialMaxDailyScans: number;
  members: Array<{
    id: string;
    email: string;
    name: string;
    role: string;
    twoFactorEnabled: boolean;
  }>;
  integrations: Array<{
    id: string;
    name: string;
    type: string;
    secretKeyVersion: string | null;
    updatedAtIso: string;
  }>;
  canManageMembers: boolean;
  canManageRetention: boolean;
  canManageIntegrations: boolean;
  mfaMissing: boolean;
}) {
  const router = useRouter();
  const [requireAdminMfa, setRequireAdminMfa] = useState(initialRequireAdminMfa);
  const [retentionDays, setRetentionDays] = useState(String(initialRetentionDays));
  const [maxDailyScans, setMaxDailyScans] = useState(String(initialMaxDailyScans));

  const [inviteEmail, setInviteEmail] = useState('');
  const [inviteRole, setInviteRole] = useState('VIEWER');
  const [newSecrets, setNewSecrets] = useState<Record<string, string>>({});

  const [error, setError] = useState<string | null>(null);
  const [msg, setMsg] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  async function postSetting(payload: Record<string, unknown>, successText: string) {
    setError(null);
    setMsg(null);
    setBusy(true);
    try {
      const res = await fetch('/api/settings', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify(payload),
      });
      const data = await res.json();
      if (!res.ok) {
        setError(data.error || 'Operation failed.');
        return false;
      }
      setMsg(successText);
      router.refresh();
      return true;
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="space-y-8">
      {mfaMissing && (
        <div role="alert" className="rounded-xl border border-amber-500/40 bg-amber-950/35 p-4 text-xs text-amber-100">
          <strong className="text-amber-300">Administrator MFA Required:</strong> Your organisation enforces
          TOTP MFA for Org Admins. Enroll on the{' '}
          <a href="/auth" className="underline">Account &amp; MFA page</a> before saving member,
          retention, or secret changes.
        </div>
      )}

      {error && (
        <div role="alert" className="rounded-lg border border-rose-500/40 bg-rose-950/40 p-3 text-xs text-rose-200">
          {error}
        </div>
      )}
      {msg && (
        <div role="status" className="rounded-lg border border-emerald-500/40 bg-emerald-950/40 p-3 text-xs text-emerald-200">
          {msg}
        </div>
      )}

      {/* Members & Roles + MFA Status */}
      <section className="space-y-4 rounded-xl border border-slate-800 bg-slate-900/75 p-5">
        <h2 className="text-base font-semibold text-white">Members, Roles &amp; MFA Status</h2>

        {canManageMembers && (
          <form
            onSubmit={(e) => {
              e.preventDefault();
              void postSetting(
                { action: 'UPSERT_MEMBER', email: inviteEmail, role: inviteRole },
                `Updated membership for ${inviteEmail}.`,
              ).then((ok) => {
                if (ok) setInviteEmail('');
              });
            }}
            className="flex flex-wrap items-end gap-3 rounded-lg border border-slate-800 bg-slate-950/60 p-4"
          >
            <div>
              <label htmlFor="mem-email" className="block text-xs text-slate-300">
                User Email (must be signed up)
              </label>
              <input
                id="mem-email"
                type="email"
                required
                value={inviteEmail}
                onChange={(e) => setInviteEmail(e.target.value)}
                placeholder="developer@busyaavaga.local"
                className="mt-1 min-h-[40px] w-64 rounded border border-slate-700 bg-slate-900 px-3 text-xs text-white"
              />
            </div>
            <div>
              <label htmlFor="mem-role" className="block text-xs text-slate-300">
                Role
              </label>
              <select
                id="mem-role"
                value={inviteRole}
                onChange={(e) => setInviteRole(e.target.value)}
                className="mt-1 min-h-[40px] rounded border border-slate-700 bg-slate-900 px-2.5 text-xs text-white"
              >
                <option value="VIEWER">VIEWER</option>
                <option value="ANALYST">ANALYST</option>
                <option value="MAINTAINER">MAINTAINER</option>
                <option value="ORG_ADMIN">ORG_ADMIN</option>
              </select>
            </div>
            <button
              type="submit"
              disabled={busy}
              className="min-h-[40px] rounded-lg bg-sky-600 px-4 text-xs font-semibold text-white hover:bg-sky-500 disabled:opacity-50"
            >
              Add / Update Member
            </button>
          </form>
        )}

        <div className="pg-table-region" tabIndex={0} role="region" aria-label="Organisation members">
          <table className="pg-table pg-table-responsive">
            <thead>
              <tr>
                <th scope="col">Member</th>
                <th scope="col">Role</th>
                <th scope="col">TOTP MFA</th>
                {canManageMembers && <th scope="col">Actions</th>}
              </tr>
            </thead>
            <tbody>
              {members.map((m) => (
                <tr key={m.id}>
                  <th scope="row" className="font-medium text-white">
                    <div>{m.name}</div>
                    <div className="text-xs font-normal text-slate-400">{m.email}</div>
                  </th>
                  <td data-label="Role" className="text-xs font-semibold text-sky-300">
                    {m.role}
                  </td>
                  <td data-label="TOTP MFA" className="text-xs">
                    {m.twoFactorEnabled ? (
                      <span className="rounded border border-emerald-500/40 bg-emerald-500/15 px-2 py-0.5 text-emerald-200">
                        Enabled
                      </span>
                    ) : (
                      <span className="rounded border border-amber-500/40 bg-amber-500/15 px-2 py-0.5 text-amber-200">
                        Not Enrolled
                      </span>
                    )}
                  </td>
                  {canManageMembers && (
                    <td data-label="Actions" className="text-xs">
                      <button
                        type="button"
                        disabled={busy}
                        onClick={() =>
                          void postSetting(
                            { action: 'REMOVE_MEMBER', memberId: m.id },
                            `Removed ${m.email}.`,
                          )
                        }
                        className="rounded border border-rose-500/40 bg-rose-500/10 px-2.5 py-1 text-rose-200 hover:bg-rose-500/20"
                      >
                        Remove
                      </button>
                    </td>
                  )}
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </section>

      {/* Retention, Quotas & MFA Enforcement Policy */}
      <section className="rounded-xl border border-slate-800 bg-slate-900/75 p-5">
        <h2 className="text-base font-semibold text-white">Data Retention, Quotas &amp; Admin MFA</h2>
        <form
          onSubmit={(e) => {
            e.preventDefault();
            void postSetting(
              {
                action: 'UPDATE_ORG_SETTINGS',
                requireAdminMfa,
                retentionDays: Number(retentionDays),
                maxDailyScans: Number(maxDailyScans),
              },
              'Organisation retention and MFA settings saved.',
            );
          }}
          className="mt-4 space-y-4"
        >
          <div className="grid gap-4 sm:grid-cols-2">
            <div>
              <label htmlFor="ret-days" className="block text-xs text-slate-300">
                Scan Data Retention (Days)
              </label>
              <input
                id="ret-days"
                type="number"
                min={7}
                max={3650}
                disabled={!canManageRetention}
                value={retentionDays}
                onChange={(e) => setRetentionDays(e.target.value)}
                className="mt-1 min-h-[42px] w-full rounded border border-slate-700 bg-slate-950 px-3 text-sm text-white disabled:opacity-60"
              />
            </div>
            <div>
              <label htmlFor="max-scans" className="block text-xs text-slate-300">
                Daily Scan Quota (Backpressure Limit)
              </label>
              <input
                id="max-scans"
                type="number"
                min={1}
                max={10000}
                disabled={!canManageRetention}
                value={maxDailyScans}
                onChange={(e) => setMaxDailyScans(e.target.value)}
                className="mt-1 min-h-[42px] w-full rounded border border-slate-700 bg-slate-950 px-3 text-sm text-white disabled:opacity-60"
              />
            </div>
          </div>

          <label className="inline-flex items-center gap-2 text-xs text-slate-200">
            <input
              type="checkbox"
              disabled={!canManageRetention}
              checked={requireAdminMfa}
              onChange={(e) => setRequireAdminMfa(e.target.checked)}
            />
            Require TOTP MFA for Organisation Admins before privileged operations
          </label>

          {canManageRetention && (
            <div>
              <button
                type="submit"
                disabled={busy}
                className="min-h-[44px] rounded-lg bg-sky-600 px-4 text-sm font-semibold text-white hover:bg-sky-500 disabled:opacity-50"
              >
                Save Governance Settings
              </button>
            </div>
          )}
        </form>
      </section>

      {/* Integration Secret Rotation */}
      <section className="space-y-3 rounded-xl border border-slate-800 bg-slate-900/75 p-5">
        <h2 className="text-base font-semibold text-white">Integration Secret Rotation</h2>
        <p className="text-xs text-slate-400">
          Re-encrypt existing integration secrets with the active master key version or supply a new
          rotated API token/webhook secret.
        </p>

        {integrations.length === 0 ? (
          <p className="text-xs text-slate-400">No integrations configured yet.</p>
        ) : (
          <div className="space-y-3">
            {integrations.map((cfg) => (
              <div
                key={cfg.id}
                className="flex flex-wrap items-center justify-between gap-3 rounded-lg border border-slate-800 bg-slate-950/70 p-3 text-xs"
              >
                <div>
                  <div className="font-semibold text-white">
                    {cfg.name} ({cfg.type})
                  </div>
                  <div className="text-slate-400">
                    Key version: <code>{cfg.secretKeyVersion ?? 'None'}</code> · Updated:{' '}
                    {cfg.updatedAtIso.slice(0, 16).replace('T', ' ')} UTC
                  </div>
                </div>
                {canManageIntegrations && (
                  <div className="flex flex-wrap items-center gap-2">
                    <input
                      type="password"
                      placeholder="Optional new secret value"
                      value={newSecrets[cfg.id] ?? ''}
                      onChange={(e) =>
                        setNewSecrets((prev) => ({ ...prev, [cfg.id]: e.target.value }))
                      }
                      className="min-h-[36px] rounded border border-slate-700 bg-slate-900 px-2.5 text-xs text-white"
                    />
                    <button
                      type="button"
                      disabled={busy}
                      onClick={() =>
                        void postSetting(
                          {
                            action: 'ROTATE_INTEGRATION_SECRET',
                            integrationId: cfg.id,
                            newSecret: newSecrets[cfg.id]?.trim() || undefined,
                          },
                          `Rotated encrypted secret for ${cfg.name}.`,
                        )
                      }
                      className="min-h-[36px] rounded bg-amber-600 px-3 font-semibold text-white hover:bg-amber-500"
                    >
                      Rotate / Re-encrypt
                    </button>
                  </div>
                )}
              </div>
            ))}
          </div>
        )}
      </section>
    </div>
  );
}
