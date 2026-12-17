import { useCallback, useEffect, useMemo, useState } from 'react';
import {
  CheckCircle2,
  Download,
  KeyRound,
  Loader2,
  Lock,
  LogOut,
  RefreshCw,
  Search,
  Trash2,
  Users,
} from 'lucide-react';
import type { AdminAuthStatus, RegisteredUserRecord } from '../types/security';

interface AdminUsersPanelProps {
  onTotalUsersChange: (count: number) => void;
  onClose: () => void;
}

export function AdminUsersPanel({ onTotalUsersChange, onClose }: AdminUsersPanelProps) {
  const [authStatus, setAuthStatus] = useState<AdminAuthStatus | null>(null);
  const [token, setToken] = useState<string | null>(null);
  const [passcode, setPasscode] = useState('');
  const [confirmPasscode, setConfirmPasscode] = useState('');
  const [authError, setAuthError] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);

  const [users, setUsers] = useState<RegisteredUserRecord[]>([]);
  const [search, setSearch] = useState('');

  const loadStatus = useCallback(async () => {
    try {
      const res = await fetch('/api/admin/status');
      if (res.ok) {
        const data = (await res.json()) as AdminAuthStatus;
        setAuthStatus(data);
      }
    } catch {
      setAuthError('Unable to reach admin status endpoint.');
    }
  }, []);

  useEffect(() => {
    void loadStatus();
  }, [loadStatus]);

  const fetchUsers = useCallback(
    async (activeToken: string) => {
      setLoading(true);
      setAuthError(null);
      try {
        const res = await fetch('/api/admin/users', {
          headers: { Authorization: `Bearer ${activeToken}` },
        });
        const data = await res.json();
        if (res.status === 401) {
          setToken(null);
          setAuthError('Session expired. Please sign in again.');
          return;
        }
        if (!res.ok) {
          throw new Error(data.error || 'Failed to load registered users');
        }
        setUsers(data.users ?? []);
        onTotalUsersChange(Number(data.totalUsers) || 0);
      } catch (err) {
        setAuthError(err instanceof Error ? err.message : 'Unable to load users.');
      } finally {
        setLoading(false);
      }
    },
    [onTotalUsersChange]
  );

  async function handleClaim(e: React.FormEvent) {
    e.preventDefault();
    if (passcode.length < 6) {
      setAuthError('Choose a passcode with at least 6 characters.');
      return;
    }
    if (passcode !== confirmPasscode) {
      setAuthError('Passcodes do not match.');
      return;
    }

    setLoading(true);
    setAuthError(null);
    try {
      const res = await fetch('/api/admin/claim', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ passcode }),
      });
      const data = await res.json();
      if (!res.ok) {
        throw new Error(data.error || 'Unable to claim admin passcode.');
      }
      setPasscode('');
      setConfirmPasscode('');
      setToken(data.token);
      await loadStatus();
      await fetchUsers(data.token);
    } catch (err) {
      setAuthError(err instanceof Error ? err.message : 'Failed to initialize admin passcode.');
    } finally {
      setLoading(false);
    }
  }

  async function handleLogin(e: React.FormEvent) {
    e.preventDefault();
    if (!passcode) {
      setAuthError('Enter your admin passcode.');
      return;
    }

    setLoading(true);
    setAuthError(null);
    try {
      const res = await fetch('/api/admin/login', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ passcode }),
      });
      const data = await res.json();
      if (!res.ok) {
        throw new Error(data.error || 'Invalid passcode.');
      }
      setPasscode('');
      setToken(data.token);
      await fetchUsers(data.token);
    } catch (err) {
      setAuthError(err instanceof Error ? err.message : 'Sign-in failed.');
    } finally {
      setLoading(false);
    }
  }

  async function handleDeleteUser(id: string) {
    if (!token) return;
    try {
      const res = await fetch(`/api/admin/users/${encodeURIComponent(id)}`, {
        method: 'DELETE',
        headers: { Authorization: `Bearer ${token}` },
      });
      const data = await res.json();
      if (res.ok) {
        setUsers(data.users ?? []);
        onTotalUsersChange(Number(data.totalUsers) || 0);
      }
    } catch {
      // Ignore transient errors
    }
  }

  function handleExportCsv() {
    const header = ['Name', 'Email', 'Role', 'RegisteredAt', 'WebhookSynced'];
    const esc = (v: string) => `"${v.replace(/"/g, '""')}"`;
    const lines = [
      header.join(','),
      ...users.map((u) =>
        [u.name, u.email ?? '', u.role ?? '', u.registeredAt, u.webhookSynced ? 'yes' : 'no']
          .map(esc)
          .join(',')
      ),
    ];
    const blob = new Blob([lines.join('\n')], { type: 'text/csv;charset=utf-8;' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `ai-cybershield-users-${new Date().toISOString().slice(0, 10)}.csv`;
    a.click();
    URL.revokeObjectURL(url);
  }

  const filteredUsers = useMemo(() => {
    const q = search.trim().toLowerCase();
    if (!q) return users;
    return users.filter(
      (u) =>
        u.name.toLowerCase().includes(q) ||
        (u.email ?? '').toLowerCase().includes(q) ||
        (u.role ?? '').toLowerCase().includes(q)
    );
  }, [users, search]);

  return (
    <div className="space-y-6 animate-panel-enter">
      <div className="flex flex-col sm:flex-row sm:items-end sm:justify-between gap-4">
        <div className="space-y-1">
          <h1 className="text-2xl font-semibold tracking-tight text-white">
            Admin User Registry
          </h1>
          <p className="text-sm text-[#A1A1B5]">
            Hidden owner console for tracking check-in registrations and optional Google Sheets sync.
          </p>
        </div>

        <div className="flex items-center gap-2.5 shrink-0">
          {token && (
            <button
              type="button"
              onClick={() => {
                setToken(null);
                setUsers([]);
              }}
              className="cs-btn-secondary inline-flex items-center gap-1.5 min-h-[40px] px-3.5 py-2 text-xs font-medium cursor-pointer"
            >
              <LogOut className="w-3.5 h-3.5" aria-hidden="true" />
              <span>Lock Admin</span>
            </button>
          )}
          <button
            type="button"
            onClick={onClose}
            className="cs-btn-secondary min-h-[40px] px-3.5 py-2 text-xs font-medium cursor-pointer"
          >
            Return to Overview
          </button>
        </div>
      </div>

      {/* Authentication Gate */}
      {!token && (
        <div className="max-w-md cs-card p-6 space-y-5">
          <div className="flex items-start gap-3">
            <span className="flex items-center justify-center w-10 h-10 rounded-xl bg-[#8B5CF6]/20 border border-[#8B5CF6]/35 text-[#A855F7] shrink-0">
              {authStatus?.mode === 'unclaimed' ? (
                <KeyRound className="w-5 h-5" aria-hidden="true" />
              ) : (
                <Lock className="w-5 h-5" aria-hidden="true" />
              )}
            </span>
            <div className="space-y-1">
              <h2 className="text-base font-semibold text-white">
                {authStatus?.mode === 'unclaimed'
                  ? 'First-Run Admin Setup'
                  : 'Admin Authentication Required'}
              </h2>
              <p className="text-xs text-[#A1A1B5] leading-relaxed">
                {authStatus?.mode === 'unclaimed'
                  ? 'No ADMIN_PASSCODE secret is set yet. Claim a passcode now to protect the registered users list.'
                  : 'Enter your admin passcode to view registered check-in names and timestamps.'}
              </p>
            </div>
          </div>

          {authStatus?.mode === 'unclaimed' ? (
            <form onSubmit={handleClaim} className="space-y-3.5">
              <div className="space-y-1.5">
                <label htmlFor="admin-claim-pass" className="block text-xs font-medium text-[#A1A1B5]">
                  New Admin Passcode (min 6 chars)
                </label>
                <input
                  id="admin-claim-pass"
                  type="password"
                  value={passcode}
                  onChange={(e) => setPasscode(e.target.value)}
                  className="cs-input w-full min-h-[42px] px-3.5 py-2 text-sm"
                />
              </div>
              <div className="space-y-1.5">
                <label htmlFor="admin-claim-confirm" className="block text-xs font-medium text-[#A1A1B5]">
                  Confirm Passcode
                </label>
                <input
                  id="admin-claim-confirm"
                  type="password"
                  value={confirmPasscode}
                  onChange={(e) => setConfirmPasscode(e.target.value)}
                  className="cs-input w-full min-h-[42px] px-3.5 py-2 text-sm"
                />
              </div>
              {authError && <p role="alert" className="text-xs text-red-400">{authError}</p>}
              <button
                type="submit"
                disabled={loading}
                className="cs-btn-primary w-full min-h-[42px] px-4 py-2 text-sm font-medium cursor-pointer"
              >
                {loading ? 'Saving...' : 'Claim Admin Access'}
              </button>
            </form>
          ) : (
            <form onSubmit={handleLogin} className="space-y-3.5">
              <div className="space-y-1.5">
                <label htmlFor="admin-login-pass" className="block text-xs font-medium text-[#A1A1B5]">
                  Admin Passcode
                </label>
                <input
                  id="admin-login-pass"
                  type="password"
                  value={passcode}
                  onChange={(e) => setPasscode(e.target.value)}
                  placeholder="Enter admin passcode"
                  className="cs-input w-full min-h-[42px] px-3.5 py-2 text-sm"
                />
              </div>
              {authError && <p role="alert" className="text-xs text-red-400">{authError}</p>}
              <button
                type="submit"
                disabled={loading}
                className="cs-btn-primary w-full min-h-[42px] px-4 py-2 text-sm font-medium inline-flex items-center justify-center gap-2 cursor-pointer"
              >
                {loading && <Loader2 className="w-4 h-4 animate-spin" aria-hidden="true" />}
                <span>Unlock Registered Users</span>
              </button>
            </form>
          )}
        </div>
      )}

      {/* Authenticated Registered Users View */}
      {token && (
        <div className="space-y-5">
          <div className="grid grid-cols-1 sm:grid-cols-3 gap-4">
            <div className="cs-card p-5 space-y-1">
              <div className="flex items-center gap-2 text-xs text-[#A1A1B5]">
                <Users className="w-4 h-4 text-[#A855F7]" aria-hidden="true" />
                <span>Total Registered Users</span>
              </div>
              <p className="text-3xl font-semibold font-mono tabular-nums text-white">
                {users.length}
              </p>
            </div>

            <div className="cs-card p-5 space-y-1">
              <div className="text-xs text-[#A1A1B5]">Google Sheets Webhook</div>
              <p className="text-base font-semibold text-white pt-1">
                {authStatus?.webhookConfigured ? 'Connected' : 'Not Configured'}
              </p>
              <p className="text-[11px] text-[#71718A]">
                {authStatus?.webhookConfigured
                  ? 'New check-ins mirror automatically'
                  : 'Set GOOGLE_SHEETS_WEBHOOK_URL in Secrets'}
              </p>
            </div>

            <div className="cs-card p-5 flex flex-col justify-between gap-3">
              <div className="text-xs text-[#A1A1B5]">Actions</div>
              <div className="flex flex-wrap gap-2">
                <button
                  type="button"
                  onClick={() => void fetchUsers(token)}
                  className="cs-btn-secondary inline-flex items-center gap-1.5 px-3 py-2 text-xs font-medium cursor-pointer"
                >
                  <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin' : ''}`} aria-hidden="true" />
                  <span>Refresh</span>
                </button>
                {users.length > 0 && (
                  <button
                    type="button"
                    onClick={handleExportCsv}
                    className="cs-btn-primary inline-flex items-center gap-1.5 px-3 py-2 text-xs font-medium cursor-pointer"
                  >
                    <Download className="w-3.5 h-3.5" aria-hidden="true" />
                    <span>Export CSV</span>
                  </button>
                )}
              </div>
            </div>
          </div>

          <div className="cs-card overflow-hidden">
            <div className="p-4 sm:p-5 border-b border-[#8B5CF6]/15 flex flex-col sm:flex-row sm:items-center sm:justify-between gap-3">
              <div className="relative flex-1 max-w-sm">
                <Search className="w-4 h-4 text-[#A1A1B5] absolute left-3 top-1/2 -translate-y-1/2" aria-hidden="true" />
                <input
                  type="text"
                  value={search}
                  onChange={(e) => setSearch(e.target.value)}
                  placeholder="Filter by name, email, or role..."
                  aria-label="Filter registered users"
                  className="cs-input w-full min-h-[40px] pl-9 pr-3 py-1.5 text-xs"
                />
              </div>
              <span className="text-xs font-mono tabular-nums text-[#A1A1B5]">
                Showing {filteredUsers.length} of {users.length}
              </span>
            </div>

            {filteredUsers.length === 0 ? (
              <div className="p-8 text-center text-sm text-[#A1A1B5]">
                {users.length === 0
                  ? 'No users have checked in yet.'
                  : 'No registered users match your filter.'}
              </div>
            ) : (
              <div className="overflow-x-auto">
                <table className="w-full text-left border-collapse">
                  <thead>
                    <tr className="border-b border-[#8B5CF6]/15 text-xs font-medium text-[#A1A1B5]">
                      <th className="py-3 px-5">Name</th>
                      <th className="py-3 px-4">Email</th>
                      <th className="py-3 px-4">Role</th>
                      <th className="py-3 px-4">Check-In Time</th>
                      <th className="py-3 px-4">Sheet Sync</th>
                      <th className="py-3 px-5 text-right">Remove</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-[#8B5CF6]/10 text-sm">
                    {filteredUsers.map((u) => (
                      <tr key={u.id} className="hover:bg-[#151522]/75 transition-colors">
                        <td className="py-3 px-5 font-medium text-white whitespace-nowrap">{u.name}</td>
                        <td className="py-3 px-4 text-xs text-[#A1A1B5] font-mono">
                          {u.email || '—'}
                        </td>
                        <td className="py-3 px-4 text-xs text-[#A1A1B5]">
                          {u.role || '—'}
                        </td>
                        <td className="py-3 px-4 text-xs font-mono tabular-nums text-[#A1A1B5] whitespace-nowrap">
                          {new Date(u.registeredAt).toLocaleString()}
                        </td>
                        <td className="py-3 px-4 text-xs">
                          {u.webhookSynced ? (
                            <span className="inline-flex items-center gap-1 text-emerald-400">
                              <CheckCircle2 className="w-3.5 h-3.5" aria-hidden="true" />
                              <span>Synced</span>
                            </span>
                          ) : (
                            <span className="text-[#71718A]">Local only</span>
                          )}
                        </td>
                        <td className="py-3 px-5 text-right">
                          <button
                            type="button"
                            onClick={() => void handleDeleteUser(u.id)}
                            aria-label={`Remove ${u.name}`}
                            className="p-1.5 text-red-400 hover:bg-red-500/10 rounded-lg transition-colors cursor-pointer"
                          >
                            <Trash2 className="w-3.5 h-3.5" />
                          </button>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </div>
        </div>
      )}
    </div>
  );
}
