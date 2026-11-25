import { FormEvent, useEffect, useState } from 'react';
import { AuditEntry, AuthUser, UserRole, api } from '../api/client';

export function AdminPage({ user }: { user: AuthUser }) {
  const [users, setUsers] = useState<Array<{ id: string; username: string; role: UserRole; is_active: boolean }>>([]);
  const [audit, setAudit] = useState<AuditEntry[]>([]);
  const [verifyResult, setVerifyResult] = useState<string | null>(null);
  const [settingsJson, setSettingsJson] = useState<string>('');
  const [healthText, setHealthText] = useState<string>('Checking...');
  const [newUser, setNewUser] = useState('');
  const [newPass, setNewPass] = useState('');
  const [newRole, setNewRole] = useState<UserRole>('analyst');
  const [error, setError] = useState<string | null>(null);

  if (user.role !== 'admin') {
    return (
      <div role="alert" className="surface-card p-6">
        <h1 className="text-xl font-bold">Access Restricted</h1>
        <p className="mt-2 text-sm">Administrator privileges are required to view this page.</p>
      </div>
    );
  }

  const load = async () => {
    try {
      const [u, a, s, h] = await Promise.all([
        api.listUsers(user.token),
        api.listAudit(user.token),
        api.getSettings(user.token),
        api.health(),
      ]);
      setUsers(u);
      setAudit(a);
      setSettingsJson(JSON.stringify(s, null, 2));
      setHealthText(`${h.status.toUpperCase()} (v${h.version})`);
      setError(null);
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Admin load failed');
    }
  };

  useEffect(() => {
    void load();
  }, [user.token]);

  const handleVerifyChain = async () => {
    const res = await api.verifyAudit(user.token);
    setVerifyResult(
      res.valid
        ? `CHAIN VALID (${res.total_entries} entries verified)`
        : `TAMPER DETECTED at entry #${res.broken_at_id}: ${res.reason}`,
    );
  };

  const handleRetention = async () => {
    const res = await api.runRetention(user.token);
    setVerifyResult(`Retention purge complete: ${res.deleted_events} events removed (> ${res.retention_days} days).`);
    await load();
  };

  const handleCreateUser = async (e: FormEvent) => {
    e.preventDefault();
    try {
      await api.createUser(user.token, { username: newUser.trim(), password: newPass, role: newRole });
      setNewUser('');
      setNewPass('');
      await load();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'User creation failed');
    }
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <h1 className="text-2xl font-bold">Administration &amp; Audit</h1>
        <span className="rounded border px-3 py-1 text-xs font-mono">Health: {healthText}</span>
      </div>

      {verifyResult && (
        <div role="status" className="rounded border border-sky-500 bg-sky-500/10 p-3 text-sm font-medium">
          {verifyResult}
        </div>
      )}
      {error && (
        <div role="alert" className="rounded border border-red-500 bg-red-500/10 p-3 text-sm">
          {error}
        </div>
      )}

      <div className="grid grid-cols-1 gap-6 lg:grid-cols-2">
        <div className="surface-card space-y-4 p-4">
          <h2 className="text-lg font-semibold">Users &amp; Roles</h2>
          <form onSubmit={handleCreateUser} className="grid grid-cols-1 gap-2 sm:grid-cols-4">
            <input
              aria-label="New username"
              placeholder="username"
              required
              minLength={2}
              value={newUser}
              onChange={(e) => setNewUser(e.target.value)}
              className="rounded border px-2 py-2 text-sm bg-transparent"
            />
            <input
              aria-label="New password"
              placeholder="password (8+ chars)"
              type="password"
              required
              minLength={8}
              value={newPass}
              onChange={(e) => setNewPass(e.target.value)}
              className="rounded border px-2 py-2 text-sm bg-transparent"
            />
            <select
              aria-label="User role"
              value={newRole}
              onChange={(e) => setNewRole(e.target.value as UserRole)}
              className="rounded border px-2 py-2 text-sm bg-transparent"
            >
              <option value="viewer">viewer</option>
              <option value="analyst">analyst</option>
              <option value="admin">admin</option>
            </select>
            <button type="submit" className="rounded bg-sky-600 px-3 py-2 text-xs font-semibold text-white">
              Add User
            </button>
          </form>

          <ul className="space-y-1 text-sm">
            {users.map((u) => (
              <li key={u.id} className="flex justify-between rounded border px-3 py-2">
                <span>{u.username}</span>
                <span className="font-mono text-xs">{u.role}</span>
              </li>
            ))}
          </ul>
        </div>

        <div className="surface-card space-y-4 p-4">
          <div className="flex items-center justify-between">
            <h2 className="text-lg font-semibold">Rules, Scoring &amp; Retention</h2>
            <button
              type="button"
              onClick={() => void handleRetention()}
              className="rounded border px-3 py-1.5 text-xs min-h-[36px]"
            >
              Run Retention Purge
            </button>
          </div>
          <pre className="max-h-60 overflow-auto rounded border p-3 text-xs">{settingsJson}</pre>
        </div>
      </div>

      <div className="surface-card space-y-3 p-4">
        <div className="flex items-center justify-between">
          <h2 className="text-lg font-semibold">Hash-Chained Audit Log</h2>
          <button
            type="button"
            onClick={() => void handleVerifyChain()}
            className="rounded bg-sky-600 px-3 py-2 text-xs font-semibold text-white min-h-[40px]"
          >
            Verify Audit Chain
          </button>
        </div>

        <div tabIndex={0} role="region" aria-labelledby="audit-caption" className="table-wrapper">
          <table className="data-table">
            <caption id="audit-caption" className="visually-hidden">
              Tamper-evident hash-chained audit entries
            </caption>
            <thead>
              <tr>
                <th scope="col">ID</th>
                <th scope="col">Actor</th>
                <th scope="col">Action</th>
                <th scope="col">Resource</th>
                <th scope="col">Entry Hash</th>
              </tr>
            </thead>
            <tbody>
              {audit.map((row) => (
                <tr key={row.id}>
                  <td data-label="ID">{row.id}</td>
                  <td data-label="Actor">
                    {row.actor} ({row.actor_role})
                  </td>
                  <td data-label="Action" className="font-mono text-xs">
                    {row.action}
                  </td>
                  <td data-label="Resource" className="font-mono text-xs">
                    {row.resource_type}:{row.resource_id.slice(0, 12)}
                  </td>
                  <td data-label="Entry Hash" className="font-mono text-xs">
                    {row.entry_hash.slice(0, 16)}…
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}
