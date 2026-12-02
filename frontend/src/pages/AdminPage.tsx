import { FormEvent, useCallback, useEffect, useState } from 'react';
import {
  Check,
  Copy,
  Key,
  RefreshCw,
  Save,
  ShieldCheck,
  Trash2,
  UserPlus,
} from 'lucide-react';
import { toast } from 'sonner';
import {
  AllSettingsOut,
  AuditEntry,
  AuditVerifyOut,
  AuthUser,
  CollectorKeyCreated,
  CollectorKeyItem,
  UserItem,
  UserRole,
  api,
} from '../api/client';
import { SegmentedControl } from '../components/ui/MotionPrimitives';

type AdminTab = 'users' | 'collectors' | 'rules' | 'audit';

export function AdminPage({ user }: { user: AuthUser }) {
  const [tab, setTab] = useState<AdminTab>('users');
  const [users, setUsers] = useState<UserItem[]>([]);
  const [collectorKeys, setCollectorKeys] = useState<CollectorKeyItem[]>([]);
  const [revealedKey, setRevealedKey] = useState<CollectorKeyCreated | null>(null);
  const [copiedSecret, setCopiedSecret] = useState(false);

  const [audit, setAudit] = useState<AuditEntry[]>([]);
  const [verifyResult, setVerifyResult] = useState<AuditVerifyOut | null>(null);

  const [settings, setSettings] = useState<AllSettingsOut | null>(null);
  const [rulesDraft, setRulesDraft] = useState('');
  const [retentionDays, setRetentionDays] = useState(90);

  // Forms
  const [newUser, setNewUser] = useState('');
  const [newPass, setNewPass] = useState('');
  const [newRole, setNewRole] = useState<UserRole>('analyst');
  const [newKeyName, setNewKeyName] = useState('');
  const [error, setError] = useState<string | null>(null);

  const load = useCallback(async () => {
    if (user.role !== 'admin') return;
    try {
      const [u, ck, a, s] = await Promise.all([
        api.listUsers(user.token),
        api.listCollectorKeys(user.token),
        api.listAudit(user.token, 150),
        api.getSettings(user.token),
      ]);
      setUsers(u);
      setCollectorKeys(ck);
      setAudit(a);
      setSettings(s);
      setRulesDraft(JSON.stringify(s.detection_rules, null, 2));
      setRetentionDays(s.runtime.retention_days);
      setError(null);
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Failed to load admin settings');
    }
  }, [user.token, user.role]);

  useEffect(() => {
    void load();
  }, [load]);

  if (user.role !== 'admin') {
    return (
      <div role="alert" className="apple-card p-8 text-center">
        <h2 className="type-heading text-xl font-bold text-[var(--text-primary)]">
          Access Restricted
        </h2>
        <p className="mt-2 text-sm text-[var(--text-secondary)]">
          Administrator privileges are required to manage users, collector keys, rules, and audit logs.
        </p>
      </div>
    );
  }

  const handleCreateUser = async (e: FormEvent) => {
    e.preventDefault();
    try {
      await api.createUser(user.token, {
        username: newUser.trim(),
        password: newPass,
        role: newRole,
      });
      toast.success(`User "${newUser.trim()}" created`);
      setNewUser('');
      setNewPass('');
      await load();
    } catch (err) {
      toast.error(err instanceof Error ? err.message : 'User creation failed');
    }
  };

  const handleUserPatch = async (u: UserItem, patch: { role?: UserRole; is_active?: boolean }) => {
    try {
      await api.updateUser(user.token, u.id, patch);
      toast.success(`Updated ${u.username}`);
      await load();
    } catch (err) {
      toast.error(err instanceof Error ? err.message : 'Failed to update user');
    }
  };

  const handleCreateKey = async (e: FormEvent) => {
    e.preventDefault();
    if (!newKeyName.trim()) return;
    try {
      const created = await api.createCollectorKey(user.token, newKeyName.trim());
      setRevealedKey(created);
      setNewKeyName('');
      toast.success(`Collector key "${created.name}" created`);
      await load();
    } catch (err) {
      toast.error(err instanceof Error ? err.message : 'Failed to create collector key');
    }
  };

  const handleRotateKey = async (id: string) => {
    try {
      const rotated = await api.rotateCollectorKey(user.token, id);
      setRevealedKey(rotated);
      toast.success(`Rotated secret for ${rotated.key_id}`);
      await load();
    } catch (err) {
      toast.error(err instanceof Error ? err.message : 'Rotation failed');
    }
  };

  const handleSaveRules = async () => {
    try {
      const parsed = JSON.parse(rulesDraft) as Record<string, unknown>;
      await api.updateRules(user.token, parsed);
      toast.success('Detection rules saved to detection_rules.yaml');
      await load();
    } catch (err) {
      toast.error(err instanceof Error ? err.message : 'Invalid JSON or save failed');
    }
  };

  const handleRetention = async () => {
    try {
      const res = await api.runRetention(user.token, retentionDays);
      toast.success(`Purged ${res.deleted_events} event(s) older than ${res.retention_days} days`);
      await load();
    } catch (err) {
      toast.error(err instanceof Error ? err.message : 'Retention purge failed');
    }
  };

  const handleVerifyChain = async () => {
    try {
      const res = await api.verifyAudit(user.token);
      setVerifyResult(res);
      if (res.valid) {
        toast.success(`Audit chain verified (${res.total_entries} entries intact)`);
      } else {
        toast.error(`Tamper detected at entry #${res.broken_at_id}`);
      }
    } catch (err) {
      toast.error(err instanceof Error ? err.message : 'Verification failed');
    }
  };

  const copySecret = async (secret: string) => {
    try {
      await navigator.clipboard.writeText(secret);
      setCopiedSecret(true);
      setTimeout(() => setCopiedSecret(false), 1500);
    } catch {
      // ignore clipboard errors
    }
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h2 className="type-display text-2xl font-bold text-[var(--text-primary)]">
            Administration & Audit
          </h2>
          <p className="mt-0.5 text-sm text-[var(--text-secondary)]">
            Manage RBAC users, HMAC collector keys, detection rule YAML, retention, and hash-chained audit logs.
          </p>
        </div>

        <SegmentedControl
          layoutId="admin-tab-pill"
          ariaLabel="Admin sections"
          value={tab}
          onChange={setTab}
          options={[
            { value: 'users', label: 'Users & RBAC', count: users.length },
            { value: 'collectors', label: 'Collector Keys', count: collectorKeys.length },
            { value: 'rules', label: 'Rules & Retention' },
            { value: 'audit', label: 'Audit Log', count: audit.length },
          ]}
        />
      </div>

      {error && (
        <div
          role="alert"
          className="rounded-2xl border border-red-500/30 bg-red-500/10 px-4 py-3 text-sm text-[var(--red)]"
        >
          {error}
        </div>
      )}

      {/* TAB 1: Users & RBAC */}
      {tab === 'users' && (
        <div className="grid grid-cols-1 gap-6 lg:grid-cols-12">
          <form onSubmit={handleCreateUser} className="apple-card p-5 space-y-4 lg:col-span-4">
            <div className="flex items-center gap-2 text-sm font-semibold text-[var(--text-primary)]">
              <UserPlus className="h-4 w-4 text-[var(--accent)]" />
              Provision User
            </div>
            <div className="space-y-1.5">
              <label htmlFor="adm-uname" className="block text-xs font-medium text-[var(--text-secondary)]">
                Username
              </label>
              <input
                id="adm-uname"
                required
                minLength={2}
                value={newUser}
                onChange={(e) => setNewUser(e.target.value)}
                placeholder="soc-analyst"
                className="apple-input w-full px-3 py-2 text-sm"
              />
            </div>
            <div className="space-y-1.5">
              <label htmlFor="adm-pwd" className="block text-xs font-medium text-[var(--text-secondary)]">
                Password (8+ characters)
              </label>
              <input
                id="adm-pwd"
                type="password"
                required
                minLength={8}
                value={newPass}
                onChange={(e) => setNewPass(e.target.value)}
                placeholder="Strong password"
                className="apple-input w-full px-3 py-2 text-sm"
              />
            </div>
            <div className="space-y-1.5">
              <label htmlFor="adm-role" className="block text-xs font-medium text-[var(--text-secondary)]">
                Role
              </label>
              <select
                id="adm-role"
                value={newRole}
                onChange={(e) => setNewRole(e.target.value as UserRole)}
                className="apple-input w-full px-3 py-2 text-sm"
              >
                <option value="viewer">viewer (read-only)</option>
                <option value="analyst">analyst (deploy & triage)</option>
                <option value="admin">admin (full control)</option>
              </select>
            </div>
            <button
              type="submit"
              className="apple-btn w-full rounded-xl bg-[var(--accent)] py-2.5 text-xs font-semibold text-white hover:bg-[var(--accent-hover)]"
            >
              Create Account
            </button>
          </form>

          <div className="apple-card overflow-hidden lg:col-span-8">
            <div className="table-wrapper">
              <table className="data-table">
                <thead>
                  <tr>
                    <th scope="col">Username</th>
                    <th scope="col">Role</th>
                    <th scope="col">Status</th>
                    <th scope="col" className="text-right">
                      Access Control
                    </th>
                  </tr>
                </thead>
                <tbody>
                  {users.map((u) => (
                    <tr key={u.id}>
                      <td className="font-semibold text-[var(--text-primary)]">{u.username}</td>
                      <td>
                        <select
                          aria-label={`Role for ${u.username}`}
                          value={u.role}
                          disabled={u.username === user.username}
                          onChange={(e) =>
                            void handleUserPatch(u, { role: e.target.value as UserRole })
                          }
                          className="apple-input px-2.5 py-1 font-mono text-xs"
                        >
                          <option value="viewer">viewer</option>
                          <option value="analyst">analyst</option>
                          <option value="admin">admin</option>
                        </select>
                      </td>
                      <td>
                        <span
                          className={`inline-flex items-center gap-1.5 rounded-full px-2.5 py-0.5 text-[11px] font-medium ${
                            u.is_active
                              ? 'bg-emerald-500/15 text-emerald-600 dark:text-[var(--green)]'
                              : 'bg-red-500/15 text-[var(--red)]'
                          }`}
                        >
                          {u.is_active ? 'Active' : 'Disabled'}
                        </span>
                      </td>
                      <td className="text-right">
                        <button
                          type="button"
                          disabled={u.username === user.username}
                          onClick={() => void handleUserPatch(u, { is_active: !u.is_active })}
                          className="apple-btn rounded-lg border border-[var(--border-subtle)] bg-[var(--bg-inset)] px-2.5 py-1 text-xs font-medium hover:border-[var(--border-strong)]"
                        >
                          {u.is_active ? 'Disable' : 'Enable'}
                        </button>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        </div>
      )}

      {/* TAB 2: Collector HMAC Keys */}
      {tab === 'collectors' && (
        <div className="space-y-6">
          {revealedKey && (
            <div className="apple-card border-emerald-500/35 bg-emerald-500/10 p-5 space-y-2">
              <div className="flex items-center justify-between gap-4">
                <div className="text-xs font-semibold uppercase tracking-wider text-emerald-700 dark:text-[var(--green)]">
                  One-Time Collector HMAC Secret ({revealedKey.name})
                </div>
                <button
                  type="button"
                  onClick={() => void copySecret(revealedKey.secret_hmac)}
                  className="apple-btn inline-flex items-center gap-1 rounded-lg bg-[var(--bg-elevated)] px-2.5 py-1 text-xs font-semibold border border-[var(--border-subtle)]"
                >
                  {copiedSecret ? <Check className="h-3.5 w-3.5 text-emerald-500" /> : <Copy className="h-3.5 w-3.5" />}
                  {copiedSecret ? 'Copied' : 'Copy Secret'}
                </button>
              </div>
              <div className="font-mono text-xs text-[var(--text-primary)]">
                Key ID: <strong>{revealedKey.key_id}</strong>
              </div>
              <pre className="overflow-auto rounded-xl bg-[var(--bg-elevated)] p-3 font-mono text-xs border border-[var(--border-subtle)]">
                {revealedKey.secret_hmac}
              </pre>
            </div>
          )}

          <div className="grid grid-cols-1 gap-6 lg:grid-cols-12">
            <form onSubmit={handleCreateKey} className="apple-card p-5 space-y-4 lg:col-span-4">
              <div className="flex items-center gap-2 text-sm font-semibold text-[var(--text-primary)]">
                <Key className="h-4 w-4 text-[var(--accent)]" />
                Issue Collector Key
              </div>
              <div className="space-y-1.5">
                <label htmlFor="ck-name" className="block text-xs font-medium text-[var(--text-secondary)]">
                  Collector Name
                </label>
                <input
                  id="ck-name"
                  required
                  minLength={2}
                  value={newKeyName}
                  onChange={(e) => setNewKeyName(e.target.value)}
                  placeholder="prod-fs-sensor-01"
                  className="apple-input w-full px-3 py-2 text-sm"
                />
              </div>
              <button
                type="submit"
                className="apple-btn w-full rounded-xl bg-[var(--accent)] py-2.5 text-xs font-semibold text-white hover:bg-[var(--accent-hover)]"
              >
                Generate HMAC Key
              </button>
            </form>

            <div className="apple-card overflow-hidden lg:col-span-8">
              <div className="table-wrapper">
                <table className="data-table">
                  <thead>
                    <tr>
                      <th scope="col">Name</th>
                      <th scope="col">Key ID</th>
                      <th scope="col">Status</th>
                      <th scope="col" className="text-right">
                        Actions
                      </th>
                    </tr>
                  </thead>
                  <tbody>
                    {collectorKeys.map((ck) => (
                      <tr key={ck.id}>
                        <td className="font-semibold text-[var(--text-primary)]">{ck.name}</td>
                        <td className="font-mono text-xs text-[var(--text-secondary)]">{ck.key_id}</td>
                        <td>
                          <span className="rounded-full bg-emerald-500/15 px-2.5 py-0.5 text-[11px] font-medium text-emerald-600 dark:text-[var(--green)]">
                            {ck.is_active ? 'Active' : 'Inactive'}
                          </span>
                        </td>
                        <td className="text-right">
                          <button
                            type="button"
                            onClick={() => void handleRotateKey(ck.id)}
                            className="apple-btn inline-flex items-center gap-1 rounded-lg border border-[var(--border-subtle)] bg-[var(--bg-inset)] px-2.5 py-1.5 text-xs font-medium hover:border-[var(--border-strong)]"
                          >
                            <RefreshCw className="h-3 w-3" />
                            Rotate Secret
                          </button>
                        </td>
                      </tr>
                    ))}
                    {collectorKeys.length === 0 && (
                      <tr>
                        <td colSpan={4} className="py-10 text-center text-xs text-[var(--text-tertiary)]">
                          No collector keys issued yet.
                        </td>
                      </tr>
                    )}
                  </tbody>
                </table>
              </div>
            </div>
          </div>
        </div>
      )}

      {/* TAB 3: Rules & Retention */}
      {tab === 'rules' && (
        <div className="grid grid-cols-1 gap-6 lg:grid-cols-12">
          <div className="apple-card p-5 space-y-4 lg:col-span-8">
            <div className="flex flex-wrap items-center justify-between gap-3">
              <div>
                <h3 className="type-heading text-sm font-semibold text-[var(--text-primary)]">
                  Detection Rules Editor (<code>detection_rules.yaml</code>)
                </h3>
                <p className="text-xs text-[var(--text-secondary)]">
                  Edit deterministic rules & suppression allowlists in JSON and persist to YAML.
                </p>
              </div>
              <button
                type="button"
                onClick={() => void handleSaveRules()}
                className="apple-btn inline-flex items-center gap-1.5 rounded-xl bg-[var(--accent)] px-3.5 py-2 text-xs font-semibold text-white hover:bg-[var(--accent-hover)]"
              >
                <Save className="h-3.5 w-3.5" />
                Save Rules
              </button>
            </div>
            <textarea
              aria-label="Detection rules JSON editor"
              value={rulesDraft}
              onChange={(e) => setRulesDraft(e.target.value)}
              rows={18}
              spellCheck={false}
              className="apple-input w-full p-3.5 font-mono text-xs leading-relaxed"
            />
          </div>

          <div className="space-y-6 lg:col-span-4">
            <div className="apple-card p-5 space-y-4">
              <h3 className="type-heading text-sm font-semibold text-[var(--text-primary)]">
                Event Retention Purge
              </h3>
              <div className="space-y-1.5">
                <label htmlFor="ret-days" className="block text-xs font-medium text-[var(--text-secondary)]">
                  Retain Events (Days)
                </label>
                <input
                  id="ret-days"
                  type="number"
                  min={1}
                  max={3650}
                  value={retentionDays}
                  onChange={(e) => setRetentionDays(Number(e.target.value) || 90)}
                  className="apple-input w-full px-3 py-2 font-mono text-sm"
                />
              </div>
              <button
                type="button"
                onClick={() => void handleRetention()}
                className="apple-btn inline-flex w-full items-center justify-center gap-1.5 rounded-xl border border-red-500/30 bg-red-500/10 py-2 text-xs font-semibold text-[var(--red)]"
              >
                <Trash2 className="h-3.5 w-3.5" />
                Run Retention Purge
              </button>
            </div>

            {settings && (
              <div className="apple-card p-5 space-y-3">
                <h3 className="type-heading text-sm font-semibold text-[var(--text-primary)]">
                  Runtime & Scoring Config
                </h3>
                <div className="apple-inset p-3 text-xs space-y-1.5 font-mono">
                  <div>pseudonymize: {String(settings.runtime.pseudonymize)}</div>
                  <div>retention_days: {settings.runtime.retention_days}</div>
                  <div className="break-all">
                    sandbox_roots: {settings.runtime.sandbox_roots.join(', ')}
                  </div>
                </div>
                <pre className="apple-inset max-h-52 overflow-auto p-3 font-mono text-[11px]">
                  {JSON.stringify(settings.scoring, null, 2)}
                </pre>
              </div>
            )}
          </div>
        </div>
      )}

      {/* TAB 4: Hash-Chained Audit Log */}
      {tab === 'audit' && (
        <div className="space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-3">
            {verifyResult ? (
              <div
                role="status"
                className={`rounded-xl border px-4 py-2 text-xs font-semibold ${
                  verifyResult.valid
                    ? 'border-emerald-500/30 bg-emerald-500/10 text-emerald-700 dark:text-[var(--green)]'
                    : 'border-red-500/30 bg-red-500/10 text-[var(--red)]'
                }`}
              >
                {verifyResult.valid
                  ? `CHAIN VALID · ${verifyResult.total_entries} entries cryptographically verified`
                  : `TAMPER DETECTED at entry #${verifyResult.broken_at_id}: ${verifyResult.reason}`}
              </div>
            ) : (
              <span className="text-xs text-[var(--text-secondary)]">
                SHA-256 hash-chained append-only audit trail
              </span>
            )}

            <button
              type="button"
              onClick={() => void handleVerifyChain()}
              className="apple-btn inline-flex items-center gap-1.5 rounded-xl bg-[var(--accent)] px-4 py-2 text-xs font-semibold text-white hover:bg-[var(--accent-hover)]"
            >
              <ShieldCheck className="h-4 w-4" />
              Verify Hash Chain
            </button>
          </div>

          <div className="apple-card overflow-hidden">
            <div className="table-wrapper">
              <table className="data-table">
                <thead>
                  <tr>
                    <th scope="col">ID</th>
                    <th scope="col">Time</th>
                    <th scope="col">Actor</th>
                    <th scope="col">Action</th>
                    <th scope="col">Resource</th>
                    <th scope="col">Entry Hash</th>
                  </tr>
                </thead>
                <tbody>
                  {audit.map((row) => (
                    <tr key={row.id}>
                      <td className="tabular-nums font-mono text-xs">{row.id}</td>
                      <td className="tabular-nums font-mono text-xs text-[var(--text-secondary)]">
                        {new Date(row.ts_utc).toLocaleTimeString()}
                      </td>
                      <td>
                        <span className="font-medium text-[var(--text-primary)]">{row.actor}</span>{' '}
                        <span className="font-mono text-[11px] text-[var(--text-tertiary)]">
                          ({row.actor_role})
                        </span>
                      </td>
                      <td className="font-mono text-xs text-[var(--accent)]">{row.action}</td>
                      <td className="font-mono text-xs text-[var(--text-secondary)]">
                        {row.resource_type}:{row.resource_id.slice(0, 12)}
                      </td>
                      <td className="font-mono text-xs text-[var(--text-tertiary)]" title={row.entry_hash}>
                        {row.entry_hash.slice(0, 18)}…
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
