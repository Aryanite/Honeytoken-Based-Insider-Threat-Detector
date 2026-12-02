import { FormEvent, useCallback, useEffect, useMemo, useState } from 'react';
import { Link, useSearchParams } from 'react-router-dom';
import {
  Check,
  Clock,
  Copy,
  Database,
  FileKey2,
  FileText,
  Globe,
  Play,
  Plus,
  Power,
  Rocket,
  Search,
  Trash2,
} from 'lucide-react';
import { toast } from 'sonner';
import {
  AuthUser,
  DeploymentOut,
  HoneytokenItem,
  IngestResultOut,
  TokenCategory,
  TokenType,
  api,
} from '../api/client';
import { StatusBadge, TokenTypeBadge } from '../components/ui/Badge';
import { AppleModal, SegmentedControl, SlideOverSheet } from '../components/ui/MotionPrimitives';

type StatusFilter = 'all' | 'active' | 'draft' | 'inactive' | 'expired';

function resolveDbRecordKey(token: HoneytokenItem): string {
  const m = token.artifact_preview.match(/"record_key"\s*:\s*"([^"]+)"/);
  if (m && m[1].length >= 20) return m[1];
  return `decoy_user_${token.marker_id.toLowerCase()}`;
}

export function HoneytokensPage({ user }: { user: AuthUser }) {
  const canMutate = user.role === 'analyst' || user.role === 'admin';
  const [searchParams, setSearchParams] = useSearchParams();
  const [tokens, setTokens] = useState<HoneytokenItem[]>([]);
  const [filter, setFilter] = useState<StatusFilter>('all');
  const [typeFilter, setTypeFilter] = useState<'all' | TokenType>('all');
  const [query, setQuery] = useState('');
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  // Create modal state
  const [createOpen, setCreateOpen] = useState(false);
  const [name, setName] = useState('');
  const [tokenType, setTokenType] = useState<TokenType>('file_decoy');
  const [fileCategory, setFileCategory] = useState<'file_decoy' | 'financial_file'>('file_decoy');
  const [credVariant, setCredVariant] = useState<'env' | 'aws' | 'ssh'>('env');
  const [expiresAt, setExpiresAt] = useState('');
  const [deployNow, setDeployNow] = useState(true);
  const [targetPath, setTargetPath] = useState('decoys/q4_projection.txt');
  const [hostId, setHostId] = useState('localhost');
  const [assignedIdentity, setAssignedIdentity] = useState('');
  const [creating, setCreating] = useState(false);

  // Inspector sheet state
  const [selected, setSelected] = useState<HoneytokenItem | null>(null);
  const [deployPath, setDeployPath] = useState('decoys/secret_decoy.txt');
  const [deployHost, setDeployHost] = useState('localhost');
  const [deployIdentity, setDeployIdentity] = useState('');
  const [lastDeployment, setLastDeployment] = useState<DeploymentOut | null>(null);
  const [confirmDeleteId, setConfirmDeleteId] = useState<string | null>(null);
  const [copiedMarker, setCopiedMarker] = useState(false);

  // Decoy interactive test state
  const [testIdentity, setTestIdentity] = useState('sim-insider');
  const [testSynthetic, setTestSynthetic] = useState(true);
  const [testRecordKey, setTestRecordKey] = useState('');
  const [testResult, setTestResult] = useState<{
    title: string;
    ingest?: IngestResultOut;
    raw?: unknown;
  } | null>(null);

  const load = useCallback(async () => {
    try {
      const rows = await api.listTokens(user.token);
      setTokens(rows);
      setSelected((prev) => (prev ? rows.find((r) => r.id === prev.id) || null : null));
      setError(null);
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Failed to load honeytokens');
    } finally {
      setLoading(false);
    }
  }, [user.token]);

  useEffect(() => {
    void load();
  }, [load]);

  useEffect(() => {
    if (searchParams.get('new') === '1' && canMutate) {
      setCreateOpen(true);
      setSearchParams({}, { replace: true });
    }
  }, [searchParams, setSearchParams, canMutate]);

  useEffect(() => {
    if (!selected) return;
    setLastDeployment(null);
    setConfirmDeleteId(null);
    setTestResult(null);
    if (selected.token_type === 'db_decoy') {
      setTestRecordKey(resolveDbRecordKey(selected));
    } else if (selected.token_type === 'credential_file') {
      setDeployPath(`decoys/${selected.marker_id.toLowerCase()}.env`);
    } else if (selected.token_type === 'file_decoy') {
      setDeployPath(`decoys/${selected.marker_id.toLowerCase()}.txt`);
    }
  }, [selected?.id]);

  const counts = useMemo(() => {
    const c = { all: tokens.length, active: 0, draft: 0, inactive: 0, expired: 0 };
    for (const t of tokens) {
      if (t.status in c) c[t.status as keyof typeof c] += 1;
    }
    return c;
  }, [tokens]);

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    return tokens.filter((t) => {
      if (filter !== 'all' && t.status !== filter) return false;
      if (typeFilter !== 'all' && t.token_type !== typeFilter) return false;
      if (!q) return true;
      return (
        t.name.toLowerCase().includes(q) ||
        t.marker_id.toLowerCase().includes(q) ||
        t.category.toLowerCase().includes(q)
      );
    });
  }, [tokens, filter, typeFilter, query]);

  const handleCreate = async (e: FormEvent) => {
    e.preventDefault();
    if (!name.trim()) return;
    setCreating(true);
    try {
      const category: TokenCategory =
        tokenType === 'file_decoy' ? fileCategory : (tokenType as TokenCategory);
      const metadata: Record<string, unknown> =
        tokenType === 'credential_file' ? { variant: credVariant } : {};
      const isoExp = expiresAt ? new Date(expiresAt).toISOString() : null;

      const created = await api.createToken(user.token, {
        name: name.trim(),
        token_type: tokenType,
        category,
        expires_at: isoExp,
        metadata,
      });

      if (deployNow) {
        const resolvedPath =
          created.token_type === 'db_decoy'
            ? 'db_decoy_records'
            : created.token_type === 'web_decoy'
              ? `/decoy/${created.marker_id}`
              : targetPath.trim() || `decoys/${created.marker_id.toLowerCase()}.txt`;
        await api.deployToken(user.token, created.id, {
          target_path: resolvedPath,
          host_id: hostId.trim() || 'localhost',
          assigned_identity: assignedIdentity.trim() || undefined,
        });
        toast.success(`Created and deployed "${created.name}"`);
      } else {
        toast.success(`Created draft honeytoken "${created.name}"`);
      }

      setName('');
      setExpiresAt('');
      setCreateOpen(false);
      await load();
      setSelected(created);
    } catch (err) {
      toast.error(err instanceof Error ? err.message : 'Failed to create honeytoken');
    } finally {
      setCreating(false);
    }
  };

  const handleDeploySelected = async (e: FormEvent) => {
    e.preventDefault();
    if (!selected) return;
    try {
      const path =
        selected.token_type === 'db_decoy'
          ? 'db_decoy_records'
          : selected.token_type === 'web_decoy'
            ? `/decoy/${selected.marker_id}`
            : deployPath.trim();
      const dep = await api.deployToken(user.token, selected.id, {
        target_path: path,
        host_id: deployHost.trim() || 'localhost',
        assigned_identity: deployIdentity.trim() || undefined,
      });
      setLastDeployment(dep);
      toast.success(`Deployed ${selected.name} (${dep.target_type})`);
      await load();
    } catch (err) {
      toast.error(err instanceof Error ? err.message : 'Deploy failed');
    }
  };

  const handleToggleStatus = async (tok: HoneytokenItem) => {
    try {
      if (tok.status === 'active') {
        await api.deactivateToken(user.token, tok.id);
        toast.info(`Deactivated "${tok.name}"`);
      } else {
        await api.activateToken(user.token, tok.id);
        toast.success(`Activated "${tok.name}"`);
      }
      await load();
    } catch (err) {
      toast.error(err instanceof Error ? err.message : 'Status update failed');
    }
  };

  const handleDelete = async (tok: HoneytokenItem) => {
    try {
      const res = await api.deleteToken(user.token, tok.id);
      toast.success(
        `Securely deleted "${tok.name}"${res.files_wiped > 0 ? ` (${res.files_wiped} file wiped)` : ''}`,
      );
      setSelected(null);
      setConfirmDeleteId(null);
      await load();
    } catch (err) {
      toast.error(err instanceof Error ? err.message : 'Delete failed');
    }
  };

  const handleExpireSweep = async () => {
    try {
      const res = await api.expireSweep(user.token);
      toast.success(`Expiry sweep complete: ${res.expired} token(s) expired`);
      await load();
    } catch (err) {
      toast.error(err instanceof Error ? err.message : 'Expiry sweep failed');
    }
  };

  const handleTestDbDecoy = async () => {
    if (!selected) return;
    try {
      const res = await api.queryDbDecoy(user.token, {
        record_key: testRecordKey.trim(),
        identity: testIdentity.trim() || 'db-client',
        host_id: deployHost.trim() || 'localhost',
        synthetic: testSynthetic,
      });
      if (!res.found) {
        toast.warning('DB decoy record not found or inactive — deploy it first');
      } else {
        toast.success(`DB decoy queried! Risk score ${res.ingest?.risk_score.toFixed(1)}`);
      }
      setTestResult({ title: 'DB Decoy Query Result', ingest: res.ingest, raw: res });
    } catch (err) {
      toast.error(err instanceof Error ? err.message : 'DB decoy query failed');
    }
  };

  const handleTestWebDecoy = async () => {
    if (!selected) return;
    try {
      const res = await api.triggerWebDecoy(selected.marker_id, testIdentity.trim() || undefined);
      toast.success(`Web decoy /decoy/${selected.marker_id} triggered`);
      setTestResult({ title: 'Web Decoy HTTP Response', raw: res });
    } catch (err) {
      toast.error(err instanceof Error ? err.message : 'Web decoy trigger failed (ensure active)');
    }
  };

  const handleSimulateTouch = async () => {
    if (!selected) return;
    try {
      const res = await api.ingestEvent(user.token, {
        token_id: selected.id,
        event_type:
          selected.token_type === 'db_decoy'
            ? 'query'
            : selected.token_type === 'web_decoy'
              ? 'http_request'
              : 'read',
        identity: testIdentity.trim() || 'sim-insider',
        host_id: deployHost.trim() || 'ws-sim-01',
        synthetic: testSynthetic,
      });
      toast.success(`Event ingested (${res.severity_band} · ${res.risk_score.toFixed(1)})`);
      setTestResult({ title: 'Simulated Event Result', ingest: res });
    } catch (err) {
      toast.error(err instanceof Error ? err.message : 'Simulation failed');
    }
  };

  const copyMarker = async (val: string) => {
    try {
      await navigator.clipboard.writeText(val);
      setCopiedMarker(true);
      setTimeout(() => setCopiedMarker(false), 1500);
    } catch {
      // ignore clipboard restrictions
    }
  };

  return (
    <div className="space-y-6">
      {/* Header */}
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h2 className="type-display text-2xl font-bold text-[var(--text-primary)]">
            Honeytokens
          </h2>
          <p className="mt-0.5 text-sm text-[var(--text-secondary)]">
            Generate, deploy, monitor, and securely wipe synthetic non-functional decoys.
          </p>
        </div>

        {canMutate && (
          <div className="flex flex-wrap items-center gap-2.5">
            <button
              type="button"
              onClick={() => void handleExpireSweep()}
              className="apple-btn apple-card inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-semibold text-[var(--text-primary)] hover:bg-[var(--bg-hover)]"
            >
              <Clock className="h-3.5 w-3.5 text-[var(--text-secondary)]" />
              Sweep Expired
            </button>
            <button
              type="button"
              onClick={() => setCreateOpen(true)}
              className="apple-btn inline-flex items-center gap-1.5 rounded-xl bg-[var(--accent)] px-4 py-2 text-xs font-semibold text-white shadow-sm hover:bg-[var(--accent-hover)]"
            >
              <Plus className="h-4 w-4" />
              New Honeytoken
            </button>
          </div>
        )}
      </div>

      {/* Filters */}
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="flex flex-wrap items-center gap-2.5">
          <SegmentedControl
            layoutId="tokens-status-pill"
            ariaLabel="Filter honeytokens by status"
            value={filter}
            onChange={setFilter}
            options={[
              { value: 'all', label: 'All', count: counts.all },
              { value: 'active', label: 'Active', count: counts.active },
              { value: 'draft', label: 'Draft', count: counts.draft },
              { value: 'inactive', label: 'Inactive', count: counts.inactive },
              { value: 'expired', label: 'Expired', count: counts.expired },
            ]}
          />

          <select
            aria-label="Filter by token type"
            value={typeFilter}
            onChange={(e) => setTypeFilter(e.target.value as 'all' | TokenType)}
            className="apple-input px-3 py-1.5 text-xs font-medium"
          >
            <option value="all">All Types</option>
            <option value="file_decoy">File Decoy</option>
            <option value="credential_file">Credential File</option>
            <option value="db_decoy">DB Decoy</option>
            <option value="web_decoy">Web Decoy</option>
          </select>
        </div>

        <div className="relative w-full sm:w-64">
          <Search className="pointer-events-none absolute left-3 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-[var(--text-tertiary)]" />
          <input
            type="search"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder="Search name or marker ID…"
            aria-label="Search honeytokens"
            className="apple-input w-full py-2 pl-8 pr-3 text-xs"
          />
        </div>
      </div>

      {error && (
        <div
          role="alert"
          className="rounded-2xl border border-red-500/30 bg-red-500/10 px-4 py-3 text-sm text-[var(--red)]"
        >
          {error}
        </div>
      )}

      {/* Tokens Table */}
      <div className="apple-card overflow-hidden">
        <div className="table-wrapper">
          <table className="data-table">
            <thead>
              <tr>
                <th scope="col">Name & Category</th>
                <th scope="col">Type</th>
                <th scope="col">Marker ID</th>
                <th scope="col">Status</th>
                <th scope="col">Weight</th>
                <th scope="col">Created</th>
                <th scope="col" className="text-right">
                  Actions
                </th>
              </tr>
            </thead>
            <tbody>
              {filtered.map((tok) => (
                <tr
                  key={tok.id}
                  onClick={() => setSelected(tok)}
                  className="cursor-pointer"
                >
                  <td>
                    <div className="font-semibold text-[var(--text-primary)]">{tok.name}</div>
                    <div className="text-[11px] text-[var(--text-tertiary)]">
                      {tok.category} · by {tok.created_by}
                    </div>
                  </td>
                  <td>
                    <TokenTypeBadge type={tok.token_type} />
                  </td>
                  <td className="font-mono text-xs text-[var(--text-secondary)]">{tok.marker_id}</td>
                  <td>
                    <StatusBadge status={tok.status} />
                  </td>
                  <td className="tabular-nums font-mono text-xs font-semibold">
                    {tok.sensitivity.toFixed(1)}
                  </td>
                  <td className="tabular-nums text-xs text-[var(--text-secondary)]">
                    {new Date(tok.created_at).toLocaleDateString()}
                  </td>
                  <td onClick={(e) => e.stopPropagation()}>
                    <div className="flex items-center justify-end gap-1.5">
                      <button
                        type="button"
                        onClick={() => setSelected(tok)}
                        className="apple-btn rounded-lg border border-[var(--border-subtle)] bg-[var(--bg-inset)] px-2.5 py-1.5 text-xs font-medium hover:border-[var(--border-strong)]"
                      >
                        Inspect
                      </button>
                      {canMutate && (
                        <button
                          type="button"
                          onClick={() => void handleToggleStatus(tok)}
                          className="apple-btn rounded-lg border border-[var(--border-subtle)] px-2.5 py-1.5 text-xs font-medium hover:bg-[var(--bg-hover)]"
                        >
                          {tok.status === 'active' ? 'Deactivate' : 'Activate'}
                        </button>
                      )}
                    </div>
                  </td>
                </tr>
              ))}
              {!loading && filtered.length === 0 && (
                <tr>
                  <td colSpan={7} className="py-12 text-center text-sm text-[var(--text-secondary)]">
                    No honeytokens found.
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      </div>

      {/* Create Honeytoken Modal */}
      <AppleModal
        open={createOpen}
        onClose={() => setCreateOpen(false)}
        title="New Synthetic Honeytoken"
        subtitle="Non-functional deception artifact with allowlist-inverse safety checks"
        maxWidthClass="max-w-xl"
      >
        <form onSubmit={handleCreate} className="space-y-4">
          <div className="space-y-1.5">
            <label htmlFor="ht-name" className="block text-xs font-medium text-[var(--text-secondary)]">
              Token Name *
            </label>
            <input
              id="ht-name"
              required
              value={name}
              onChange={(e) => setName(e.target.value)}
              placeholder="e.g. Q4 Treasury Credentials"
              className="apple-input w-full px-3 py-2 text-sm"
            />
          </div>

          <div className="space-y-1.5">
            <span className="block text-xs font-medium text-[var(--text-secondary)]">Token Type</span>
            <div className="grid grid-cols-2 gap-2">
              {(
                [
                  { id: 'file_decoy', label: 'File Decoy', icon: FileText, desc: 'Document or budget CSV' },
                  { id: 'credential_file', label: 'Credential File', icon: FileKey2, desc: '.env, AWS, or SSH decoy' },
                  { id: 'db_decoy', label: 'Database Decoy', icon: Database, desc: 'SQLite decoy record' },
                  { id: 'web_decoy', label: 'Web Decoy', icon: Globe, desc: 'Local /decoy/{marker} route' },
                ] as const
              ).map((opt) => {
                const Icon = opt.icon;
                const active = tokenType === opt.id;
                return (
                  <button
                    key={opt.id}
                    type="button"
                    onClick={() => setTokenType(opt.id)}
                    className={`apple-btn flex items-start gap-2.5 rounded-xl border p-3 text-left ${
                      active
                        ? 'border-[var(--accent)] bg-[var(--accent-soft)]'
                        : 'border-[var(--border-subtle)] bg-[var(--bg-inset)] hover:border-[var(--border-strong)]'
                    }`}
                  >
                    <Icon className={`mt-0.5 h-4 w-4 shrink-0 ${active ? 'text-[var(--accent)]' : 'text-[var(--text-secondary)]'}`} />
                    <div>
                      <div className="text-xs font-semibold text-[var(--text-primary)]">{opt.label}</div>
                      <div className="text-[11px] text-[var(--text-secondary)]">{opt.desc}</div>
                    </div>
                  </button>
                );
              })}
            </div>
          </div>

          {tokenType === 'file_decoy' && (
            <div className="space-y-1.5">
              <label htmlFor="ht-cat" className="block text-xs font-medium text-[var(--text-secondary)]">
                Document Category (Sensitivity Weight)
              </label>
              <select
                id="ht-cat"
                value={fileCategory}
                onChange={(e) => setFileCategory(e.target.value as 'file_decoy' | 'financial_file')}
                className="apple-input w-full px-3 py-2 text-sm"
              >
                <option value="file_decoy">Internal Planning Memo (Weight 2.0)</option>
                <option value="financial_file">Financial Budget Projection (Weight 3.0)</option>
              </select>
            </div>
          )}

          {tokenType === 'credential_file' && (
            <div className="space-y-1.5">
              <label htmlFor="ht-variant" className="block text-xs font-medium text-[var(--text-secondary)]">
                Credential Format Variant (Weight 5.0)
              </label>
              <select
                id="ht-variant"
                value={credVariant}
                onChange={(e) => setCredVariant(e.target.value as 'env' | 'aws' | 'ssh')}
                className="apple-input w-full px-3 py-2 text-sm"
              >
                <option value="env">.env Service Config (AWS + JWT decoy)</option>
                <option value="aws">AWS Credentials Profile</option>
                <option value="ssh">SSH Private Key Decoy Header</option>
              </select>
            </div>
          )}

          <div className="space-y-1.5">
            <label htmlFor="ht-exp" className="block text-xs font-medium text-[var(--text-secondary)]">
              Expiration (Optional)
            </label>
            <input
              id="ht-exp"
              type="datetime-local"
              value={expiresAt}
              onChange={(e) => setExpiresAt(e.target.value)}
              className="apple-input w-full px-3 py-2 text-sm"
            />
          </div>

          <div className="apple-inset space-y-3 p-3.5">
            <label className="flex items-center justify-between text-xs font-semibold text-[var(--text-primary)]">
              <span>Deploy immediately after creation</span>
              <input
                type="checkbox"
                checked={deployNow}
                onChange={(e) => setDeployNow(e.target.checked)}
                className="h-4 w-4 accent-[var(--accent)]"
              />
            </label>

            {deployNow && (
              <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
                {(tokenType === 'file_decoy' || tokenType === 'credential_file') && (
                  <div className="sm:col-span-2 space-y-1">
                    <label htmlFor="ht-path" className="block text-[11px] text-[var(--text-secondary)]">
                      Sandbox Relative Path
                    </label>
                    <input
                      id="ht-path"
                      value={targetPath}
                      onChange={(e) => setTargetPath(e.target.value)}
                      placeholder="decoys/secret.env"
                      className="apple-input w-full px-3 py-1.5 font-mono text-xs"
                    />
                  </div>
                )}
                <div className="space-y-1">
                  <label htmlFor="ht-host" className="block text-[11px] text-[var(--text-secondary)]">
                    Host ID
                  </label>
                  <input
                    id="ht-host"
                    value={hostId}
                    onChange={(e) => setHostId(e.target.value)}
                    className="apple-input w-full px-3 py-1.5 font-mono text-xs"
                  />
                </div>
                <div className="space-y-1">
                  <label htmlFor="ht-ident" className="block text-[11px] text-[var(--text-secondary)]">
                    Assigned Identity (optional)
                  </label>
                  <input
                    id="ht-ident"
                    value={assignedIdentity}
                    onChange={(e) => setAssignedIdentity(e.target.value)}
                    placeholder="local-fs-collector"
                    className="apple-input w-full px-3 py-1.5 font-mono text-xs"
                  />
                </div>
              </div>
            )}
          </div>

          <div className="flex justify-end gap-2 pt-2">
            <button
              type="button"
              onClick={() => setCreateOpen(false)}
              className="apple-btn rounded-xl border border-[var(--border-subtle)] px-4 py-2 text-xs font-medium"
            >
              Cancel
            </button>
            <button
              type="submit"
              disabled={creating}
              className="apple-btn rounded-xl bg-[var(--accent)] px-4 py-2 text-xs font-semibold text-white hover:bg-[var(--accent-hover)]"
            >
              {creating ? 'Creating…' : deployNow ? 'Generate & Deploy' : 'Generate Draft'}
            </button>
          </div>
        </form>
      </AppleModal>

      {/* Token Inspector Slide-Over Sheet */}
      <SlideOverSheet
        open={Boolean(selected)}
        onClose={() => setSelected(null)}
        title={selected?.name || ''}
        subtitle={selected?.marker_id}
      >
        {selected && (
          <div className="space-y-6">
            {/* Metadata Summary */}
            <div className="flex flex-wrap items-center gap-2">
              <StatusBadge status={selected.status} />
              <TokenTypeBadge type={selected.token_type} />
              <span className="rounded-full border border-[var(--border-subtle)] bg-[var(--bg-inset)] px-2.5 py-0.5 font-mono text-[11px] font-semibold">
                Weight {selected.sensitivity.toFixed(1)}
              </span>
              <button
                type="button"
                onClick={() => void copyMarker(selected.marker_id)}
                className="apple-btn ml-auto inline-flex items-center gap-1 rounded-lg border border-[var(--border-subtle)] px-2.5 py-1 font-mono text-[11px] text-[var(--text-secondary)] hover:text-[var(--text-primary)]"
              >
                {copiedMarker ? <Check className="h-3 w-3 text-emerald-500" /> : <Copy className="h-3 w-3" />}
                {copiedMarker ? 'Copied' : 'Copy Marker'}
              </button>
            </div>

            <div className="apple-inset p-3.5 space-y-2">
              <div className="text-[11px] font-semibold uppercase tracking-wider text-[var(--text-tertiary)]">
                Artifact Preview
              </div>
              <pre className="max-h-36 overflow-auto whitespace-pre-wrap break-all font-mono text-xs text-[var(--text-primary)]">
                {selected.artifact_preview || '(empty)'}
              </pre>
              <div className="flex flex-wrap gap-4 pt-1 text-[11px] text-[var(--text-secondary)]">
                <span>Created by: {selected.created_by}</span>
                {selected.expires_at && (
                  <span>Expires: {new Date(selected.expires_at).toLocaleString()}</span>
                )}
              </div>
            </div>

            {/* Deploy Section */}
            {canMutate && (
              <form onSubmit={handleDeploySelected} className="apple-card p-4 space-y-3">
                <div className="flex items-center gap-2 text-xs font-semibold text-[var(--text-primary)]">
                  <Rocket className="h-4 w-4 text-[var(--accent)]" />
                  Deploy Target
                </div>

                {(selected.token_type === 'file_decoy' || selected.token_type === 'credential_file') && (
                  <div className="space-y-1">
                    <label htmlFor="dep-path" className="block text-[11px] text-[var(--text-secondary)]">
                      Sandbox File Path
                    </label>
                    <input
                      id="dep-path"
                      required
                      value={deployPath}
                      onChange={(e) => setDeployPath(e.target.value)}
                      className="apple-input w-full px-3 py-1.5 font-mono text-xs"
                    />
                  </div>
                )}

                {selected.token_type === 'web_decoy' && (
                  <div className="rounded-lg bg-[var(--bg-inset)] px-3 py-2 font-mono text-xs text-[var(--text-secondary)]">
                    Endpoint: <strong>/decoy/{selected.marker_id}</strong>
                  </div>
                )}

                {selected.token_type === 'db_decoy' && (
                  <div className="rounded-lg bg-[var(--bg-inset)] px-3 py-2 font-mono text-xs text-[var(--text-secondary)]">
                    Target: <strong>db_decoy_records</strong>
                  </div>
                )}

                <div className="grid grid-cols-2 gap-2.5">
                  <div className="space-y-1">
                    <label htmlFor="dep-host" className="block text-[11px] text-[var(--text-secondary)]">
                      Host ID
                    </label>
                    <input
                      id="dep-host"
                      value={deployHost}
                      onChange={(e) => setDeployHost(e.target.value)}
                      className="apple-input w-full px-3 py-1.5 font-mono text-xs"
                    />
                  </div>
                  <div className="space-y-1">
                    <label htmlFor="dep-ident" className="block text-[11px] text-[var(--text-secondary)]">
                      Assigned Identity
                    </label>
                    <input
                      id="dep-ident"
                      value={deployIdentity}
                      onChange={(e) => setDeployIdentity(e.target.value)}
                      placeholder="local-fs-collector"
                      className="apple-input w-full px-3 py-1.5 font-mono text-xs"
                    />
                  </div>
                </div>

                <button
                  type="submit"
                  className="apple-btn w-full rounded-xl bg-[var(--accent)] py-2 text-xs font-semibold text-white hover:bg-[var(--accent-hover)]"
                >
                  Deploy / Update Watcher
                </button>

                {lastDeployment && (
                  <div className="rounded-xl border border-emerald-500/30 bg-emerald-500/10 p-2.5 font-mono text-[11px] text-emerald-700 dark:text-[var(--green)]">
                    Deployed to {lastDeployment.target_path} ({lastDeployment.host_id})
                  </div>
                )}
              </form>
            )}

            {/* Interactive Decoy Test Panel */}
            {canMutate && (
              <div className="apple-card p-4 space-y-3">
                <div className="flex items-center gap-2 text-xs font-semibold text-[var(--text-primary)]">
                  <Play className="h-4 w-4 text-[var(--amber)]" />
                  Test Decoy Detection
                </div>

                <div className="grid grid-cols-2 gap-2.5">
                  <div className="space-y-1">
                    <label htmlFor="tst-id" className="block text-[11px] text-[var(--text-secondary)]">
                      Test Identity
                    </label>
                    <input
                      id="tst-id"
                      value={testIdentity}
                      onChange={(e) => setTestIdentity(e.target.value)}
                      className="apple-input w-full px-3 py-1.5 font-mono text-xs"
                    />
                  </div>
                  <div className="flex items-end pb-1.5">
                    <label className="flex items-center gap-2 text-xs text-[var(--text-secondary)]">
                      <input
                        type="checkbox"
                        checked={testSynthetic}
                        onChange={(e) => setTestSynthetic(e.target.checked)}
                        className="h-4 w-4 accent-[var(--accent)]"
                      />
                      Synthetic flag
                    </label>
                  </div>
                </div>

                {selected.token_type === 'db_decoy' && (
                  <div className="space-y-1">
                    <label htmlFor="tst-rk" className="block text-[11px] text-[var(--text-secondary)]">
                      DB Record Key
                    </label>
                    <input
                      id="tst-rk"
                      value={testRecordKey}
                      onChange={(e) => setTestRecordKey(e.target.value)}
                      placeholder="decoy_user_..."
                      className="apple-input w-full px-3 py-1.5 font-mono text-xs"
                    />
                  </div>
                )}

                <div className="flex flex-wrap gap-2">
                  {selected.token_type === 'db_decoy' && (
                    <button
                      type="button"
                      onClick={() => void handleTestDbDecoy()}
                      className="apple-btn rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-inset)] px-3 py-1.5 text-xs font-semibold hover:border-[var(--border-strong)]"
                    >
                      Query DB Decoy
                    </button>
                  )}
                  {selected.token_type === 'web_decoy' && (
                    <button
                      type="button"
                      onClick={() => void handleTestWebDecoy()}
                      className="apple-btn rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-inset)] px-3 py-1.5 text-xs font-semibold hover:border-[var(--border-strong)]"
                    >
                      Hit /decoy/{selected.marker_id}
                    </button>
                  )}
                  <button
                    type="button"
                    onClick={() => void handleSimulateTouch()}
                    className="apple-btn rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-inset)] px-3 py-1.5 text-xs font-semibold hover:border-[var(--border-strong)]"
                  >
                    Simulate Event Touch
                  </button>
                </div>

                {testResult && (
                  <div className="apple-inset p-3 text-xs space-y-1.5">
                    <div className="font-semibold text-[var(--text-primary)]">{testResult.title}</div>
                    {testResult.ingest ? (
                      <div className="space-y-1 font-mono text-[11px]">
                        <div>
                          Score: <strong>{testResult.ingest.risk_score.toFixed(1)}</strong> (
                          {testResult.ingest.severity_band})
                        </div>
                        <div>Rules: {testResult.ingest.rules_fired.join(', ') || 'None'}</div>
                        <Link
                          to={`/incidents?id=${encodeURIComponent(testResult.ingest.incident_id)}`}
                          className="inline-block font-sans text-xs font-semibold text-[var(--accent)] underline"
                        >
                          Open correlated incident →
                        </Link>
                      </div>
                    ) : (
                      <pre className="overflow-auto font-mono text-[11px] text-[var(--text-secondary)]">
                        {JSON.stringify(testResult.raw, null, 2)}
                      </pre>
                    )}
                  </div>
                )}
              </div>
            )}

            {/* Lifecycle Controls */}
            {canMutate && (
              <div className="flex flex-wrap items-center justify-between gap-3 border-t border-[var(--border-subtle)] pt-4">
                <button
                  type="button"
                  onClick={() => void handleToggleStatus(selected)}
                  className="apple-btn inline-flex items-center gap-1.5 rounded-xl border border-[var(--border-subtle)] px-3.5 py-2 text-xs font-semibold hover:bg-[var(--bg-hover)]"
                >
                  <Power className="h-3.5 w-3.5" />
                  {selected.status === 'active' ? 'Deactivate' : 'Activate'}
                </button>

                {confirmDeleteId === selected.id ? (
                  <div className="flex items-center gap-2">
                    <span className="text-xs text-[var(--red)] font-medium">Wipe artifact?</span>
                    <button
                      type="button"
                      onClick={() => void handleDelete(selected)}
                      className="apple-btn rounded-xl bg-[var(--red)] px-3 py-1.5 text-xs font-semibold text-white"
                    >
                      Confirm Delete
                    </button>
                    <button
                      type="button"
                      onClick={() => setConfirmDeleteId(null)}
                      className="apple-btn rounded-xl border border-[var(--border-subtle)] px-2.5 py-1.5 text-xs"
                    >
                      Cancel
                    </button>
                  </div>
                ) : (
                  <button
                    type="button"
                    onClick={() => setConfirmDeleteId(selected.id)}
                    className="apple-btn inline-flex items-center gap-1.5 rounded-xl border border-red-500/30 bg-red-500/10 px-3.5 py-2 text-xs font-semibold text-[var(--red)]"
                  >
                    <Trash2 className="h-3.5 w-3.5" />
                    Secure Delete
                  </button>
                )}
              </div>
            )}
          </div>
        )}
      </SlideOverSheet>
    </div>
  );
}
