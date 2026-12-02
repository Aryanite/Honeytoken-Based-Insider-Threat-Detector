import { FormEvent, useCallback, useEffect, useMemo, useState } from 'react';
import { useSearchParams } from 'react-router-dom';
import {
  Download,
  FileText,
  Info,
  MessageSquarePlus,
  Search,
  ShieldAlert,
} from 'lucide-react';
import { toast } from 'sonner';
import {
  AuthUser,
  IncidentDetail,
  IncidentStatus,
  IncidentSummary,
  api,
} from '../api/client';
import {
  SeverityBadge,
  StatusBadge,
  SuppressedPill,
  SyntheticPill,
} from '../components/ui/Badge';
import { SegmentedControl } from '../components/ui/MotionPrimitives';
import { ScoreRing } from '../components/ui/ScoreRing';

type IncidentFilter = 'all' | IncidentStatus;

export function IncidentsPage({ user }: { user: AuthUser }) {
  const canMutate = user.role === 'analyst' || user.role === 'admin';
  const [searchParams, setSearchParams] = useSearchParams();

  const [incidents, setIncidents] = useState<IncidentSummary[]>([]);
  const [selected, setSelected] = useState<IncidentDetail | null>(null);
  const [statusFilter, setStatusFilter] = useState<IncidentFilter>('all');
  const [query, setQuery] = useState('');
  const [noteBody, setNoteBody] = useState('');
  const [isFp, setIsFp] = useState(false);
  const [exportPreview, setExportPreview] = useState<{
    fmt: 'json' | 'markdown';
    content: string;
  } | null>(null);
  const [error, setError] = useState<string | null>(null);

  const selectIncident = useCallback(
    async (id: string) => {
      try {
        const detail = await api.getIncident(user.token, id);
        setSelected(detail);
        setExportPreview(null);
        setError(null);
      } catch (e) {
        setError(e instanceof Error ? e.message : 'Failed to load incident detail');
      }
    },
    [user.token],
  );

  const loadList = useCallback(async () => {
    try {
      const list = await api.listIncidents(user.token);
      setIncidents(list);
      const paramId = searchParams.get('id');
      if (paramId && list.some((i) => i.id === paramId)) {
        await selectIncident(paramId);
        setSearchParams({}, { replace: true });
      } else if (list.length > 0 && !selected) {
        await selectIncident(list[0].id);
      }
      setError(null);
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Failed to load incidents');
    }
  }, [user.token, searchParams, setSearchParams, selected, selectIncident]);

  useEffect(() => {
    void loadList();
  }, [loadList]);

  const counts = useMemo(() => {
    const c = { all: incidents.length, open: 0, investigating: 0, resolved: 0, false_positive: 0 };
    for (const inc of incidents) {
      if (inc.status in c) c[inc.status as IncidentStatus] += 1;
    }
    return c;
  }, [incidents]);

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    return incidents.filter((inc) => {
      if (statusFilter !== 'all' && inc.status !== statusFilter) return false;
      if (!q) return true;
      return (
        inc.identity.toLowerCase().includes(q) ||
        (inc.host_id || '').toLowerCase().includes(q) ||
        inc.id.toLowerCase().includes(q)
      );
    });
  }, [incidents, statusFilter, query]);

  const handleStatusChange = async (status: IncidentStatus) => {
    if (!selected) return;
    try {
      await api.updateIncidentStatus(user.token, selected.id, status);
      toast.success(`Incident marked ${status.replace('_', ' ')}`);
      await loadList();
      await selectIncident(selected.id);
    } catch (e) {
      toast.error(e instanceof Error ? e.message : 'Status update failed');
    }
  };

  const handleAddNote = async (e: FormEvent) => {
    e.preventDefault();
    if (!selected || !noteBody.trim()) return;
    try {
      await api.addNote(user.token, selected.id, noteBody.trim(), isFp);
      toast.success(isFp ? 'Note added & tagged false positive' : 'Investigation note saved');
      setNoteBody('');
      setIsFp(false);
      await loadList();
      await selectIncident(selected.id);
    } catch (err) {
      toast.error(err instanceof Error ? err.message : 'Failed to save note');
    }
  };

  const handleExport = async (fmt: 'json' | 'markdown', download = false) => {
    if (!selected) return;
    try {
      const raw = await api.exportIncident(user.token, selected.id, fmt);
      const text = typeof raw === 'string' ? raw : JSON.stringify(raw, null, 2);
      setExportPreview({ fmt, content: text });
      if (download) {
        const blob = new Blob([text], {
          type: fmt === 'markdown' ? 'text/markdown;charset=utf-8' : 'application/json;charset=utf-8',
        });
        const url = URL.createObjectURL(blob);
        const a = document.createElement('a');
        a.href = url;
        a.download = `incident-${selected.id.slice(0, 8)}.${fmt === 'markdown' ? 'md' : 'json'}`;
        document.body.appendChild(a);
        a.click();
        a.remove();
        URL.revokeObjectURL(url);
        toast.success(`Downloaded ${fmt.toUpperCase()} report`);
      }
    } catch (err) {
      toast.error(err instanceof Error ? err.message : 'Export failed');
    }
  };

  const maxContribution = useMemo(() => {
    if (!selected || selected.explanation.length === 0) return 1;
    return Math.max(1, ...selected.explanation.map((f) => Math.abs(Number(f.contribution) || 0)));
  }, [selected]);

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h2 className="type-display text-2xl font-bold text-[var(--text-primary)]">
            Incidents & Explainability
          </h2>
          <p className="mt-0.5 text-sm text-[var(--text-secondary)]">
            Correlated sliding-window incidents with bounded risk factors and alternative hypotheses.
          </p>
        </div>
      </div>

      <div className="flex flex-wrap items-center justify-between gap-3">
        <SegmentedControl
          layoutId="incidents-status-pill"
          ariaLabel="Filter incidents by status"
          value={statusFilter}
          onChange={setStatusFilter}
          options={[
            { value: 'all', label: 'All', count: counts.all },
            { value: 'open', label: 'Open', count: counts.open },
            { value: 'investigating', label: 'Investigating', count: counts.investigating },
            { value: 'resolved', label: 'Resolved', count: counts.resolved },
            { value: 'false_positive', label: 'False Positive', count: counts.false_positive },
          ]}
        />

        <div className="relative w-full sm:w-64">
          <Search className="pointer-events-none absolute left-3 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-[var(--text-tertiary)]" />
          <input
            type="search"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder="Search identity or host…"
            aria-label="Search incidents"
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

      {/* Apple Master-Detail Split View */}
      <div className="grid grid-cols-1 gap-6 lg:grid-cols-12">
        {/* Left List */}
        <div className="apple-card overflow-hidden lg:col-span-4">
          <div className="border-b border-[var(--border-subtle)] px-4 py-3 text-xs font-semibold uppercase tracking-wider text-[var(--text-tertiary)]">
            Correlated Queue ({filtered.length})
          </div>
          <div className="max-h-[72vh] divide-y divide-[var(--border-subtle)] overflow-y-auto">
            {filtered.map((inc) => {
              const active = selected?.id === inc.id;
              return (
                <button
                  key={inc.id}
                  type="button"
                  onClick={() => void selectIncident(inc.id)}
                  className={`apple-btn flex w-full flex-col gap-1.5 px-4 py-3.5 text-left ${
                    active ? 'bg-[var(--accent-soft)]' : 'hover:bg-[var(--bg-hover)]'
                  }`}
                >
                  <div className="flex items-center justify-between gap-2">
                    <span className="truncate text-sm font-semibold text-[var(--text-primary)]">
                      {inc.identity}
                    </span>
                    <span className="tabular-nums font-mono text-xs font-bold text-[var(--text-primary)]">
                      {inc.risk_score.toFixed(1)}
                    </span>
                  </div>
                  <div className="flex flex-wrap items-center gap-1.5">
                    <SeverityBadge severity={inc.severity_band} />
                    <StatusBadge status={inc.status} />
                    {inc.synthetic && <SyntheticPill />}
                  </div>
                  <div className="flex items-center justify-between text-[11px] text-[var(--text-tertiary)]">
                    <span className="font-mono">{inc.host_id || 'no-host'}</span>
                    <span>{new Date(inc.last_seen_utc).toLocaleTimeString()}</span>
                  </div>
                </button>
              );
            })}
            {filtered.length === 0 && (
              <div className="px-4 py-12 text-center text-xs text-[var(--text-tertiary)]">
                No incidents match this filter.
              </div>
            )}
          </div>
        </div>

        {/* Right Detail Workspace */}
        <div className="apple-card p-6 lg:col-span-8">
          {!selected ? (
            <div className="flex h-72 flex-col items-center justify-center text-center text-sm text-[var(--text-secondary)]">
              <ShieldAlert className="mb-2 h-6 w-6 text-[var(--text-tertiary)]" />
              Select an incident from the queue to inspect its evidence timeline and score breakdown.
            </div>
          ) : (
            <div className="space-y-6">
              {/* Top Summary Header */}
              <div className="flex flex-wrap items-start justify-between gap-4 border-b border-[var(--border-subtle)] pb-5">
                <div className="flex items-center gap-4">
                  <ScoreRing score={selected.risk_score} size={68} strokeWidth={6} />
                  <div>
                    <div className="flex flex-wrap items-center gap-2">
                      <h3 className="type-heading text-xl font-bold text-[var(--text-primary)]">
                        {selected.identity}
                      </h3>
                      <SeverityBadge severity={selected.severity_band} />
                      <StatusBadge status={selected.status} />
                      {selected.synthetic && <SyntheticPill />}
                      {selected.suppressed && <SuppressedPill />}
                    </div>
                    <div className="mt-1 flex flex-wrap gap-x-4 gap-y-1 font-mono text-xs text-[var(--text-secondary)]">
                      <span>ID: {selected.id.slice(0, 12)}</span>
                      <span>Host: {selected.host_id || 'N/A'}</span>
                      <span>Confidence: {selected.confidence} (heuristic)</span>
                    </div>
                  </div>
                </div>

                <div className="flex flex-wrap gap-2">
                  <button
                    type="button"
                    onClick={() => void handleExport('markdown', true)}
                    className="apple-btn inline-flex items-center gap-1.5 rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-inset)] px-3 py-1.5 text-xs font-medium hover:border-[var(--border-strong)]"
                  >
                    <Download className="h-3.5 w-3.5" />
                    Export MD
                  </button>
                  <button
                    type="button"
                    onClick={() => void handleExport('json', true)}
                    className="apple-btn inline-flex items-center gap-1.5 rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-inset)] px-3 py-1.5 text-xs font-medium hover:border-[var(--border-strong)]"
                  >
                    <FileText className="h-3.5 w-3.5" />
                    Export JSON
                  </button>
                </div>
              </div>

              {/* Workflow Status Control */}
              {canMutate && (
                <div className="flex flex-wrap items-center justify-between gap-3">
                  <span className="text-xs font-semibold uppercase tracking-wider text-[var(--text-tertiary)]">
                    Investigation Status
                  </span>
                  <SegmentedControl
                    layoutId={`inc-workflow-${selected.id}`}
                    ariaLabel="Update incident workflow status"
                    value={selected.status as IncidentStatus}
                    onChange={(st) => void handleStatusChange(st)}
                    options={[
                      { value: 'open', label: 'Open' },
                      { value: 'investigating', label: 'Investigating' },
                      { value: 'resolved', label: 'Resolved' },
                      { value: 'false_positive', label: 'False Positive' },
                    ]}
                  />
                </div>
              )}

              {/* Explainability & Alternatives */}
              <div className="grid grid-cols-1 gap-4 md:grid-cols-2">
                <div className="apple-inset p-4 space-y-3">
                  <h4 className="text-xs font-semibold uppercase tracking-wider text-[var(--text-secondary)]">
                    Risk Score Factor Contributions
                  </h4>
                  <div className="space-y-2.5">
                    {selected.explanation.map((f, idx) => {
                      const pct = Math.min(100, (Math.abs(f.contribution) / maxContribution) * 100);
                      return (
                        <div key={idx} className="space-y-1">
                          <div className="flex items-center justify-between text-xs">
                            <span className="font-mono font-medium text-[var(--text-primary)]">
                              {f.factor}{' '}
                              <span className="text-[var(--text-tertiary)]">({f.value})</span>
                            </span>
                            <span className="tabular-nums font-mono font-semibold text-[var(--accent)]">
                              +{f.contribution}
                            </span>
                          </div>
                          <div className="h-1.5 w-full overflow-hidden rounded-full bg-[var(--bg-elevated)]">
                            <div
                              className="h-full rounded-full bg-[var(--accent)]"
                              style={{ width: `${pct}%` }}
                            />
                          </div>
                        </div>
                      );
                    })}
                    {selected.explanation.length === 0 && (
                      <p className="text-xs text-[var(--text-tertiary)]">No score factors logged.</p>
                    )}
                  </div>
                </div>

                <div className="apple-inset p-4 space-y-2.5">
                  <div className="flex items-center gap-1.5 text-xs font-semibold uppercase tracking-wider text-[var(--text-secondary)]">
                    <Info className="h-3.5 w-3.5 text-[var(--accent)]" />
                    Non-Malicious Alternative Explanations
                  </div>
                  <p className="text-[11px] text-[var(--text-tertiary)]">
                    A honeytoken interaction is investigative evidence, not proof of malicious intent.
                  </p>
                  <ul className="list-disc space-y-1.5 pl-4 text-xs text-[var(--text-primary)]">
                    {selected.alternative_explanations.map((alt, idx) => (
                      <li key={idx}>{alt}</li>
                    ))}
                  </ul>
                </div>
              </div>

              {/* Rule Hits */}
              {selected.rule_hits.length > 0 && (
                <div className="space-y-2.5">
                  <h4 className="text-xs font-semibold uppercase tracking-wider text-[var(--text-secondary)]">
                    Triggered Rules ({selected.rule_hits.length})
                  </h4>
                  <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
                    {selected.rule_hits.map((hit) => (
                      <div
                        key={hit.id}
                        className="rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-inset)] p-3 text-xs"
                      >
                        <div className="flex items-center justify-between gap-2">
                          <span className="font-mono font-semibold text-[var(--text-primary)]">
                            {hit.rule_id}
                          </span>
                          <SeverityBadge severity={hit.severity} />
                        </div>
                        <div className="mt-1 font-medium text-[var(--text-secondary)]">
                          {hit.rule_name}
                        </div>
                        <div className="mt-1 font-mono text-[10px] text-[var(--text-tertiary)]">
                          {new Date(hit.ts_utc).toLocaleString()}
                        </div>
                      </div>
                    ))}
                  </div>
                </div>
              )}

              {/* Evidence Timeline */}
              <div className="space-y-2.5">
                <h4 className="text-xs font-semibold uppercase tracking-wider text-[var(--text-secondary)]">
                  Evidence Timeline ({selected.events.length} events)
                </h4>
                <div className="space-y-1.5 max-h-56 overflow-y-auto pr-1">
                  {selected.events.map((ev) => (
                    <div
                      key={ev.id}
                      className="flex flex-wrap items-center justify-between gap-2 rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-inset)] px-3 py-2 font-mono text-xs"
                    >
                      <div className="flex flex-wrap items-center gap-2">
                        <span className="text-[var(--text-tertiary)]">
                          {new Date(ev.ts_utc).toLocaleTimeString()}
                        </span>
                        <span className="rounded bg-[var(--bg-elevated)] px-1.5 py-0.5 font-semibold">
                          {ev.event_type}
                        </span>
                        <span className="text-[var(--text-secondary)]">source={ev.source}</span>
                      </div>
                      <span className="text-[11px] text-[var(--text-tertiary)]">
                        token={ev.token_id.slice(0, 8)}
                      </span>
                    </div>
                  ))}
                </div>
              </div>

              {/* Analyst Notes */}
              <div className="space-y-3 border-t border-[var(--border-subtle)] pt-5">
                <h4 className="text-xs font-semibold uppercase tracking-wider text-[var(--text-secondary)]">
                  Analyst Notes ({selected.notes.length})
                </h4>

                <div className="space-y-2">
                  {selected.notes.map((n) => (
                    <div key={n.id} className="apple-inset px-3.5 py-2.5 text-xs">
                      <div className="flex items-center justify-between gap-2">
                        <span className="font-semibold text-[var(--text-primary)]">{n.author}</span>
                        <div className="flex items-center gap-2">
                          {n.is_false_positive_tag && (
                            <span className="rounded-full bg-amber-500/15 px-2 py-0.5 text-[10px] font-semibold text-[var(--amber)]">
                              False Positive Tag
                            </span>
                          )}
                          <span className="text-[10px] text-[var(--text-tertiary)]">
                            {new Date(n.created_at).toLocaleString()}
                          </span>
                        </div>
                      </div>
                      <p className="mt-1 text-[var(--text-secondary)]">{n.body}</p>
                    </div>
                  ))}
                </div>

                {canMutate && (
                  <form onSubmit={handleAddNote} className="space-y-2.5">
                    <label htmlFor="inc-note" className="visually-hidden">
                      Add Investigation Note
                    </label>
                    <textarea
                      id="inc-note"
                      required
                      rows={2}
                      value={noteBody}
                      onChange={(e) => setNoteBody(e.target.value)}
                      placeholder="Record triage findings, context, or benign explanation…"
                      className="apple-input w-full p-3 text-sm"
                    />
                    <div className="flex flex-wrap items-center justify-between gap-3">
                      <label className="flex items-center gap-2 text-xs text-[var(--text-secondary)]">
                        <input
                          type="checkbox"
                          checked={isFp}
                          onChange={(e) => setIsFp(e.target.checked)}
                          className="h-4 w-4 accent-[var(--accent)]"
                        />
                        Tag as False Positive (updates status)
                      </label>
                      <button
                        type="submit"
                        className="apple-btn inline-flex items-center gap-1.5 rounded-xl bg-[var(--accent)] px-3.5 py-2 text-xs font-semibold text-white hover:bg-[var(--accent-hover)]"
                      >
                        <MessageSquarePlus className="h-3.5 w-3.5" />
                        Save Note
                      </button>
                    </div>
                  </form>
                )}
              </div>

              {exportPreview && (
                <div className="space-y-2 border-t border-[var(--border-subtle)] pt-4">
                  <div className="flex items-center justify-between">
                    <span className="text-xs font-semibold uppercase tracking-wider text-[var(--text-secondary)]">
                      Exported {exportPreview.fmt.toUpperCase()} Preview
                    </span>
                    <button
                      type="button"
                      onClick={() => setExportPreview(null)}
                      className="text-xs text-[var(--accent)] hover:underline"
                    >
                      Hide
                    </button>
                  </div>
                  <pre className="apple-inset max-h-60 overflow-auto p-3.5 font-mono text-xs">
                    {exportPreview.content}
                  </pre>
                </div>
              )}
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
