import { useCallback, useEffect, useMemo, useState } from 'react';
import { Link } from 'react-router-dom';
import {
  ArrowRight,
  CheckCircle2,
  RefreshCw,
  Search,
  ShieldCheck,
  XCircle,
} from 'lucide-react';
import { toast } from 'sonner';
import { AlertItem, AlertStatus, AuthUser, api } from '../api/client';
import { SeverityBadge, StatusBadge, SyntheticPill } from '../components/ui/Badge';
import { SegmentedControl } from '../components/ui/MotionPrimitives';

type AlertFilter = 'all' | AlertStatus;

export function AlertsPage({
  user,
  onAlertsChanged,
}: {
  user: AuthUser;
  onAlertsChanged?: () => void;
}) {
  const canMutate = user.role === 'analyst' || user.role === 'admin';
  const [alerts, setAlerts] = useState<AlertItem[]>([]);
  const [filter, setFilter] = useState<AlertFilter>('all');
  const [query, setQuery] = useState('');
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const load = useCallback(async () => {
    try {
      const list = await api.listAlerts(user.token);
      setAlerts(list);
      setError(null);
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Failed to load alerts');
    } finally {
      setLoading(false);
    }
  }, [user.token]);

  useEffect(() => {
    void load();
    const id = setInterval(() => void load(), 6000);

    const sseUrl = `/api/v1/events/stream?token=${encodeURIComponent(user.token)}`;
    const es = new EventSource(sseUrl);
    es.addEventListener('live_event', (msg) => {
      try {
        const parsed = JSON.parse((msg as MessageEvent).data) as { alert_id?: string | null };
        if (parsed.alert_id) {
          void load();
          onAlertsChanged?.();
        }
      } catch {
        // ignore parse errors
      }
    });

    return () => {
      clearInterval(id);
      es.close();
    };
  }, [load, user.token, onAlertsChanged]);

  const counts = useMemo(() => {
    const c = { all: alerts.length, open: 0, acknowledged: 0, resolved: 0, false_positive: 0 };
    for (const a of alerts) {
      if (a.status in c) c[a.status as AlertStatus] += 1;
    }
    return c;
  }, [alerts]);

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    return alerts.filter((a) => {
      if (filter !== 'all' && a.status !== filter) return false;
      if (!q) return true;
      return (
        a.title.toLowerCase().includes(q) ||
        a.dedupe_key.toLowerCase().includes(q) ||
        a.severity.toLowerCase().includes(q)
      );
    });
  }, [alerts, filter, query]);

  const handleAck = async (id: string) => {
    try {
      await api.ackAlert(user.token, id);
      toast.success('Alert acknowledged');
      await load();
      onAlertsChanged?.();
    } catch (e) {
      toast.error(e instanceof Error ? e.message : 'Acknowledge failed');
    }
  };

  const handleStatus = async (id: string, status: AlertStatus) => {
    try {
      await api.updateAlertStatus(user.token, id, status);
      toast.success(`Alert marked as ${status.replace('_', ' ')}`);
      await load();
      onAlertsChanged?.();
    } catch (e) {
      toast.error(e instanceof Error ? e.message : 'Status update failed');
    }
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h2 className="type-display text-2xl font-bold text-[var(--text-primary)]">
            Alert Triage
          </h2>
          <p className="mt-0.5 text-sm text-[var(--text-secondary)]">
            Deduplicated honeytoken alerts linked to correlated insider threat incidents.
          </p>
        </div>

        <button
          type="button"
          onClick={() => void load()}
          className="apple-btn apple-card inline-flex items-center gap-2 px-4 py-2 text-xs font-semibold"
        >
          <RefreshCw className="h-3.5 w-3.5" />
          Refresh
        </button>
      </div>

      {/* Filter Toolbar */}
      <div className="flex flex-wrap items-center justify-between gap-3">
        <SegmentedControl
          layoutId="alerts-filter-pill"
          ariaLabel="Filter alerts by status"
          value={filter}
          onChange={setFilter}
          options={[
            { value: 'all', label: 'All', count: counts.all },
            { value: 'open', label: 'Open', count: counts.open },
            { value: 'acknowledged', label: 'Acknowledged', count: counts.acknowledged },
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
            placeholder="Filter alerts…"
            aria-label="Filter alerts"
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

      <div className="apple-card overflow-hidden">
        <div className="table-wrapper">
          <table className="data-table">
            <thead>
              <tr>
                <th scope="col">Alert</th>
                <th scope="col">Severity</th>
                <th scope="col">Risk Score</th>
                <th scope="col">Hits</th>
                <th scope="col">Status</th>
                <th scope="col">Last Seen</th>
                <th scope="col" className="text-right">
                  Actions
                </th>
              </tr>
            </thead>
            <tbody>
              {filtered.map((a) => (
                <tr key={a.id}>
                  <td>
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="font-semibold text-[var(--text-primary)]">{a.title}</span>
                      {a.synthetic && <SyntheticPill />}
                    </div>
                    <div className="mt-0.5 font-mono text-[11px] text-[var(--text-tertiary)]">
                      {a.dedupe_key}
                      {a.acknowledged_by ? ` · Ack by ${a.acknowledged_by}` : ''}
                    </div>
                  </td>
                  <td>
                    <SeverityBadge severity={a.severity} />
                  </td>
                  <td className="tabular-nums font-mono font-semibold text-[var(--text-primary)]">
                    {a.risk_score.toFixed(1)}
                  </td>
                  <td className="tabular-nums font-mono text-xs text-[var(--text-secondary)]">
                    {a.hit_count}×
                  </td>
                  <td>
                    <StatusBadge status={a.status} />
                  </td>
                  <td className="tabular-nums font-mono text-xs text-[var(--text-secondary)]">
                    {new Date(a.last_seen_utc).toLocaleString()}
                  </td>
                  <td>
                    <div className="flex flex-wrap items-center justify-end gap-1.5">
                      {canMutate && a.status === 'open' && (
                        <button
                          type="button"
                          onClick={() => void handleAck(a.id)}
                          className="apple-btn inline-flex items-center gap-1 rounded-lg bg-[var(--accent)] px-2.5 py-1.5 text-xs font-medium text-white hover:bg-[var(--accent-hover)]"
                        >
                          <CheckCircle2 className="h-3.5 w-3.5" />
                          Acknowledge
                        </button>
                      )}
                      {canMutate && a.status !== 'resolved' && (
                        <button
                          type="button"
                          onClick={() => void handleStatus(a.id, 'resolved')}
                          className="apple-btn inline-flex items-center gap-1 rounded-lg border border-[var(--border-subtle)] bg-[var(--bg-inset)] px-2.5 py-1.5 text-xs font-medium hover:border-[var(--border-strong)]"
                        >
                          <ShieldCheck className="h-3.5 w-3.5 text-emerald-500" />
                          Resolve
                        </button>
                      )}
                      {canMutate && a.status !== 'false_positive' && (
                        <button
                          type="button"
                          onClick={() => void handleStatus(a.id, 'false_positive')}
                          className="apple-btn inline-flex items-center gap-1 rounded-lg border border-[var(--border-subtle)] bg-[var(--bg-inset)] px-2.5 py-1.5 text-xs font-medium hover:border-[var(--border-strong)]"
                        >
                          <XCircle className="h-3.5 w-3.5 text-[var(--amber)]" />
                          FP
                        </button>
                      )}
                      <Link
                        to={`/incidents?id=${encodeURIComponent(a.incident_id)}`}
                        className="apple-btn inline-flex items-center gap-1 rounded-lg border border-[var(--border-subtle)] px-2.5 py-1.5 text-xs font-medium text-[var(--accent)] hover:bg-[var(--accent-soft)]"
                      >
                        Incident
                        <ArrowRight className="h-3 w-3" />
                      </Link>
                    </div>
                  </td>
                </tr>
              ))}
              {!loading && filtered.length === 0 && (
                <tr>
                  <td colSpan={7} className="py-12 text-center text-sm text-[var(--text-secondary)]">
                    No alerts match the current filter.
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}
