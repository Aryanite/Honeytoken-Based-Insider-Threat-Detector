import { useCallback, useEffect, useState } from 'react';
import { Link } from 'react-router-dom';
import {
  Bar,
  BarChart,
  CartesianGrid,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';
import {
  Activity,
  AlertTriangle,
  ArrowUpRight,
  CheckCircle2,
  KeyRound,
  RefreshCw,
  ShieldAlert,
} from 'lucide-react';
import { toast } from 'sonner';
import {
  AlertItem,
  AnalyticsSummary,
  AuthUser,
  EnrichedEvent,
  RuleStat,
  TrendBucket,
  api,
} from '../api/client';
import { SeverityBadge, StatusBadge, SyntheticPill } from '../components/ui/Badge';

function AppleChartTooltip({
  active,
  payload,
  label,
}: {
  active?: boolean;
  payload?: Array<{ name: string; value: number; color: string }>;
  label?: string;
}) {
  if (!active || !payload || payload.length === 0) return null;
  return (
    <div className="apple-glass rounded-xl px-3 py-2 text-xs shadow-[var(--shadow-floating)]">
      <div className="mb-1 font-mono text-[11px] font-semibold text-[var(--text-primary)]">
        {label}
      </div>
      <div className="space-y-0.5">
        {payload.map((entry) => (
          <div key={entry.name} className="flex items-center justify-between gap-4">
            <span className="flex items-center gap-1.5 text-[var(--text-secondary)]">
              <span className="h-2 w-2 rounded-full" style={{ backgroundColor: entry.color }} />
              {entry.name}
            </span>
            <span className="tabular-nums font-semibold text-[var(--text-primary)]">
              {entry.value}
            </span>
          </div>
        ))}
      </div>
    </div>
  );
}

export function OverviewPage({
  user,
  onSummaryChange,
}: {
  user: AuthUser;
  onSummaryChange?: (s: AnalyticsSummary) => void;
}) {
  const canMutate = user.role === 'analyst' || user.role === 'admin';
  const [summary, setSummary] = useState<AnalyticsSummary | null>(null);
  const [trends, setTrends] = useState<TrendBucket[]>([]);
  const [rules, setRules] = useState<RuleStat[]>([]);
  const [alerts, setAlerts] = useState<AlertItem[]>([]);
  const [recentEvents, setRecentEvents] = useState<EnrichedEvent[]>([]);
  const [loading, setLoading] = useState(true);
  const [refreshing, setRefreshing] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const load = useCallback(
    async (manual = false) => {
      if (manual) setRefreshing(true);
      try {
        const [s, tr, rl, al, ev] = await Promise.all([
          api.summary(user.token),
          api.trends(user.token),
          api.ruleStats(user.token),
          api.listAlerts(user.token),
          api.listEnrichedEvents(user.token, 12),
        ]);
        setSummary(s);
        onSummaryChange?.(s);
        setTrends(tr);
        setRules(rl);
        setAlerts(al.slice(0, 6));
        setRecentEvents(ev.slice(0, 8));
        setError(null);
      } catch (e) {
        setError(e instanceof Error ? e.message : 'Failed to load security overview');
      } finally {
        setLoading(false);
        setRefreshing(false);
      }
    },
    [user.token, onSummaryChange],
  );

  useEffect(() => {
    void load();
    const id = setInterval(() => void load(), 5000);
    return () => clearInterval(id);
  }, [load]);

  const handleQuickAck = async (alertId: string) => {
    try {
      await api.ackAlert(user.token, alertId);
      toast.success('Alert acknowledged');
      await load();
    } catch (e) {
      toast.error(e instanceof Error ? e.message : 'Failed to acknowledge alert');
    }
  };

  const kpis = [
    {
      label: 'Active / Total Tokens',
      value: summary ? `${summary.active_tokens} / ${summary.total_tokens}` : '—',
      icon: KeyRound,
      tone: 'text-[var(--accent)] bg-[var(--accent-soft)]',
      to: '/honeytokens',
    },
    {
      label: 'Telemetry (24h)',
      value: summary ? String(summary.events_24h) : '—',
      sub: summary && summary.synthetic_events_24h > 0 ? `${summary.synthetic_events_24h} synthetic` : 'All real',
      icon: Activity,
      tone: 'text-emerald-600 dark:text-[var(--green)] bg-emerald-500/12',
      to: '/events',
    },
    {
      label: 'Open Incidents',
      value: summary ? String(summary.open_incidents) : '—',
      icon: ShieldAlert,
      tone: 'text-[var(--orange)] bg-orange-500/12',
      to: '/incidents',
    },
    {
      label: 'High-Risk Alerts (≥60)',
      value: summary ? String(summary.high_risk_alerts) : '—',
      sub: summary ? `${summary.open_alerts} open total` : undefined,
      icon: AlertTriangle,
      tone: 'text-[var(--red)] bg-red-500/12',
      to: '/alerts',
    },
  ];

  return (
    <div className="space-y-6">
      {/* Header Row */}
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h2 className="type-display text-2xl font-bold text-[var(--text-primary)]">
            Security Posture
          </h2>
          <p className="mt-0.5 text-sm text-[var(--text-secondary)]">
            Real-time deception telemetry, deterministic rule hits, and correlated insider risk.
          </p>
        </div>

        <button
          type="button"
          onClick={() => void load(true)}
          disabled={refreshing}
          className="apple-btn apple-card inline-flex items-center gap-2 px-4 py-2 text-xs font-semibold text-[var(--text-primary)] hover:bg-[var(--bg-hover)]"
        >
          <RefreshCw className={`h-3.5 w-3.5 ${refreshing ? 'animate-spin' : ''}`} />
          {refreshing ? 'Refreshing…' : 'Refresh'}
        </button>
      </div>

      {summary?.has_synthetic_data && (
        <div
          role="status"
          className="flex flex-wrap items-center justify-between gap-3 rounded-2xl border border-amber-500/30 bg-amber-500/10 px-4 py-3 text-xs font-medium text-amber-700 dark:text-[var(--amber)]"
        >
          <span>
            <strong>Synthetic Telemetry Present:</strong> {summary.synthetic_events_24h} of{' '}
            {summary.events_24h} events in the past 24h are flagged{' '}
            <code className="rounded bg-amber-500/15 px-1 py-0.5 font-mono">synthetic=true</code>.
          </span>
          <Link to="/events" className="underline hover:opacity-80">
            Inspect stream →
          </Link>
        </div>
      )}

      {error && (
        <div
          role="alert"
          className="rounded-2xl border border-red-500/30 bg-red-500/10 px-4 py-3 text-sm text-[var(--red)]"
        >
          {error}
        </div>
      )}

      {/* Bento KPI Row */}
      <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 xl:grid-cols-4">
        {kpis.map((kpi) => {
          const Icon = kpi.icon;
          return (
            <Link
              key={kpi.label}
              to={kpi.to}
              className="apple-card apple-btn group flex flex-col justify-between p-5 hover:border-[var(--border-strong)]"
            >
              <div className="flex items-center justify-between">
                <span className="text-xs font-medium text-[var(--text-secondary)]">{kpi.label}</span>
                <span className={`flex h-8 w-8 items-center justify-center rounded-xl ${kpi.tone}`}>
                  <Icon className="h-4 w-4" />
                </span>
              </div>
              <div className="mt-4 flex items-end justify-between">
                <div>
                  <div className="tabular-nums type-display text-3xl font-bold text-[var(--text-primary)]">
                    {loading && !summary ? '…' : kpi.value}
                  </div>
                  {kpi.sub && (
                    <div className="mt-1 text-[11px] text-[var(--text-secondary)]">{kpi.sub}</div>
                  )}
                </div>
                <ArrowUpRight className="h-4 w-4 text-[var(--text-tertiary)] transition-transform group-hover:translate-x-0.5 group-hover:-translate-y-0.5" />
              </div>
            </Link>
          );
        })}
      </div>

      {/* Charts */}
      <div className="grid grid-cols-1 gap-6 lg:grid-cols-2">
        <figure className="apple-card p-5">
          <div className="mb-4 flex items-center justify-between">
            <div>
              <figcaption className="type-heading text-sm font-semibold text-[var(--text-primary)]">
                Event Volume Trend
              </figcaption>
              <p className="text-xs text-[var(--text-secondary)]">Real vs synthetic hourly buckets</p>
            </div>
            <div className="flex items-center gap-3 text-[11px] text-[var(--text-secondary)]">
              <span className="flex items-center gap-1.5">
                <span className="h-2 w-2 rounded-full bg-[var(--accent)]" /> Real
              </span>
              <span className="flex items-center gap-1.5">
                <span className="h-2 w-2 rounded-full bg-[#ff9f0a]" /> Synthetic
              </span>
            </div>
          </div>

          <div className="h-64 w-full">
            {trends.length === 0 ? (
              <div className="flex h-full items-center justify-center text-xs text-[var(--text-tertiary)]">
                No event buckets recorded yet.
              </div>
            ) : (
              <ResponsiveContainer width="100%" height="100%">
                <BarChart data={trends} margin={{ top: 4, right: 8, left: -16, bottom: 0 }}>
                  <CartesianGrid strokeDasharray="3 3" stroke="var(--border-subtle)" vertical={false} />
                  <XAxis
                    dataKey="bucket"
                    tick={{ fontSize: 10, fill: 'var(--text-tertiary)' }}
                    tickFormatter={(v: string) => v.slice(11)}
                    axisLine={false}
                    tickLine={false}
                  />
                  <YAxis
                    allowDecimals={false}
                    tick={{ fontSize: 11, fill: 'var(--text-tertiary)' }}
                    axisLine={false}
                    tickLine={false}
                  />
                  <Tooltip content={<AppleChartTooltip />} cursor={{ fill: 'var(--bg-hover)' }} />
                  <Bar dataKey="real" name="Real" stackId="a" fill="var(--accent)" radius={[0, 0, 4, 4]} />
                  <Bar
                    dataKey="synthetic"
                    name="Synthetic"
                    stackId="a"
                    fill="#ff9f0a"
                    radius={[4, 4, 0, 0]}
                  />
                </BarChart>
              </ResponsiveContainer>
            )}
          </div>
        </figure>

        <figure className="apple-card p-5">
          <div className="mb-4">
            <figcaption className="type-heading text-sm font-semibold text-[var(--text-primary)]">
              Deterministic Rule Hits
            </figcaption>
            <p className="text-xs text-[var(--text-secondary)]">
              Triggered detection rules across correlated events
            </p>
          </div>
          <div className="h-64 w-full">
            {rules.length === 0 ? (
              <div className="flex h-full items-center justify-center text-xs text-[var(--text-tertiary)]">
                No rule hits recorded yet.
              </div>
            ) : (
              <ResponsiveContainer width="100%" height="100%">
                <BarChart data={rules} margin={{ top: 4, right: 8, left: -16, bottom: 0 }}>
                  <CartesianGrid strokeDasharray="3 3" stroke="var(--border-subtle)" vertical={false} />
                  <XAxis
                    dataKey="rule_id"
                    tick={{ fontSize: 11, fill: 'var(--text-tertiary)' }}
                    axisLine={false}
                    tickLine={false}
                  />
                  <YAxis
                    allowDecimals={false}
                    tick={{ fontSize: 11, fill: 'var(--text-tertiary)' }}
                    axisLine={false}
                    tickLine={false}
                  />
                  <Tooltip content={<AppleChartTooltip />} cursor={{ fill: 'var(--bg-hover)' }} />
                  <Bar dataKey="hits" name="Hits" fill="#af52de" radius={[6, 6, 0, 0]} />
                </BarChart>
              </ResponsiveContainer>
            )}
          </div>
        </figure>
      </div>

      {/* Bottom Tables */}
      <div className="grid grid-cols-1 gap-6 lg:grid-cols-2">
        {/* Recent Alerts */}
        <section className="apple-card overflow-hidden">
          <div className="flex items-center justify-between border-b border-[var(--border-subtle)] px-5 py-4">
            <h3 className="type-heading text-sm font-semibold text-[var(--text-primary)]">
              Recent Alerts
            </h3>
            <Link to="/alerts" className="text-xs font-medium text-[var(--accent)] hover:underline">
              View all →
            </Link>
          </div>
          <div className="divide-y divide-[var(--border-subtle)]">
            {alerts.map((a) => (
              <div
                key={a.id}
                className="flex items-center justify-between gap-3 px-5 py-3.5 hover:bg-[var(--bg-hover)]"
              >
                <div className="min-w-0 flex-1">
                  <div className="flex flex-wrap items-center gap-2">
                    <Link
                      to={`/incidents?id=${encodeURIComponent(a.incident_id)}`}
                      className="truncate text-sm font-medium text-[var(--text-primary)] hover:text-[var(--accent)]"
                    >
                      {a.title}
                    </Link>
                    {a.synthetic && <SyntheticPill />}
                  </div>
                  <div className="mt-1 flex flex-wrap items-center gap-2 text-xs text-[var(--text-secondary)]">
                    <SeverityBadge severity={a.severity} />
                    <span className="tabular-nums font-mono">Score {a.risk_score.toFixed(1)}</span>
                    <StatusBadge status={a.status} />
                  </div>
                </div>
                {canMutate && a.status === 'open' && (
                  <button
                    type="button"
                    onClick={() => void handleQuickAck(a.id)}
                    className="apple-btn shrink-0 inline-flex items-center gap-1 rounded-lg border border-[var(--border-subtle)] bg-[var(--bg-inset)] px-2.5 py-1.5 text-xs font-medium text-[var(--text-primary)] hover:border-[var(--border-strong)]"
                  >
                    <CheckCircle2 className="h-3.5 w-3.5 text-[var(--accent)]" />
                    Ack
                  </button>
                )}
              </div>
            ))}
            {alerts.length === 0 && (
              <div className="px-5 py-10 text-center text-xs text-[var(--text-tertiary)]">
                No alerts recorded yet.
              </div>
            )}
          </div>
        </section>

        {/* Recent Telemetry */}
        <section className="apple-card overflow-hidden">
          <div className="flex items-center justify-between border-b border-[var(--border-subtle)] px-5 py-4">
            <h3 className="type-heading text-sm font-semibold text-[var(--text-primary)]">
              Recent Telemetry
            </h3>
            <Link to="/events" className="text-xs font-medium text-[var(--accent)] hover:underline">
              Live stream →
            </Link>
          </div>
          <div className="table-wrapper">
            <table className="data-table">
              <thead>
                <tr>
                  <th scope="col">Identity</th>
                  <th scope="col">Event</th>
                  <th scope="col">Source</th>
                </tr>
              </thead>
              <tbody>
                {recentEvents.map((ev) => (
                  <tr key={ev.id}>
                    <td>
                      <div className="flex flex-wrap items-center gap-1.5 font-medium">
                        <span>{ev.identity}</span>
                        {ev.synthetic && <SyntheticPill />}
                      </div>
                      {ev.token_name && (
                        <div className="text-[11px] text-[var(--text-tertiary)]">{ev.token_name}</div>
                      )}
                    </td>
                    <td>
                      <span className="rounded-md bg-[var(--bg-inset)] px-2 py-0.5 font-mono text-xs">
                        {ev.event_type}
                      </span>
                    </td>
                    <td className="text-xs text-[var(--text-secondary)]">{ev.source}</td>
                  </tr>
                ))}
                {recentEvents.length === 0 && (
                  <tr>
                    <td colSpan={3} className="py-10 text-center text-xs text-[var(--text-tertiary)]">
                      No events ingested yet.
                    </td>
                  </tr>
                )}
              </tbody>
            </table>
          </div>
        </section>
      </div>
    </div>
  );
}
