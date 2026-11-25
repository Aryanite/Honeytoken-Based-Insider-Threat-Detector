import { useEffect, useState } from 'react';
import {
  Bar,
  BarChart,
  CartesianGrid,
  Legend,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';
import {
  AlertItem,
  AnalyticsSummary,
  AuthUser,
  EnrichedEvent,
  RuleStat,
  TrendBucket,
  api,
} from '../api/client';

export function OverviewPage({ user }: { user: AuthUser }) {
  const [summary, setSummary] = useState<AnalyticsSummary | null>(null);
  const [trends, setTrends] = useState<TrendBucket[]>([]);
  const [rules, setRules] = useState<RuleStat[]>([]);
  const [alerts, setAlerts] = useState<AlertItem[]>([]);
  const [recentEvents, setRecentEvents] = useState<EnrichedEvent[]>([]);
  const [error, setError] = useState<string | null>(null);

  const load = async () => {
    try {
      const [s, tr, rl, al, ev] = await Promise.all([
        api.summary(user.token),
        api.trends(user.token),
        api.ruleStats(user.token),
        api.listAlerts(user.token),
        api.listEnrichedEvents(user.token),
      ]);
      setSummary(s);
      setTrends(tr);
      setRules(rl);
      setAlerts(al.slice(0, 6));
      setRecentEvents(ev.slice(0, 8));
      setError(null);
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Failed to load overview');
    }
  };

  useEffect(() => {
    void load();
    const id = setInterval(() => void load(), 5000);
    return () => clearInterval(id);
  }, [user.token]);

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <h1 className="text-2xl font-bold">Security Overview</h1>
        <button
          type="button"
          onClick={() => void load()}
          className="rounded border px-3 py-2 text-sm font-medium min-h-[44px]"
        >
          Refresh Metrics
        </button>
      </div>

      {summary?.has_synthetic_data && (
        <div
          role="status"
          className="rounded border border-amber-500 bg-amber-500/15 px-4 py-3 text-sm font-medium"
        >
          SYNTHETIC DATA PRESENT: {summary.synthetic_events_24h} of {summary.events_24h} events in the
          last 24h are flagged <code>synthetic=true</code> (simulated telemetry).
        </div>
      )}

      {error && (
        <div role="alert" className="rounded border border-red-500 bg-red-500/10 p-3 text-sm">
          {error}
        </div>
      )}

      <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-4">
        <div className="surface-card p-4">
          <div className="text-xs uppercase tracking-wide opacity-75">Active / Total Tokens</div>
          <div className="mt-1 text-2xl font-bold">
            {summary ? `${summary.active_tokens} / ${summary.total_tokens}` : '—'}
          </div>
        </div>
        <div className="surface-card p-4">
          <div className="text-xs uppercase tracking-wide opacity-75">Events (24h)</div>
          <div className="mt-1 text-2xl font-bold">{summary ? summary.events_24h : '—'}</div>
        </div>
        <div className="surface-card p-4">
          <div className="text-xs uppercase tracking-wide opacity-75">Open Incidents</div>
          <div className="mt-1 text-2xl font-bold">{summary ? summary.open_incidents : '—'}</div>
        </div>
        <div className="surface-card p-4">
          <div className="text-xs uppercase tracking-wide opacity-75">High-Risk Alerts (≥60)</div>
          <div className="mt-1 text-2xl font-bold text-red-500">
            {summary ? summary.high_risk_alerts : '—'}
          </div>
        </div>
      </div>

      <div className="grid grid-cols-1 gap-6 lg:grid-cols-2">
        <figure className="surface-card p-4">
          <figcaption className="mb-3 font-semibold">Event Volume Trend (Real vs Synthetic)</figcaption>
          <div className="h-64 w-full">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={trends}>
                <CartesianGrid strokeDasharray="3 3" opacity={0.3} />
                <XAxis dataKey="bucket" tick={{ fontSize: 11 }} />
                <YAxis allowDecimals={false} />
                <Tooltip />
                <Legend />
                <Bar dataKey="real" name="Real" stackId="a" fill="#0284c7" />
                <Bar dataKey="synthetic" name="Synthetic" stackId="a" fill="#f59e0b" />
              </BarChart>
            </ResponsiveContainer>
          </div>
        </figure>

        <figure className="surface-card p-4">
          <figcaption className="mb-3 font-semibold">Rule Trigger Distribution</figcaption>
          <div className="h-64 w-full">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={rules}>
                <CartesianGrid strokeDasharray="3 3" opacity={0.3} />
                <XAxis dataKey="rule_id" tick={{ fontSize: 11 }} />
                <YAxis allowDecimals={false} />
                <Tooltip />
                <Bar dataKey="hits" name="Rule Hits" fill="#6366f1" />
              </BarChart>
            </ResponsiveContainer>
          </div>
        </figure>
      </div>

      <div className="grid grid-cols-1 gap-6 lg:grid-cols-2">
        <div className="surface-card p-4">
          <h2 className="mb-3 text-lg font-semibold">Recent Alerts</h2>
          <div tabIndex={0} role="region" aria-labelledby="overview-alerts-caption" className="table-wrapper">
            <table className="data-table">
              <caption id="overview-alerts-caption" className="visually-hidden">
                Recent honeytoken alerts
              </caption>
              <thead>
                <tr>
                  <th scope="col">Title</th>
                  <th scope="col">Score</th>
                  <th scope="col">Status</th>
                </tr>
              </thead>
              <tbody>
                {alerts.map((a) => (
                  <tr key={a.id}>
                    <td data-label="Title">
                      {a.title}{' '}
                      {a.synthetic && (
                        <span className="ml-1 rounded bg-amber-500/20 px-1.5 py-0.5 text-xs">
                          SYNTHETIC
                        </span>
                      )}
                    </td>
                    <td data-label="Score">{a.risk_score.toFixed(1)}</td>
                    <td data-label="Status">{a.status}</td>
                  </tr>
                ))}
                {alerts.length === 0 && (
                  <tr>
                    <td colSpan={3}>No alerts recorded yet.</td>
                  </tr>
                )}
              </tbody>
            </table>
          </div>
        </div>

        <div className="surface-card p-4">
          <h2 className="mb-3 text-lg font-semibold">Recent Telemetry</h2>
          <div tabIndex={0} role="region" aria-labelledby="overview-events-caption" className="table-wrapper">
            <table className="data-table">
              <caption id="overview-events-caption" className="visually-hidden">
                Recent ingested events
              </caption>
              <thead>
                <tr>
                  <th scope="col">Identity</th>
                  <th scope="col">Type</th>
                  <th scope="col">Source</th>
                </tr>
              </thead>
              <tbody>
                {recentEvents.map((ev) => (
                  <tr key={ev.id}>
                    <td data-label="Identity">
                      {ev.identity}{' '}
                      {ev.synthetic && (
                        <span className="ml-1 rounded bg-amber-500/20 px-1.5 py-0.5 text-xs">
                          SYNTHETIC
                        </span>
                      )}
                    </td>
                    <td data-label="Type">{ev.event_type}</td>
                    <td data-label="Source">{ev.source}</td>
                  </tr>
                ))}
                {recentEvents.length === 0 && (
                  <tr>
                    <td colSpan={3}>No events ingested yet.</td>
                  </tr>
                )}
              </tbody>
            </table>
          </div>
        </div>
      </div>
    </div>
  );
}
