import { useEffect, useState } from 'react';
import { AuthUser, EnrichedEvent, HoneytokenItem, api } from '../api/client';

export function LiveEventsPage({ user }: { user: AuthUser }) {
  const [events, setEvents] = useState<EnrichedEvent[]>([]);
  const [tokens, setTokens] = useState<HoneytokenItem[]>([]);
  const [streamStatus, setStreamStatus] = useState<'connecting' | 'sse' | 'polling'>('connecting');
  const [error, setError] = useState<string | null>(null);

  const loadSnapshot = async () => {
    try {
      const [evList, tokList] = await Promise.all([
        api.listEnrichedEvents(user.token),
        api.listTokens(user.token),
      ]);
      setEvents(evList);
      setTokens(tokList);
      setError(null);
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Failed to load events');
    }
  };

  useEffect(() => {
    void loadSnapshot();

    const sseUrl = `/api/v1/events/stream?token=${encodeURIComponent(user.token)}`;
    const es = new EventSource(sseUrl);

    es.addEventListener('connected', () => {
      setStreamStatus('sse');
    });

    es.addEventListener('live_event', (msg) => {
      try {
        const parsed = JSON.parse((msg as MessageEvent).data) as EnrichedEvent;
        setEvents((prev) => [parsed, ...prev.filter((p) => p.id !== parsed.id)].slice(0, 150));
      } catch {
        // ignore parse errors
      }
    });

    es.onerror = () => {
      setStreamStatus('polling');
    };

    const pollId = setInterval(() => {
      void loadSnapshot();
    }, 3000);

    return () => {
      es.close();
      clearInterval(pollId);
    };
  }, [user.token]);

  const simulateTouch = async () => {
    const active = tokens.find((t) => t.status === 'active') || tokens[0];
    if (!active) {
      setError('Create/deploy a token first to simulate an event.');
      return;
    }
    try {
      await api.ingestSyntheticEvent(user.token, {
        token_id: active.id,
        event_type: 'read',
        identity: 'sim-insider',
        host_id: 'ws-sim-01',
        synthetic: true,
      });
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Simulation failed');
    }
  };

  const hasSynthetic = events.some((e) => e.synthetic);

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-2xl font-bold">Live Events</h1>
          <p className="text-sm opacity-75">
            Transport:{' '}
            <span className="font-mono font-semibold">
              {streamStatus === 'sse'
                ? 'SSE Live Stream'
                : streamStatus === 'polling'
                  ? '3s Polling Fallback'
                  : 'Connecting...'}
            </span>
          </p>
        </div>

        {(user.role === 'analyst' || user.role === 'admin') && (
          <button
            type="button"
            onClick={() => void simulateTouch()}
            className="rounded border px-3 py-2 text-sm font-medium min-h-[44px]"
          >
            Send Synthetic Test Event
          </button>
        )}
      </div>

      {hasSynthetic && (
        <div role="status" className="rounded border border-amber-500 bg-amber-500/15 p-3 text-sm">
          Rows marked <strong>SYNTHETIC</strong> originated from simulated runs (<code>synthetic=true</code>).
        </div>
      )}

      {error && (
        <div role="alert" className="rounded border border-red-500 bg-red-500/10 p-3 text-sm">
          {error}
        </div>
      )}

      <div className="surface-card p-4">
        <div tabIndex={0} role="region" aria-labelledby="live-events-caption" className="table-wrapper">
          <table className="data-table">
            <caption id="live-events-caption" className="visually-hidden">
              Live honeytoken event stream
            </caption>
            <thead>
              <tr>
                <th scope="col">Time (UTC)</th>
                <th scope="col">Category</th>
                <th scope="col">Identity</th>
                <th scope="col">Host</th>
                <th scope="col">Severity</th>
                <th scope="col">Rules / Origin</th>
              </tr>
            </thead>
            <tbody>
              {events.map((ev) => (
                <tr key={ev.id}>
                  <td data-label="Time (UTC)" className="font-mono text-xs">
                    {new Date(ev.ts_utc).toLocaleTimeString()}
                  </td>
                  <td data-label="Category">{ev.token_category || 'file_decoy'}</td>
                  <td data-label="Identity">
                    {ev.identity}{' '}
                    {ev.synthetic && (
                      <span className="rounded bg-amber-500/20 px-1.5 py-0.5 text-xs font-semibold">
                        SYNTHETIC
                      </span>
                    )}
                    {ev.suppressed && (
                      <span className="ml-1 rounded bg-slate-500/20 px-1.5 py-0.5 text-xs">
                        SUPPRESSED
                      </span>
                    )}
                  </td>
                  <td data-label="Host">{ev.host_id || '—'}</td>
                  <td data-label="Severity">{ev.severity_band || 'Recorded'}</td>
                  <td data-label="Rules / Origin" className="text-xs">
                    {ev.rules_fired && ev.rules_fired.length > 0
                      ? ev.rules_fired.join(', ')
                      : ev.source}
                  </td>
                </tr>
              ))}
              {events.length === 0 && (
                <tr>
                  <td colSpan={6}>Waiting for events...</td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}
