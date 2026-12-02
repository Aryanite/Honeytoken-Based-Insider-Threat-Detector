import { FormEvent, useCallback, useEffect, useMemo, useState } from 'react';
import { Link, useSearchParams } from 'react-router-dom';
import {
  Activity,
  Pause,
  Play,
  Radio,
  Search,
  Send,
  SlidersHorizontal,
} from 'lucide-react';
import { toast } from 'sonner';
import {
  AuthUser,
  EnrichedEvent,
  type EventSource as TelemetrySource,
  EventType,
  HoneytokenItem,
  IngestResultOut,
  api,
} from '../api/client';
import {
  SeverityBadge,
  SuppressedPill,
  SyntheticPill,
} from '../components/ui/Badge';
import { AppleModal, SegmentedControl } from '../components/ui/MotionPrimitives';

const EVENT_TYPES: EventType[] = [
  'read',
  'open',
  'modify',
  'move',
  'delete',
  'query',
  'http_request',
  'enumerate',
];

const EVENT_SOURCES: TelemetrySource[] = [
  'simulator',
  'api',
  'file_watcher',
  'db_wrapper',
  'web_decoy',
];

export function LiveEventsPage({ user }: { user: AuthUser }) {
  const canMutate = user.role === 'analyst' || user.role === 'admin';
  const [searchParams, setSearchParams] = useSearchParams();

  const [events, setEvents] = useState<EnrichedEvent[]>([]);
  const [tokens, setTokens] = useState<HoneytokenItem[]>([]);
  const [streamStatus, setStreamStatus] = useState<'connecting' | 'sse' | 'polling' | 'paused'>(
    'connecting',
  );
  const [paused, setPaused] = useState(false);
  const [error, setError] = useState<string | null>(null);

  // Filters
  const [synFilter, setSynFilter] = useState<'all' | 'real' | 'synthetic'>('all');
  const [sourceFilter, setSourceFilter] = useState<string>('all');
  const [identityFilter, setIdentityFilter] = useState('');

  // Simulator modal
  const [simOpen, setSimOpen] = useState(false);
  const [simTokenId, setSimTokenId] = useState('');
  const [simEventType, setSimEventType] = useState<EventType>('read');
  const [simIdentity, setSimIdentity] = useState('sim-insider');
  const [simHost, setSimHost] = useState('ws-sim-01');
  const [simIp, setSimIp] = useState('127.0.0.1');
  const [simProcess, setSimProcess] = useState('python3');
  const [simSource, setSimSource] = useState<TelemetrySource>('simulator');
  const [simSynthetic, setSimSynthetic] = useState(true);
  const [simBusy, setSimBusy] = useState(false);
  const [simResult, setSimResult] = useState<IngestResultOut | null>(null);

  const tokenMap = useMemo(() => {
    const m = new Map<string, HoneytokenItem>();
    for (const t of tokens) m.set(t.id, t);
    return m;
  }, [tokens]);

  const loadSnapshot = useCallback(async () => {
    try {
      const tokList = await api.listTokens(user.token);
      setTokens(tokList);

      const useFiltered =
        synFilter !== 'all' || sourceFilter !== 'all' || identityFilter.trim() !== '';

      let evList: EnrichedEvent[];
      if (useFiltered) {
        const raw = await api.listEvents(user.token, {
          limit: 150,
          identity: identityFilter.trim() || undefined,
          source: sourceFilter !== 'all' ? sourceFilter : undefined,
          synthetic:
            synFilter === 'synthetic' ? true : synFilter === 'real' ? false : undefined,
        });
        const map = new Map(tokList.map((t) => [t.id, t]));
        evList = raw.map((ev) => {
          const tok = map.get(ev.token_id);
          return {
            ...ev,
            token_name: tok?.name,
            token_category: tok?.category,
          };
        });
      } else {
        evList = await api.listEnrichedEvents(user.token, 120);
      }

      setEvents(evList);
      setError(null);
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Failed to load telemetry');
    }
  }, [user.token, synFilter, sourceFilter, identityFilter]);

  useEffect(() => {
    void loadSnapshot();
  }, [loadSnapshot]);

  useEffect(() => {
    if (tokens.length > 0 && !simTokenId) {
      const active = tokens.find((t) => t.status === 'active') || tokens[0];
      setSimTokenId(active.id);
    }
  }, [tokens, simTokenId]);

  useEffect(() => {
    if (searchParams.get('sim') === '1' && canMutate) {
      setSimOpen(true);
      setSearchParams({}, { replace: true });
    }
  }, [searchParams, setSearchParams, canMutate]);

  useEffect(() => {
    if (paused) {
      setStreamStatus('paused');
      return;
    }

    const sseUrl = `/api/v1/events/stream?token=${encodeURIComponent(user.token)}`;
    const es = new EventSource(sseUrl);

    es.addEventListener('connected', () => {
      setStreamStatus('sse');
    });

    es.addEventListener('live_event', (msg) => {
      try {
        const parsed = JSON.parse((msg as MessageEvent).data) as EnrichedEvent;
        if (synFilter === 'real' && parsed.synthetic) return;
        if (synFilter === 'synthetic' && !parsed.synthetic) return;
        if (sourceFilter !== 'all' && parsed.source !== sourceFilter) return;
        if (
          identityFilter.trim() &&
          parsed.identity.toLowerCase() !== identityFilter.trim().toLowerCase()
        ) {
          return;
        }
        const tok = tokenMap.get(parsed.token_id);
        const enriched: EnrichedEvent = {
          ...parsed,
          token_name: parsed.token_name || tok?.name,
          token_category: parsed.token_category || tok?.category,
        };
        setEvents((prev) => [enriched, ...prev.filter((p) => p.id !== enriched.id)].slice(0, 150));
      } catch {
        // ignore parse failure
      }
    });

    es.onerror = () => {
      setStreamStatus('polling');
    };

    const pollId = setInterval(() => {
      void loadSnapshot();
    }, 4000);

    return () => {
      es.close();
      clearInterval(pollId);
    };
  }, [user.token, paused, synFilter, sourceFilter, identityFilter, tokenMap, loadSnapshot]);

  const handleSimulateSubmit = async (e: FormEvent) => {
    e.preventDefault();
    if (!simTokenId) {
      toast.error('Create a honeytoken first before simulating an event.');
      return;
    }
    setSimBusy(true);
    try {
      const res = await api.ingestEvent(user.token, {
        token_id: simTokenId,
        event_type: simEventType,
        identity: simIdentity.trim() || 'sim-insider',
        host_id: simHost.trim() || undefined,
        source_ip: simIp.trim() || undefined,
        process: simProcess.trim() || undefined,
        source: simSource,
        synthetic: simSynthetic,
      });
      setSimResult(res);
      toast.success(`Event ingested (${res.severity_band} · score ${res.risk_score.toFixed(1)})`);
      await loadSnapshot();
    } catch (err) {
      toast.error(err instanceof Error ? err.message : 'Simulation failed');
    } finally {
      setSimBusy(false);
    }
  };

  const hasSynthetic = events.some((e) => e.synthetic);

  return (
    <div className="space-y-6">
      {/* Header */}
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <div className="flex items-center gap-3">
            <h2 className="type-display text-2xl font-bold text-[var(--text-primary)]">
              Live Telemetry
            </h2>
            <span className="inline-flex items-center gap-1.5 rounded-full border border-[var(--border-subtle)] bg-[var(--bg-elevated)] px-2.5 py-1 text-[11px] font-medium">
              <Radio
                className={`h-3 w-3 ${
                  streamStatus === 'sse'
                    ? 'text-emerald-500 animate-pulse'
                    : streamStatus === 'paused'
                      ? 'text-[var(--text-tertiary)]'
                      : 'text-[var(--amber)]'
                }`}
              />
              {streamStatus === 'sse'
                ? 'SSE Stream Live'
                : streamStatus === 'polling'
                  ? 'Polling Fallback'
                  : streamStatus === 'paused'
                    ? 'Stream Paused'
                    : 'Connecting…'}
            </span>
          </div>
          <p className="mt-0.5 text-sm text-[var(--text-secondary)]">
            Real-time honeytoken interaction feed via Server-Sent Events with server-side filters.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2.5">
          <button
            type="button"
            onClick={() => setPaused((p) => !p)}
            className="apple-btn apple-card inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-semibold"
          >
            {paused ? <Play className="h-3.5 w-3.5" /> : <Pause className="h-3.5 w-3.5" />}
            {paused ? 'Resume Stream' : 'Pause Stream'}
          </button>

          {canMutate && (
            <button
              type="button"
              onClick={() => {
                setSimResult(null);
                setSimOpen(true);
              }}
              className="apple-btn inline-flex items-center gap-1.5 rounded-xl bg-[var(--accent)] px-4 py-2 text-xs font-semibold text-white shadow-sm hover:bg-[var(--accent-hover)]"
            >
              <Send className="h-3.5 w-3.5" />
              Simulate Event
            </button>
          )}
        </div>
      </div>

      {/* Filters */}
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="flex flex-wrap items-center gap-2.5">
          <SegmentedControl
            layoutId="events-syn-pill"
            ariaLabel="Filter events by synthetic status"
            value={synFilter}
            onChange={setSynFilter}
            options={[
              { value: 'all', label: 'All Telemetry' },
              { value: 'real', label: 'Real Only' },
              { value: 'synthetic', label: 'Synthetic Only' },
            ]}
          />

          <div className="inline-flex items-center gap-1.5">
            <SlidersHorizontal className="h-3.5 w-3.5 text-[var(--text-tertiary)]" />
            <select
              aria-label="Filter by source"
              value={sourceFilter}
              onChange={(e) => setSourceFilter(e.target.value)}
              className="apple-input px-2.5 py-1.5 text-xs font-medium"
            >
              <option value="all">All Sources</option>
              {EVENT_SOURCES.map((s) => (
                <option key={s} value={s}>
                  {s}
                </option>
              ))}
            </select>
          </div>
        </div>

        <div className="relative w-full sm:w-64">
          <Search className="pointer-events-none absolute left-3 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-[var(--text-tertiary)]" />
          <input
            type="search"
            value={identityFilter}
            onChange={(e) => setIdentityFilter(e.target.value)}
            placeholder="Exact identity filter…"
            aria-label="Filter by identity"
            className="apple-input w-full py-2 pl-8 pr-3 text-xs"
          />
        </div>
      </div>

      {hasSynthetic && (
        <div
          role="status"
          className="rounded-2xl border border-amber-500/30 bg-amber-500/10 px-4 py-3 text-xs font-medium text-amber-700 dark:text-[var(--amber)]"
        >
          Rows labeled <strong>SYNTHETIC</strong> originated from test simulations (
          <code className="font-mono">synthetic=true</code>).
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

      {/* Events Table */}
      <div className="apple-card overflow-hidden">
        <div className="table-wrapper">
          <table className="data-table">
            <thead>
              <tr>
                <th scope="col">Time</th>
                <th scope="col">Token / Category</th>
                <th scope="col">Event Type</th>
                <th scope="col">Identity</th>
                <th scope="col">Host</th>
                <th scope="col">Severity</th>
                <th scope="col">Rules / Source</th>
              </tr>
            </thead>
            <tbody>
              {events.map((ev) => (
                <tr key={ev.id}>
                  <td className="tabular-nums font-mono text-xs text-[var(--text-secondary)]">
                    {new Date(ev.ts_utc).toLocaleTimeString()}
                  </td>
                  <td>
                    <div className="font-medium text-[var(--text-primary)]">
                      {ev.token_name || ev.token_id.slice(0, 8)}
                    </div>
                    <div className="font-mono text-[11px] text-[var(--text-tertiary)]">
                      {ev.token_category || 'token'}
                    </div>
                  </td>
                  <td>
                    <span className="rounded-md bg-[var(--bg-inset)] px-2 py-0.5 font-mono text-xs">
                      {ev.event_type}
                    </span>
                  </td>
                  <td>
                    <div className="flex flex-wrap items-center gap-1.5 font-medium">
                      <span>{ev.identity}</span>
                      {ev.synthetic && <SyntheticPill />}
                      {ev.suppressed && <SuppressedPill />}
                    </div>
                  </td>
                  <td className="font-mono text-xs text-[var(--text-secondary)]">
                    {ev.host_id || '—'}
                  </td>
                  <td>
                    {ev.severity_band ? (
                      <div className="flex items-center gap-1.5">
                        <SeverityBadge severity={ev.severity_band} />
                        {ev.risk_score !== undefined && (
                          <span className="tabular-nums font-mono text-xs text-[var(--text-secondary)]">
                            {ev.risk_score.toFixed(0)}
                          </span>
                        )}
                      </div>
                    ) : (
                      <span className="text-xs text-[var(--text-tertiary)]">Recorded</span>
                    )}
                  </td>
                  <td className="font-mono text-xs text-[var(--text-secondary)]">
                    {ev.rules_fired && ev.rules_fired.length > 0
                      ? ev.rules_fired.join(', ')
                      : ev.source}
                  </td>
                </tr>
              ))}
              {events.length === 0 && (
                <tr>
                  <td colSpan={7} className="py-12 text-center text-sm text-[var(--text-secondary)]">
                    <Activity className="mx-auto mb-2 h-5 w-5 text-[var(--text-tertiary)]" />
                    Waiting for honeytoken telemetry…
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      </div>

      {/* Simulator Modal */}
      <AppleModal
        open={simOpen}
        onClose={() => setSimOpen(false)}
        title="Simulate Honeytoken Telemetry"
        subtitle="Dispatch a controlled event through POST /api/v1/events to test rules & scoring"
        maxWidthClass="max-w-lg"
      >
        <form onSubmit={handleSimulateSubmit} className="space-y-4">
          <div className="space-y-1.5">
            <label htmlFor="sim-tok" className="block text-xs font-medium text-[var(--text-secondary)]">
              Target Honeytoken
            </label>
            <select
              id="sim-tok"
              required
              value={simTokenId}
              onChange={(e) => setSimTokenId(e.target.value)}
              className="apple-input w-full px-3 py-2 text-sm"
            >
              {tokens.length === 0 && <option value="">No tokens available</option>}
              {tokens.map((t) => (
                <option key={t.id} value={t.id}>
                  {t.name} ({t.token_type} · {t.status})
                </option>
              ))}
            </select>
          </div>

          <div className="grid grid-cols-2 gap-3">
            <div className="space-y-1.5">
              <label htmlFor="sim-type" className="block text-xs font-medium text-[var(--text-secondary)]">
                Event Type
              </label>
              <select
                id="sim-type"
                value={simEventType}
                onChange={(e) => setSimEventType(e.target.value as EventType)}
                className="apple-input w-full px-3 py-2 font-mono text-xs"
              >
                {EVENT_TYPES.map((t) => (
                  <option key={t} value={t}>
                    {t}
                  </option>
                ))}
              </select>
            </div>

            <div className="space-y-1.5">
              <label htmlFor="sim-src" className="block text-xs font-medium text-[var(--text-secondary)]">
                Source
              </label>
              <select
                id="sim-src"
                value={simSource}
                onChange={(e) => setSimSource(e.target.value as TelemetrySource)}
                className="apple-input w-full px-3 py-2 font-mono text-xs"
              >
                {EVENT_SOURCES.map((s) => (
                  <option key={s} value={s}>
                    {s}
                  </option>
                ))}
              </select>
            </div>
          </div>

          <div className="grid grid-cols-2 gap-3">
            <div className="space-y-1.5">
              <label htmlFor="sim-id" className="block text-xs font-medium text-[var(--text-secondary)]">
                Identity
              </label>
              <input
                id="sim-id"
                required
                value={simIdentity}
                onChange={(e) => setSimIdentity(e.target.value)}
                className="apple-input w-full px-3 py-2 font-mono text-xs"
              />
            </div>

            <div className="space-y-1.5">
              <label htmlFor="sim-host" className="block text-xs font-medium text-[var(--text-secondary)]">
                Host ID
              </label>
              <input
                id="sim-host"
                value={simHost}
                onChange={(e) => setSimHost(e.target.value)}
                className="apple-input w-full px-3 py-2 font-mono text-xs"
              />
            </div>

            <div className="space-y-1.5">
              <label htmlFor="sim-ip" className="block text-xs font-medium text-[var(--text-secondary)]">
                Source IP
              </label>
              <input
                id="sim-ip"
                value={simIp}
                onChange={(e) => setSimIp(e.target.value)}
                className="apple-input w-full px-3 py-2 font-mono text-xs"
              />
            </div>

            <div className="space-y-1.5">
              <label htmlFor="sim-proc" className="block text-xs font-medium text-[var(--text-secondary)]">
                Process
              </label>
              <input
                id="sim-proc"
                value={simProcess}
                onChange={(e) => setSimProcess(e.target.value)}
                className="apple-input w-full px-3 py-2 font-mono text-xs"
              />
            </div>
          </div>

          <label className="apple-inset flex items-center justify-between px-3.5 py-2.5 text-xs font-medium">
            <span>Mark event as synthetic (recommended for tests)</span>
            <input
              type="checkbox"
              checked={simSynthetic}
              onChange={(e) => setSimSynthetic(e.target.checked)}
              className="h-4 w-4 accent-[var(--accent)]"
            />
          </label>

          {simResult && (
            <div className="rounded-xl border border-emerald-500/30 bg-emerald-500/10 p-3 text-xs space-y-1">
              <div className="font-semibold text-[var(--text-primary)]">
                Ingest Result: {simResult.severity_band} ({simResult.risk_score.toFixed(1)})
              </div>
              <div className="font-mono text-[11px] text-[var(--text-secondary)]">
                Rules fired: {simResult.rules_fired.join(', ') || 'None'}
              </div>
              <Link
                to={`/incidents?id=${encodeURIComponent(simResult.incident_id)}`}
                onClick={() => setSimOpen(false)}
                className="inline-block font-semibold text-[var(--accent)] underline"
              >
                Inspect correlated incident →
              </Link>
            </div>
          )}

          <div className="flex justify-end gap-2 pt-1">
            <button
              type="button"
              onClick={() => setSimOpen(false)}
              className="apple-btn rounded-xl border border-[var(--border-subtle)] px-4 py-2 text-xs font-medium"
            >
              Close
            </button>
            <button
              type="submit"
              disabled={simBusy || tokens.length === 0}
              className="apple-btn rounded-xl bg-[var(--accent)] px-4 py-2 text-xs font-semibold text-white hover:bg-[var(--accent-hover)]"
            >
              {simBusy ? 'Sending…' : 'Send Telemetry'}
            </button>
          </div>
        </form>
      </AppleModal>
    </div>
  );
}
