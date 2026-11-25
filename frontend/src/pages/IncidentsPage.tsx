import { FormEvent, useEffect, useState } from 'react';
import { AuthUser, IncidentDetail, IncidentSummary, api } from '../api/client';

export function IncidentsPage({ user }: { user: AuthUser }) {
  const canMutate = user.role === 'analyst' || user.role === 'admin';
  const [incidents, setIncidents] = useState<IncidentSummary[]>([]);
  const [selected, setSelected] = useState<IncidentDetail | null>(null);
  const [noteBody, setNoteBody] = useState('');
  const [isFp, setIsFp] = useState(false);
  const [exportPreview, setExportPreview] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  const loadList = async () => {
    try {
      const list = await api.listIncidents(user.token);
      setIncidents(list);
      if (list.length > 0 && !selected) {
        setSelected(await api.getIncident(user.token, list[0].id));
      }
      setError(null);
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Failed to load incidents');
    }
  };

  useEffect(() => {
    void loadList();
  }, [user.token]);

  const selectIncident = async (id: string) => {
    try {
      setSelected(await api.getIncident(user.token, id));
      setExportPreview(null);
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Failed to load incident detail');
    }
  };

  const handleStatusChange = async (status: string) => {
    if (!selected) return;
    await api.updateIncidentStatus(user.token, selected.id, status);
    await loadList();
    setSelected(await api.getIncident(user.token, selected.id));
  };

  const handleAddNote = async (e: FormEvent) => {
    e.preventDefault();
    if (!selected || !noteBody.trim()) return;
    await api.addNote(user.token, selected.id, noteBody.trim(), isFp);
    setNoteBody('');
    setIsFp(false);
    await loadList();
    setSelected(await api.getIncident(user.token, selected.id));
  };

  const handleExport = async (fmt: 'json' | 'markdown') => {
    if (!selected) return;
    const content = await api.exportIncident(user.token, selected.id, fmt);
    setExportPreview(typeof content === 'string' ? content : JSON.stringify(content, null, 2));
  };

  return (
    <div className="space-y-6">
      <h1 className="text-2xl font-bold">Incidents</h1>

      {error && (
        <div role="alert" className="rounded border border-red-500 bg-red-500/10 p-3 text-sm">
          {error}
        </div>
      )}

      <div className="grid grid-cols-1 gap-6 lg:grid-cols-3">
        <div className="surface-card p-4">
          <h2 className="mb-3 font-semibold">Correlated Incidents ({incidents.length})</h2>
          <ul className="space-y-2">
            {incidents.map((inc) => (
              <li key={inc.id}>
                <button
                  type="button"
                  onClick={() => void selectIncident(inc.id)}
                  className={`w-full rounded border p-3 text-left text-sm ${
                    selected?.id === inc.id ? 'border-sky-500 bg-sky-500/10' : ''
                  }`}
                >
                  <div className="flex items-center justify-between font-semibold">
                    <span>{inc.identity}</span>
                    <span>
                      {inc.risk_score.toFixed(1)} ({inc.severity_band})
                    </span>
                  </div>
                  <div className="mt-1 text-xs opacity-75">
                    Status: {inc.status} | Confidence: {inc.confidence}
                    {inc.synthetic ? ' | SYNTHETIC' : ''}
                  </div>
                </button>
              </li>
            ))}
            {incidents.length === 0 && <li className="text-sm opacity-75">No incidents yet.</li>}
          </ul>
        </div>

        <div className="surface-card space-y-5 p-4 lg:col-span-2">
          {!selected ? (
            <p className="text-sm opacity-75">Select an incident to inspect timeline and explanations.</p>
          ) : (
            <>
              <div className="flex flex-wrap items-center justify-between gap-3 border-b pb-3">
                <div>
                  <h2 className="text-lg font-bold">
                    {selected.identity} — Score {selected.risk_score.toFixed(1)} ({selected.severity_band})
                  </h2>
                  <p className="text-xs opacity-75">
                    ID: {selected.id} | Confidence: {selected.confidence} (heuristic) | Status: {selected.status}
                  </p>
                </div>

                <div className="flex flex-wrap gap-2">
                  <button
                    type="button"
                    onClick={() => void handleExport('markdown')}
                    className="rounded border px-3 py-1.5 text-xs min-h-[36px]"
                  >
                    Export MD
                  </button>
                  <button
                    type="button"
                    onClick={() => void handleExport('json')}
                    className="rounded border px-3 py-1.5 text-xs min-h-[36px]"
                  >
                    Export JSON
                  </button>
                </div>
              </div>

              {canMutate && (
                <div className="flex flex-wrap items-center gap-2">
                  <span className="text-xs font-semibold uppercase">Workflow:</span>
                  {(['open', 'investigating', 'resolved', 'false_positive'] as const).map((st) => (
                    <button
                      key={st}
                      type="button"
                      onClick={() => void handleStatusChange(st)}
                      className={`rounded border px-2.5 py-1 text-xs min-h-[36px] ${
                        selected.status === st ? 'bg-sky-600 text-white' : ''
                      }`}
                    >
                      {st}
                    </button>
                  ))}
                </div>
              )}

              <div className="grid grid-cols-1 gap-4 md:grid-cols-2">
                <div>
                  <h3 className="mb-2 text-sm font-semibold">Risk Score Factors</h3>
                  <ul className="space-y-1 text-xs">
                    {selected.explanation.map((f, idx) => (
                      <li key={idx} className="rounded border p-2">
                        <span className="font-mono font-semibold">{f.factor}</span> ({f.value}): +
                        {f.contribution}
                      </li>
                    ))}
                  </ul>
                </div>

                <div>
                  <h3 className="mb-2 text-sm font-semibold">Alternative Explanations (Non-Malicious)</h3>
                  <ul className="list-disc space-y-1 pl-5 text-xs">
                    {selected.alternative_explanations.map((alt, idx) => (
                      <li key={idx}>{alt}</li>
                    ))}
                  </ul>
                </div>
              </div>

              <div>
                <h3 className="mb-2 text-sm font-semibold">
                  Evidence Timeline ({selected.events.length} events, {selected.rule_hits.length} rule hits)
                </h3>
                <ul className="space-y-1 text-xs">
                  {selected.events.map((ev) => (
                    <li key={ev.id} className="rounded border p-2 font-mono">
                      {ev.ts_utc} | {ev.event_type} | source={ev.source} | token={ev.token_id}
                    </li>
                  ))}
                </ul>
              </div>

              <div>
                <h3 className="mb-2 text-sm font-semibold">Analyst Notes</h3>
                <ul className="mb-3 space-y-1 text-xs">
                  {selected.notes.map((n) => (
                    <li key={n.id} className="rounded border p-2">
                      <strong>{n.author}</strong>: {n.body}{' '}
                      {n.is_false_positive_tag && (
                        <span className="rounded bg-amber-500/20 px-1 py-0.5">FP</span>
                      )}
                    </li>
                  ))}
                </ul>

                {canMutate && (
                  <form onSubmit={handleAddNote} className="space-y-2">
                    <label htmlFor="inc-note" className="block text-xs font-medium">
                      Add Investigation Note
                    </label>
                    <textarea
                      id="inc-note"
                      name="note"
                      required
                      value={noteBody}
                      onChange={(e) => setNoteBody(e.target.value)}
                      className="w-full rounded border p-2 text-sm bg-transparent"
                      rows={2}
                    />
                    <div className="flex items-center justify-between">
                      <label className="flex items-center gap-2 text-xs">
                        <input
                          type="checkbox"
                          checked={isFp}
                          onChange={(e) => setIsFp(e.target.checked)}
                        />
                        Tag as False Positive
                      </label>
                      <button
                        type="submit"
                        className="rounded bg-sky-600 px-3 py-1.5 text-xs font-semibold text-white min-h-[36px]"
                      >
                        Save Note
                      </button>
                    </div>
                  </form>
                )}
              </div>

              {exportPreview && (
                <div>
                  <h3 className="mb-1 text-sm font-semibold">Export Preview</h3>
                  <pre className="max-h-56 overflow-auto rounded border p-3 text-xs">{exportPreview}</pre>
                </div>
              )}
            </>
          )}
        </div>
      </div>
    </div>
  );
}
