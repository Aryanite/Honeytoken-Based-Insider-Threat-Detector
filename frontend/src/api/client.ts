export type UserRole = 'admin' | 'analyst' | 'viewer';

export interface AuthUser {
  username: string;
  role: UserRole;
  token: string;
}

export interface AnalyticsSummary {
  total_tokens: number;
  active_tokens: number;
  events_24h: number;
  synthetic_events_24h: number;
  has_synthetic_data: boolean;
  open_incidents: number;
  high_risk_alerts: number;
  open_alerts: number;
}

export interface TrendBucket {
  bucket: string;
  total: number;
  synthetic: number;
  real: number;
}

export interface RuleStat {
  rule_id: string;
  rule_name: string;
  hits: number;
}

export interface HoneytokenItem {
  id: string;
  name: string;
  token_type: 'file_decoy' | 'credential_file' | 'db_decoy' | 'web_decoy';
  category: string;
  status: string;
  sensitivity: number;
  marker_id: string;
  artifact_preview: string;
  expires_at: string | null;
  created_by: string;
  created_at: string;
}

export interface EnrichedEvent {
  id: string;
  ts_utc: string;
  token_id: string;
  token_name?: string;
  token_category?: string;
  event_type: string;
  identity: string;
  host_id: string | null;
  source: string;
  synthetic: boolean;
  suppressed: boolean;
  severity_band?: string;
  risk_score?: number;
  rules_fired?: string[];
}

export interface IncidentSummary {
  id: string;
  identity: string;
  host_id: string | null;
  status: string;
  first_seen_utc: string;
  last_seen_utc: string;
  risk_score: number;
  severity_band: string;
  confidence: string;
  suppressed: boolean;
  synthetic: boolean;
}

export interface IncidentDetail extends IncidentSummary {
  explanation: Array<{ factor: string; value: string; contribution: number }>;
  alternative_explanations: string[];
  events: Array<{
    id: string;
    ts_utc: string;
    token_id: string;
    event_type: string;
    identity: string;
    host_id: string | null;
    source: string;
    synthetic: boolean;
    suppressed: boolean;
  }>;
  rule_hits: Array<{
    id: string;
    event_id: string;
    rule_id: string;
    rule_name: string;
    severity: string;
    ts_utc: string;
  }>;
  notes: Array<{
    id: string;
    author: string;
    body: string;
    is_false_positive_tag: boolean;
    created_at: string;
  }>;
}

export interface AlertItem {
  id: string;
  incident_id: string;
  token_id: string;
  title: string;
  severity: string;
  risk_score: number;
  status: string;
  hit_count: number;
  last_seen_utc: string;
  synthetic: boolean;
}

export interface AuditEntry {
  id: number;
  ts_utc: string;
  actor: string;
  actor_role: string;
  action: string;
  resource_type: string;
  resource_id: string;
  prev_hash: string;
  entry_hash: string;
}

async function request<T>(path: string, token: string | null, init?: RequestInit): Promise<T> {
  const headers = new Headers(init?.headers || {});
  if (token) {
    headers.set('Authorization', `Bearer ${token}`);
  }
  if (init?.body && !headers.has('Content-Type')) {
    headers.set('Content-Type', 'application/json');
  }
  const resp = await fetch(path, { ...init, headers });
  if (!resp.ok) {
    let msg = `HTTP ${resp.status}`;
    try {
      const err = await resp.json();
      if (err?.detail) msg = String(err.detail);
    } catch {
      // ignore json parse failure
    }
    throw new Error(msg);
  }
  const ct = resp.headers.get('content-type') || '';
  if (ct.includes('application/json')) {
    return (await resp.json()) as T;
  }
  return (await resp.text()) as unknown as T;
}

export const api = {
  login: (username: string, password: string) =>
    request<{ access_token: string; username: string; role: UserRole }>('/api/v1/auth/login', null, {
      method: 'POST',
      body: JSON.stringify({ username, password }),
    }),

  health: () => request<{ status: string; version: string; ts_utc: string }>('/health', null),
  summary: (t: string) => request<AnalyticsSummary>('/api/v1/analytics/summary', t),
  trends: (t: string) => request<TrendBucket[]>('/api/v1/analytics/trends', t),
  ruleStats: (t: string) => request<RuleStat[]>('/api/v1/analytics/rules', t),

  listTokens: (t: string) => request<HoneytokenItem[]>('/api/v1/honeytokens', t),
  createToken: (t: string, body: { name: string; token_type: string; category?: string }) =>
    request<HoneytokenItem>('/api/v1/honeytokens', t, { method: 'POST', body: JSON.stringify(body) }),
  deployToken: (t: string, id: string, body: { target_path: string; host_id: string; assigned_identity?: string }) =>
    request('/api/v1/honeytokens/' + id + '/deploy', t, { method: 'POST', body: JSON.stringify(body) }),
  activateToken: (t: string, id: string) =>
    request('/api/v1/honeytokens/' + id + '/activate', t, { method: 'POST' }),
  deactivateToken: (t: string, id: string) =>
    request('/api/v1/honeytokens/' + id + '/deactivate', t, { method: 'POST' }),
  deleteToken: (t: string, id: string) =>
    request('/api/v1/honeytokens/' + id, t, { method: 'DELETE' }),

  listEnrichedEvents: (t: string) => request<EnrichedEvent[]>('/api/v1/events/enriched?limit=100', t),
  ingestSyntheticEvent: (t: string, body: { token_id: string; event_type: string; identity: string; host_id: string; synthetic: boolean }) =>
    request('/api/v1/events', t, { method: 'POST', body: JSON.stringify({ ...body, source: 'simulator' }) }),

  listAlerts: (t: string) => request<AlertItem[]>('/api/v1/alerts', t),
  ackAlert: (t: string, id: string) => request('/api/v1/alerts/' + id + '/ack', t, { method: 'POST' }),

  listIncidents: (t: string) => request<IncidentSummary[]>('/api/v1/incidents', t),
  getIncident: (t: string, id: string) => request<IncidentDetail>('/api/v1/incidents/' + id, t),
  updateIncidentStatus: (t: string, id: string, status: string) =>
    request('/api/v1/incidents/' + id + '/status', t, { method: 'PATCH', body: JSON.stringify({ status }) }),
  addNote: (t: string, id: string, body: string, is_false_positive_tag: boolean) =>
    request('/api/v1/incidents/' + id + '/notes', t, {
      method: 'POST',
      body: JSON.stringify({ body, is_false_positive_tag }),
    }),
  exportIncident: (t: string, id: string, fmt: 'json' | 'markdown') =>
    request<string>(`/api/v1/incidents/${id}/export?fmt=${fmt}`, t),

  listUsers: (t: string) => request<Array<{ id: string; username: string; role: UserRole; is_active: boolean }>>('/api/v1/auth/users', t),
  createUser: (t: string, body: { username: string; password: string; role: UserRole }) =>
    request('/api/v1/auth/users', t, { method: 'POST', body: JSON.stringify(body) }),
  listAudit: (t: string) => request<AuditEntry[]>('/api/v1/audit?limit=100', t),
  verifyAudit: (t: string) => request<{ valid: boolean; total_entries: number; broken_at_id: number | null; reason: string | null }>('/api/v1/audit/verify', t, { method: 'POST' }),
  getSettings: (t: string) => request<Record<string, unknown>>('/api/v1/settings', t),
  runRetention: (t: string) => request<{ deleted_events: number; retention_days: number }>('/api/v1/settings/retention-run', t, { method: 'POST' }),
};
