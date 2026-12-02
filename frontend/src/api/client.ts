export type UserRole = 'admin' | 'analyst' | 'viewer';

export type TokenType = 'file_decoy' | 'credential_file' | 'db_decoy' | 'web_decoy';
export type TokenCategory =
  | 'file_decoy'
  | 'financial_file'
  | 'credential_file'
  | 'db_decoy'
  | 'web_decoy';
export type EventType =
  | 'read'
  | 'open'
  | 'modify'
  | 'move'
  | 'delete'
  | 'query'
  | 'http_request'
  | 'enumerate';
export type EventSource = 'file_watcher' | 'db_wrapper' | 'web_decoy' | 'api' | 'simulator';
export type IncidentStatus = 'open' | 'investigating' | 'resolved' | 'false_positive';
export type AlertStatus = 'open' | 'acknowledged' | 'resolved' | 'false_positive';

export interface AuthUser {
  username: string;
  role: UserRole;
  token: string;
  user_id?: string | null;
}

export interface HealthResponse {
  status: string;
  service?: string;
  version: string;
  ts_utc: string;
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
  token_type: TokenType;
  category: string;
  status: string;
  sensitivity: number;
  marker_id: string;
  artifact_preview: string;
  expires_at: string | null;
  created_by: string;
  created_at: string;
}

export interface DeploymentOut {
  id: string;
  token_id: string;
  target_type: string;
  target_path: string;
  host_id: string;
  assigned_identity: string | null;
  status: string;
  deployed_at: string;
}

export interface EnrichedEvent {
  id: string;
  ts_utc: string;
  source_ts?: string | null;
  token_id: string;
  token_name?: string;
  token_category?: string;
  event_type: string;
  identity: string;
  host_id: string | null;
  source_ip?: string | null;
  process?: string | null;
  source: string;
  synthetic: boolean;
  suppressed: boolean;
  suppression_reason?: string | null;
  raw_hash?: string;
  severity_band?: string;
  risk_score?: number;
  rules_fired?: string[];
}

export interface IngestResultOut {
  event_id: string;
  incident_id: string;
  alert_id: string | null;
  risk_score: number;
  severity_band: string;
  rules_fired: string[];
}

export interface IncidentSummary {
  id: string;
  identity: string;
  host_id: string | null;
  status: IncidentStatus | string;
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
    source_ts?: string | null;
    token_id: string;
    event_type: string;
    identity: string;
    host_id: string | null;
    source_ip?: string | null;
    process?: string | null;
    source: string;
    synthetic: boolean;
    suppressed: boolean;
    suppression_reason?: string | null;
    raw_hash?: string;
  }>;
  rule_hits: Array<{
    id: string;
    event_id: string;
    rule_id: string;
    rule_name: string;
    severity: string;
    details?: Record<string, unknown>;
    ts_utc: string;
  }>;
  notes: Array<{
    id: string;
    incident_id: string;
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
  status: AlertStatus | string;
  dedupe_key: string;
  hit_count: number;
  first_seen_utc: string;
  last_seen_utc: string;
  acknowledged_by: string | null;
  acknowledged_at: string | null;
  synthetic: boolean;
  created_at: string;
}

export interface UserItem {
  id: string;
  username: string;
  role: UserRole;
  is_active: boolean;
}

export interface CollectorKeyItem {
  id: string;
  name: string;
  key_id: string;
  is_active: boolean;
}

export interface CollectorKeyCreated extends CollectorKeyItem {
  secret_hmac: string;
}

export interface AuditEntry {
  id: number;
  ts_utc: string;
  actor: string;
  actor_role: string;
  action: string;
  resource_type: string;
  resource_id: string;
  details: Record<string, unknown>;
  prev_hash: string;
  entry_hash: string;
}

export interface AuditVerifyOut {
  valid: boolean;
  total_entries: number;
  broken_at_id: number | null;
  reason: string | null;
}

export interface AllSettingsOut {
  default: Record<string, unknown>;
  detection_rules: Record<string, unknown>;
  scoring: Record<string, unknown>;
  runtime: {
    pseudonymize: boolean;
    retention_days: number;
    sandbox_roots: string[];
  };
  overrides: Record<string, string>;
}

let unauthorizedHandler: (() => void) | null = null;

export function setUnauthorizedHandler(handler: (() => void) | null) {
  unauthorizedHandler = handler;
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

  if (resp.status === 401 && token && unauthorizedHandler) {
    unauthorizedHandler();
  }

  if (!resp.ok) {
    let msg = `HTTP ${resp.status}`;
    try {
      const err = await resp.json();
      if (err?.detail) {
        msg = typeof err.detail === 'string' ? err.detail : JSON.stringify(err.detail);
      }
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
  // System & Auth
  health: () => request<HealthResponse>('/health', null),
  ping: () => request<{ pong: string }>('/api/v1/ping', null),
  login: (username: string, password: string) =>
    request<{ access_token: string; username: string; role: UserRole }>('/api/v1/auth/login', null, {
      method: 'POST',
      body: JSON.stringify({ username, password }),
    }),
  me: (t: string) => request<{ username: string; role: UserRole; user_id: string | null }>('/api/v1/auth/me', t),

  // Analytics
  summary: (t: string) => request<AnalyticsSummary>('/api/v1/analytics/summary', t),
  trends: (t: string) => request<TrendBucket[]>('/api/v1/analytics/trends', t),
  ruleStats: (t: string) => request<RuleStat[]>('/api/v1/analytics/rules', t),

  // Honeytokens
  listTokens: (t: string) => request<HoneytokenItem[]>('/api/v1/honeytokens', t),
  createToken: (
    t: string,
    body: {
      name: string;
      token_type: TokenType;
      category?: TokenCategory;
      expires_at?: string | null;
      metadata?: Record<string, unknown>;
    },
  ) =>
    request<HoneytokenItem>('/api/v1/honeytokens', t, {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  deployToken: (
    t: string,
    id: string,
    body: { target_path: string; host_id: string; assigned_identity?: string },
  ) =>
    request<DeploymentOut>(`/api/v1/honeytokens/${id}/deploy`, t, {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  activateToken: (t: string, id: string) =>
    request<HoneytokenItem>(`/api/v1/honeytokens/${id}/activate`, t, { method: 'POST' }),
  deactivateToken: (t: string, id: string) =>
    request<HoneytokenItem>(`/api/v1/honeytokens/${id}/deactivate`, t, { method: 'POST' }),
  deleteToken: (t: string, id: string) =>
    request<{ deleted: string; files_wiped: number }>(`/api/v1/honeytokens/${id}`, t, {
      method: 'DELETE',
    }),
  expireSweep: (t: string) =>
    request<{ expired: number }>('/api/v1/honeytokens/expire-sweep', t, { method: 'POST' }),
  queryDbDecoy: (
    t: string,
    body: { record_key: string; identity?: string; host_id?: string; synthetic?: boolean },
  ) =>
    request<{ found: boolean; record_key?: string; ingest?: IngestResultOut }>(
      '/api/v1/honeytokens/db-decoy/query',
      t,
      { method: 'POST', body: JSON.stringify(body) },
    ),
  triggerWebDecoy: (markerId: string, identity?: string) =>
    request<{ status: string; notice: string; reference: string }>(`/decoy/${markerId}`, null, {
      method: 'GET',
      headers: identity ? { 'X-Decoy-Identity': identity } : undefined,
    }),

  // Events
  listEnrichedEvents: (t: string, limit = 120) =>
    request<EnrichedEvent[]>(`/api/v1/events/enriched?limit=${limit}`, t),
  listEvents: (
    t: string,
    params?: { limit?: number; identity?: string; source?: string; synthetic?: boolean | null },
  ) => {
    const qs = new URLSearchParams();
    if (params?.limit) qs.set('limit', String(params.limit));
    if (params?.identity) qs.set('identity', params.identity);
    if (params?.source) qs.set('source', params.source);
    if (params?.synthetic !== undefined && params?.synthetic !== null) {
      qs.set('synthetic', String(params.synthetic));
    }
    const suffix = qs.toString() ? `?${qs.toString()}` : '';
    return request<EnrichedEvent[]>(`/api/v1/events${suffix}`, t);
  },
  ingestEvent: (
    t: string,
    body: {
      token_id: string;
      event_type: EventType;
      identity: string;
      host_id?: string;
      source_ip?: string;
      process?: string;
      source?: EventSource;
      synthetic: boolean;
      details?: Record<string, unknown>;
    },
  ) =>
    request<IngestResultOut>('/api/v1/events', t, {
      method: 'POST',
      body: JSON.stringify({ source: 'simulator', ...body }),
    }),

  // Alerts
  listAlerts: (t: string, statusFilter?: string) => {
    const qs = statusFilter && statusFilter !== 'all' ? `?status_filter=${encodeURIComponent(statusFilter)}` : '';
    return request<AlertItem[]>(`/api/v1/alerts${qs}`, t);
  },
  ackAlert: (t: string, id: string) =>
    request<AlertItem>(`/api/v1/alerts/${id}/ack`, t, { method: 'POST' }),
  updateAlertStatus: (t: string, id: string, status: AlertStatus) =>
    request<AlertItem>(`/api/v1/alerts/${id}/status`, t, {
      method: 'PATCH',
      body: JSON.stringify({ status }),
    }),

  // Incidents
  listIncidents: (t: string, statusFilter?: string) => {
    const qs = statusFilter && statusFilter !== 'all' ? `?status_filter=${encodeURIComponent(statusFilter)}` : '';
    return request<IncidentSummary[]>(`/api/v1/incidents${qs}`, t);
  },
  getIncident: (t: string, id: string) => request<IncidentDetail>(`/api/v1/incidents/${id}`, t),
  updateIncidentStatus: (t: string, id: string, status: IncidentStatus) =>
    request<IncidentSummary>(`/api/v1/incidents/${id}/status`, t, {
      method: 'PATCH',
      body: JSON.stringify({ status }),
    }),
  addNote: (t: string, id: string, body: string, is_false_positive_tag: boolean) =>
    request(`/api/v1/incidents/${id}/notes`, t, {
      method: 'POST',
      body: JSON.stringify({ body, is_false_positive_tag }),
    }),
  exportIncident: (t: string, id: string, fmt: 'json' | 'markdown') =>
    request<string | IncidentDetail>(`/api/v1/incidents/${id}/export?fmt=${fmt}`, t),

  // Admin: Users, Collector Keys, Audit, Settings
  listUsers: (t: string) => request<UserItem[]>('/api/v1/auth/users', t),
  createUser: (t: string, body: { username: string; password: string; role: UserRole }) =>
    request<UserItem>('/api/v1/auth/users', t, { method: 'POST', body: JSON.stringify(body) }),
  updateUser: (t: string, id: string, body: { role?: UserRole; is_active?: boolean }) =>
    request<UserItem>(`/api/v1/auth/users/${id}`, t, {
      method: 'PATCH',
      body: JSON.stringify(body),
    }),

  listCollectorKeys: (t: string) => request<CollectorKeyItem[]>('/api/v1/auth/collector-keys', t),
  createCollectorKey: (t: string, name: string) =>
    request<CollectorKeyCreated>('/api/v1/auth/collector-keys', t, {
      method: 'POST',
      body: JSON.stringify({ name }),
    }),
  rotateCollectorKey: (t: string, id: string) =>
    request<CollectorKeyCreated>(`/api/v1/auth/collector-keys/${id}/rotate`, t, {
      method: 'POST',
    }),

  listAudit: (t: string, limit = 150) => request<AuditEntry[]>(`/api/v1/audit?limit=${limit}`, t),
  verifyAudit: (t: string) => request<AuditVerifyOut>('/api/v1/audit/verify', t, { method: 'POST' }),

  getSettings: (t: string) => request<AllSettingsOut>('/api/v1/settings', t),
  updateRules: (t: string, rules_config: Record<string, unknown>) =>
    request<{ updated: boolean; rules: Record<string, unknown> }>('/api/v1/settings/rules', t, {
      method: 'PUT',
      body: JSON.stringify({ rules_config }),
    }),
  runRetention: (t: string, retentionDays?: number) => {
    const qs = retentionDays !== undefined ? `?retention_days=${retentionDays}` : '';
    return request<{ deleted_events: number; retention_days: number; cutoff_utc: string }>(
      `/api/v1/settings/retention-run${qs}`,
      t,
      { method: 'POST' },
    );
  },
};
