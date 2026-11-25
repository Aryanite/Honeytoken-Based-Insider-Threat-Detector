# HITD Architecture

## 1. Overview & Design Principles
The **Honeytoken Insider Threat Detector (HITD)** is a lightweight, single-process, defensive deception and detection platform. Every architectural choice prioritizes auditability, minimal infrastructure (SQLite WAL + in-process `asyncio.Queue`), deterministic explainability, and strict token safety invariants.

## 2. System Components
- **Backend API (`backend/app/main.py`)**: FastAPI application managing lifespan startup/shutdown, SQLite WAL initialization, initial admin bootstrap, `watchdog` observer, and the background ingestion worker.
- **Token Generators & Safety (`backend/app/tokens/`)**:
  - `generators.py`: Produces 4 synthetic token types (`file_decoy`, `credential_file`, `db_decoy`, `web_decoy`).
  - `safety.py`: Enforces allowlist-inverse regex checks (rejecting real credential prefixes/headers and non-reserved domains) and sandbox root path confinement (`resolve_confined_sandbox_path`).
  - `deployer.py`: Deploys artifacts strictly inside configured sandbox directories and provides zero-overwrite secure deletion.
- **Collectors (`backend/app/collectors/`)**:
  - `file_watcher.py`: Event-driven `watchdog` observer pushing filesystem touches via `loop.call_soon_threadsafe` to `asyncio.Queue`.
  - `db_decoy_wrapper.py`: Local SQLite `db_decoy_records` table and parameterized query wrapper emitting `query` events.
  - `web_decoy.py`: Local-only `/decoy/{marker_id}` HTTP endpoint with rate limiting (30 req/min), body cap (4 KB), zero redirects, and zero outbound requests.
- **Universal Detection Pipeline (`backend/app/pipeline/` + `backend/app/services/ingest_service.py`)**:
  `raw event → validate/sanitize/pseudonymize → store (events) → suppression label → rules (R1..R6) → sliding-window correlation → bounded risk score → alert dedupe & upsert → notify (console + webhook) + SSE broadcast`.
- **Security & Audit (`backend/app/core/security.py`, `backend/app/services/audit_service.py`)**:
  - Argon2id password hashing + HS256 JWTs + 3-role RBAC (`admin`, `analyst`, `viewer`).
  - HMAC-SHA256 collector authentication (`X-Collector-Key`, `X-Collector-Timestamp`, `X-Collector-Signature`) with ±300s replay protection.
  - Hash-chained append-only `audit_log` verified via `POST /api/v1/audit/verify` or `scripts/verify_audit.py`.
- **Dashboard (`frontend/`)**: 5-page React + TypeScript + Tailwind + Recharts SPA consuming REST APIs and `/api/v1/events/stream` SSE with a 3-second polling fallback.

## 3. Data Flow Diagram
```
[File Watcher / DB Wrapper / Web Decoy / Simulator / External Collector]
                                 │
                                 ▼
              POST /api/v1/events  or  asyncio.Queue
                                 │
                                 ▼
        Validate, Sanitize, Pseudonymize (optional), Store in SQLite
                                 │
                                 ▼
      Evaluate Suppression ─► Rules R1..R6 ─► Correlate Incident (60m)
                                 │
                                 ▼
      Re-Score Incident (0..100 + Explanations) ─► Dedupe & Upsert Alert
                                 │
                                 ▼
             Console Log + Webhook + SSE Live Stream ─► React UI
```

## 4. Database Schema
Core tables in `backend/app/db/models.py` (plus `db_decoy_records` in `db_decoy_wrapper.py`):
`users`, `collector_keys`, `honeytokens`, `deployments`, `events` (indexed on `(token_id, ts_utc)` and `(identity, ts_utc)`), `incidents`, `incident_events`, `rule_hits`, `risk_assessments`, `alerts`, `notes`, `audit_log` (hash-chained), `settings`.

## 5. Alert & Incident Lifecycle
1. **Event ingested** → correlated to open/investigating incident for `(identity, optional host)` within `incident_window_minutes` (60 min).
2. **Alert created/deduped** when `risk_score >= alert_threshold_score` (25.0) using key `{incident_id}:{token_id}` inside `dedupe_window_minutes` (10 min).
3. **Analyst triage**: acknowledge alert (`POST /api/v1/alerts/{id}/ack`), add notes / false-positive tag (`POST /api/v1/incidents/{id}/notes`), transition status (`open → investigating → resolved | false_positive`), export JSON/Markdown.
