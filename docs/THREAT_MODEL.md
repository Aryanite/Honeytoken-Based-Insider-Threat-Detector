# HITD Threat Model (STRIDE-Lite & Attacker Evasion)

## 1. Assets & Trust Boundaries
- **Assets**: Honeytoken artifacts & markers, SQLite WAL database (events, incidents, users, collector HMAC secrets, audit log), JWT signing key, sandbox directories, and detection/scoring YAML configs.
- **Actors**: Legitimate employees, automated services (backups/scanners), malicious insiders, authorized red-teamers, SOC analysts/viewers, platform administrators.
- **Trust Boundaries**:
  1. Untrusted filesystem/HTTP/DB decoy surfaces → Collectors / Web Decoy endpoint.
  2. External Collectors → `POST /api/v1/events` (HMAC-SHA256 + timestamp replay boundary).
  3. Browser Dashboard → REST/SSE API (JWT + 3-role RBAC boundary).
  4. Backend Deployer → Host Filesystem (`resolve_confined_sandbox_path` sandbox boundary).

## 2. STRIDE-Lite Analysis

| Category | Threat | Mitigation in HITD | Residual Risk |
|---|---|---|---|
| **Spoofing** | Forged ingestion events from rogue process | `POST /api/v1/events` requires analyst/admin JWT or HMAC-SHA256 collector key + ±300s timestamp | Compromised host with collector secret can still send spoofed `identity` fields |
| **Tampering** | Altering historical audit records or incident evidence | `audit_log` is append-only and SHA-256 hash-chained (`verify_audit_chain`); SQLite parameterized queries prevent SQLi | An attacker with OS root/DB write access could truncate the entire DB file; external log shipping is future work |
| **Repudiation** | Insider or rogue admin denies creating/deleting tokens or changing rules | All login, token, incident, user, key, rule, and retention actions append signed-chain entries to `audit_log` | Local OS `watchdog` lacks per-UID attribution (`KNOWN_LIMITATIONS.md`) |
| **Information Disclosure** | Real credentials leaked inside decoy files or JWT secret exposed | `tokens/safety.py` enforces synthetic markers (`AKIAHITDFAKE`, `.invalid`), discards ephemeral JWT signing keys, checks forbidden secrets | Misconfigured admin setting weak `HITD_JWT_SECRET` in `.env` |
| **Denial of Service** | Event flood / oversized payloads exhausting memory or DB | `HITD_MAX_EVENT_BYTES` (16 KB), web decoy 4 KB cap, per-actor/IP rate limiters, retention purge | Single-process `asyncio.Queue` can saturate under extreme sustained flood (>10k events/s) |
| **Elevation of Privilege** | Viewer creating tokens or analyst modifying users/rules; path traversal on deploy | Server-side `require_roles()` on every endpoint; `resolve_confined_sandbox_path()` blocks `..`, null bytes, and symlink escapes | Compromised admin credentials grant full platform control |

## 3. Attacker Evasion & Deception Layer Risks
1. **Decoy Recognition**: Sophisticated insiders who inspect file contents may recognize `AKIAHITDFAKE` or `.invalid` domains and avoid touching or using the decoy. *Mitigation*: Pair synthetic markers with realistic naming (`Q4 Payroll`, `.env`); keep safety invariant strict so decoys never contain real credentials.
2. **Alert Fatigue / Timing Manipulation**: An insider could space touches beyond `incident_window_minutes` (60 min) to avoid `R2`/`R3`/`R4` correlation bonuses. *Mitigation*: `R1` still records every touch and high-sensitivity tokens (`credential_file`, `db_decoy`) with `R5` still cross the alert threshold.
3. **Collector Tampering**: A privileged insider on the endpoint may stop `watchdog` or remove decoy files (`delete` event fires before removal completes unless process kills collector first). *Mitigation*: Health checks and external OS audit collectors (`auditd`/`fanotify`/eBPF) are documented future work.
