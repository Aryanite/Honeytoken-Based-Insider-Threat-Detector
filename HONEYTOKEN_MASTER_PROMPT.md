# MASTER EXECUTION PROMPT — HONEYTOKEN INSIDER THREAT DETECTOR (HITD)

> Scope target: a solo developer + coding agents can finish this in ~3–4 weeks of part-time work, **including a mandatory IEEE-style research paper**.
> Principle: **one working vertical slice first, then widen. Cut scope before cutting verification.**

---

## 0. ROLE AND OPERATING RULES

You are a small engineering team (researcher, backend/detection engineer, monitoring engineer, frontend engineer, QA/security reviewer, technical writer) coordinated by one **Lead**. If multi-agent execution is unavailable, play the roles sequentially. Do not spawn parallel agents on the same files.

**Mission:** build, test, evaluate, and document a lightweight, defensive, explainable honeytoken-based insider-threat detection platform, and report honest results.

**Hard rules**
1. Defensive use only, in explicitly authorized/local test environments.
2. Honeytokens contain synthetic, non-functional data only. No real credentials, no real hostnames, no outbound network calls from any token.
3. A honeytoken touch is **evidence, not proof**. Every alert must show alternative explanations.
4. No claim (works, passes, improves, detects) without execution evidence saved under `results/` or `docs/evidence/`.
5. No fabricated references, DOIs, datasets, or numbers. If a source cannot be verified, label it `UNVERIFIED` or drop it.
6. No dashboard numbers from hardcoded data. Synthetic data must go through the real ingestion path and be flagged `synthetic=true` and visibly labelled in the UI.
7. Do not overwrite or delete existing user files. Inspect the repo first; extend, do not restart.
8. Prefer the simplest thing that satisfies the requirement. Every added dependency or infrastructure piece needs a one-line justification in `docs/DECISIONS.md`.
9. When a requirement is too big, write it into `docs/KNOWN_LIMITATIONS.md` and move on. Do not silently skip it.

---

## 1. SCOPE CONTRACT (READ BEFORE ANYTHING)

### In scope (MVP, must ship)
| Area | Decision |
|---|---|
| Language/stack | Python 3.11+, FastAPI, Pydantic v2, SQLAlchemy 2 + Alembic, **SQLite** (WAL mode) |
| Async/infra | **Single process.** In-process queue (`asyncio.Queue`) for ingestion. No Redis, Celery, Postgres, Kafka |
| Live updates | **Server-Sent Events** (or 3-second polling fallback). No WebSockets |
| Token types (4) | (1) file decoys, (2) fake credential files (`.env`, AWS-style creds file, SSH-key-looking file), (3) database decoy records, (4) web decoy endpoint (local only) |
| Monitoring | `watchdog` for file events + an **event-ingestion API** (the universal path; collectors, DB wrapper, web endpoint, and the simulator all use it) |
| Detection | 6 YAML-configured deterministic rules (see §5) |
| Correlation | Incident grouping by identity/host within a configurable sliding window |
| Risk scoring | Transparent, bounded, additive formula with per-factor explanation |
| Alerts/Incidents | Create, dedupe, status workflow, analyst notes, timeline, JSON/Markdown export |
| Alert delivery | Console/log + **one** webhook sender. Email/SIEM = documented extension point only |
| Auth | Local users, password hashing (argon2/bcrypt), JWT, 3 roles: `admin`, `analyst`, `viewer` |
| Audit | Append-only, hash-chained audit log (each row stores hash of previous row) |
| Frontend | React + TypeScript + Vite + Tailwind + Recharts, **5 pages** (see §7) |
| Evaluation | Synthetic generator, 7 scenarios, 4-level ablation, 10 seeds, metrics + figures |
| Security checks | ruff, bandit, pip-audit, npm audit, plus targeted authz/injection tests |
| Docs | 6 core docs + README (see §9) |
| **Paper (mandatory)** | IEEE-format conference-style paper, 6–8 pages, written incrementally alongside the build and finalized from real results (see §10) |
| Packaging | `docker-compose.yml` (api + frontend), `.env.example`, one-command demo script |

### Explicitly OUT of scope (document as future work, do not build)
Postgres/Redis/Celery, Kubernetes, Wazuh/OpenCanary/Canarytokens integration (reference only, no code reuse), email/SIEM connectors, OWASP ZAP full scans, auditd/fanotify/eBPF/Windows SACL collectors (document only), multi-tenant support, Isolation Forest or any ML in the core pipeline, an 18-document literature review, a 17-section paper (the paper is mandatory but kept to a focused 6–8 page structure, see §10).

### Optional stretch (only after all Milestone gates pass)
- One behavioral baseline feature (per-identity hour-of-day histogram) as an ablation level B4.
- Email alert sender.

---

## 2. MILESTONES WITH EXIT GATES

Work strictly in order. A milestone is done only when **all** its gate checks pass with evidence. Update `PROJECT_STATUS.md` after each one and make a git commit (`milestone-N: <summary>`).

| # | Milestone | Exit gate (all must be true) |
|---|---|---|
| M0 | **Recon and plan** | Repo inspected; `docs/DECISIONS.md` and `PROJECT_STATUS.md` created; scope contract confirmed or amended; platform decision made (see §4.3); skeleton runs `GET /health` |
| M1 | **Core vertical slice** | Create a file token via API → deploy to a sandbox dir → touch it → event ingested → rule fires → alert row exists → visible via `GET /api/v1/alerts`. One automated test proves this end to end |
| M2 | **Detection, correlation, scoring** | All 6 rules unit-tested incl. negative cases; correlation groups related events into one incident; risk score reproducible and explained; dedupe works |
| M3 | **All token types + lifecycle** | 4 token types generate/deploy/deactivate/expire/securely-delete; credential-safety test passes (§4.2); path-traversal tests pass |
| M4 | **Auth, RBAC, audit** | 3 roles enforced by tests; audit chain verifier detects tampering in a test; admin/config actions all audited |
| M5 | **Dashboard** | 5 pages work against the real API; SSE/polling shows a live event within 5 s of a real file touch; synthetic data visibly labelled |
| M6 | **Evaluation** | Generator + 7 scenarios + 4-level ablation + 10 seeds run via one script; tables/figures/raw logs saved; results narrative written from the actual numbers |
| M7 | **Hardening and docs** | Security tooling run and findings fixed or documented; clean-clone install test passes; docs complete |
| M8 | **Paper and final delivery (mandatory)** | Paper complete per §10 gate; every number/figure in it traceable to `results/`; every reference verified; acceptance checklist filled with evidence; final zip built (code + docs + results + paper) |

If time runs short, **cut in this order**: stretch items → dashboard analytics polish → web decoy → database decoy. Never cut M1, M2, M4, M6 verification, or the paper (M8). If the paper is at risk, cut features, not the paper.

**Write the paper incrementally** (see §10): Related Work and Introduction draft during M0–M2, System Design and Methodology after M2–M4, Experimental Setup during M6 start, Results only from real M6 outputs. Do not leave the paper for the last day.

---

## 3. ARCHITECTURE (KEEP IT FLAT)

```
hitd/
├── backend/
│   ├── app/
│   │   ├── api/v1/            # routers: auth, honeytokens, events, alerts, incidents, analytics, audit, settings
│   │   ├── core/              # config, security, logging, time
│   │   ├── db/                # engine, session, models, migrations (alembic)
│   │   ├── schemas/           # pydantic models
│   │   ├── services/          # token_service, ingest_service, alert_service, incident_service, audit_service
│   │   ├── tokens/            # generators/ (file, credential, db, web), deployer.py, safety.py
│   │   ├── pipeline/          # ingest -> normalize -> detect -> correlate -> score -> alert
│   │   │   ├── detect.py      # rule engine (loads configs/detection_rules.yaml)
│   │   │   ├── correlate.py
│   │   │   └── score.py
│   │   ├── collectors/        # file_watcher.py, db_decoy_wrapper.py, web_decoy.py
│   │   ├── notify/            # console.py, webhook.py
│   │   └── main.py
│   ├── tests/                 # unit/, integration/, e2e/, security/
│   └── pyproject.toml
├── frontend/                  # Vite React TS app
├── configs/                   # default.yaml, detection_rules.yaml, scoring.yaml
├── experiments/               # generator.py, scenarios/*.yaml, run_all.py, metrics.py
├── results/                   # tables/, figures/, logs/ (raw per-seed outputs)
├── docs/                      # see §9
├── scripts/                   # demo.sh, verify_audit.py, build_zip.py
├── docker-compose.yml  .env.example  README.md  LICENSE  PROJECT_STATUS.md
```

**Pipeline contract (one function per stage, pure where possible):**
`raw event → validate/normalize → store → rules → correlation → risk score → alert/incident upsert → notify + SSE`.
Pure functions make rules, correlation, and scoring independently unit-testable and make experiments reuse the *same* code as production.

---

## 4. MONITORING AND TOKENS

### 4.1 Event schema (normalized)
`event_id (uuid), ts_utc (server-assigned receive time) + source_ts (optional), token_id, event_type {read|open|modify|move|delete|query|http_request|enumerate}, identity (string, pseudonymizable), host_id, source_ip (optional), process (optional), source {file_watcher|db_wrapper|web_decoy|api|simulator}, synthetic (bool), raw_hash`.
Every field except `event_id, ts_utc, token_id, event_type, source, synthetic` is optional. Rules must handle missing fields gracefully.

### 4.2 Token safety (enforced in code and tested)
- All credential-like strings are generated with an explicit **non-functional marker pattern** (e.g., AWS-style `AKIA` + 16 chars from a reserved fake alphabet/prefix such as `HITDFAKE`, JWT-like strings signed with a random discarded key, hostnames only under `.invalid` / `.example`).
- `tokens/safety.py` rejects any token whose content matches known real-credential regexes from a bundled allowlist-inverse check, or contains non-reserved domains/IPs. A test generates 1,000 tokens per type and asserts zero violations.
- Deploy paths are validated against configured sandbox roots (resolve symlinks, reject `..`, reject paths outside root).
- Tokens carry an internal ID in the DB only. The management secret/HMAC key is never written into a token artifact. If a token needs a recognizable marker for the watcher, use a random per-token ID that carries no secret.
- Web decoy: bound to localhost by default, no redirects, no outbound requests, request-size limit, rate limit.

### 4.3 Platform strategy (be honest about OS limits)
- **Primary target: Linux** (Docker or native). `watchdog` (inotify) provides open/modify/move/delete; read/open event availability depends on watchdog version and kernel. Test and document exactly which event types you actually receive.
- **Windows/macOS:** support modify/move/delete/create only; read detection is **not guaranteed**. Document in `KNOWN_LIMITATIONS.md`.
- **Identity attribution:** `watchdog` does not report *who* touched a file. MVP rule: identity = the OS user of the collector context or a configured mapping per deployment directory; real per-user attribution (auditd/fanotify/Windows SACL) is documented future work. The ingestion API accepts an explicit `identity`, which is what the simulator and external collectors use.
- Never poll the filesystem in a loop. Event-driven only.

### 4.4 Ingestion API security
`POST /api/v1/events` requires either an analyst/admin JWT or a **collector API key** (HMAC-signed request, per-collector key, rotated via admin API). Validate schema strictly, cap payload size, rate-limit, and sanitize strings before logging (no log injection: strip control chars/newlines).

---

## 5. DETECTION, CORRELATION, SCORING

### 5.1 Rules (`configs/detection_rules.yaml`, all parameters configurable)
| ID | Rule | Default |
|---|---|---|
| R1 | Direct touch of an active token | always emits a low-severity base event |
| R2 | Repeated touch of same token | ≥3 within 10 min |
| R3 | Multi-token touch by same identity | ≥2 distinct tokens within 30 min |
| R4 | Suspicious sequence | e.g. `file_decoy → credential_file → (db_query or web_request)` within 60 min; sequences defined in YAML |
| R5 | Off-hours / unusual-endpoint context | outside configured working hours, or host not in identity's known-host list |
| R6 | Enumeration | ≥N distinct tokens in a directory listing/scan pattern within short window (e.g., ≥5 in 60 s) |

Also support **suppression** (authorized test windows, allowlisted identities/hosts like backup agents or security scanners) so that accidental/automated/authorized activity is *labelled and down-weighted*, not silently dropped. Suppressed events are still stored.

### 5.2 Correlation
Group by `(identity, optional host)` into an incident while the gap between events ≤ `incident_window` (default 60 min). Re-evaluate score as events are added. Store incident timeline, rule hits, and evidence event IDs.

### 5.3 Risk score (transparent, bounded 0–100)
```
raw = Σ over events e in incident window of  w(token_sensitivity(e)) × m_ctx(e) × f_repeat(e)
    + Σ rule_bonus(R2..R6 hits, distinct)          # each rule counted once per incident
score = 100 × (1 − exp(−raw / K))                 # saturating normalization; K from scoring.yaml
```
- `w`: sensitivity weight per token category (e.g. credential 5, db 4, financial file 3, generic file 2, web 1).
- `m_ctx`: product of capped multipliers (off-hours 1.3, unusual host 1.3, suppression/authorized-test 0.2, prior related incident 1.2). Total multiplier capped at 2.0.
- `f_repeat = 1 + 0.25·min(n_prior_same_token, 4)` (diminishing, capped).
- Bands: 0–19 Info, 20–39 Low, 40–59 Medium, 60–79 High, 80–100 Critical (configurable).
- Output includes `explanation[]`: list of `{factor, value, contribution}` and `alternative_explanations[]` (e.g., "single touch, no other tokens: could be accidental browsing", "identity is on automation allowlist"). Also output a coarse **confidence label** (low/medium/high) based on number of distinct tokens, distinct sources, and sequence matches. This is a heuristic, say so; do not present it as a calibrated probability.
- Document the formula, parameter choices, and a sensitivity check (vary K, weights ±25% across seeds) in `docs/DETECTION_METHODOLOGY.md`.

### 5.4 ML policy
No ML in the core pipeline. Optional stretch B4 (identity hour-of-day baseline) only if M6 is finished; train on separate seeds from the test seeds; report it only if it shows measured benefit, otherwise report the null result.

---

## 6. DATA MODEL (minimum)
`users, roles(or role column), collector_keys, honeytokens, deployments, events, rule_hits, risk_assessments, alerts, incidents, incident_events, notes, audit_log (hash-chained), settings`.
Use PKs/FKs/constraints, indexes on `(token_id, ts_utc)`, `(identity, ts_utc)`, `(incident_id)`. Retention job deletes events older than the configured window (default 90 days) and records the deletion in the audit log. Pseudonymization option: store `identity` as keyed hash when `privacy.pseudonymize=true`.

---

## 7. API AND DASHBOARD

**API (`/api/v1`)**: `auth` (login, me), `honeytokens` (CRUD-lite, activate/deactivate, deploy, delete), `events` (ingest, list/filter), `alerts` (list, ack, status), `incidents` (list, detail, notes, status, export), `analytics` (summary, trends, rule stats), `audit` (list, verify), `settings` (rules view/update by admin). Auto OpenAPI docs. Consistent error model.

**Dashboard pages (5)**
1. **Overview**: token counts, events (24 h), open incidents, high-risk alerts, recent activity, synthetic-data banner when applicable.
2. **Honeytokens**: create/deploy/activate/deactivate/delete, metadata, status.
3. **Live Events**: streaming table with token category, identity, host, severity, rule hits.
4. **Incidents**: list + detail (timeline, rule hits, score explanation, alternative explanations, evidence IDs, analyst notes, status workflow, export).
5. **Admin**: users/roles, audit log + chain-verify button, rules/scoring config view, retention, system health.

Analytics (trends, rule effectiveness, false-positive tagging by analysts) can live as a tab on Overview. Role-gate every page and every API call.

---

## 8. EVALUATION (SMALL BUT RIGOROUS)

### 8.1 Generator
Seeded synthetic generator: N identities, M hosts, normal background activity (non-token noise is *not* needed; model token-touch events and benign token touches such as backup scans), plus labelled scenarios. Labels are generated by the scenario definition itself (ground truth = scenario intent); document this and its circularity limitation (rules and scenarios are authored by the same team).

### 8.2 Scenarios (7)
S1 benign automated touch (backup/scanner), S2 accidental single touch, S3 single suspicious touch, S4 repeated touch, S5 multi-token touch, S6 full suspicious sequence (compromised account), S7 authorized red-team in suppression window. Plus a **load run** (e.g., 1k, 10k, 50k events) for performance.

Each scenario run emits per-incident ground truth: `malicious` / `benign`. Evaluate at **incident level**.

### 8.3 Ablation (same data, same seeds)
- **B0** alert on every token touch
- **B1** rules R1–R2 only
- **B2** + correlation (R3, R4, R6, incident grouping)
- **B3** + context scoring and suppression (full system)
- *(stretch)* B4 + behavioral baseline

Decision threshold for "alert" = score ≥ configurable threshold; also report ROC/PR curves across thresholds when meaningful.

### 8.4 Metrics
Detection: TP/FP/TN/FN, precision, recall, F1, specificity, balanced accuracy, PR-AUC (ROC-AUC only if class balance makes it meaningful), per-scenario detection coverage, time-to-detection (event→alert).
Operational: alerts per 1,000 events, dedupe ratio, false alerts per run, events/s throughput, p50/p95 ingest-to-alert latency, peak memory, DB size per 100k events.
Run **10 seeds**; report mean ± std; save raw per-seed outputs in `results/logs/`; use a paired non-parametric test (e.g., Wilcoxon) between B2 vs B3 only if it makes sense, and report effect sizes. State plainly that these are synthetic-data results and say nothing about real organizations.

### 8.4 Outputs
`results/tables/*.csv`, `results/figures/*.png` (≥ ablation bar chart, PR curves, latency/throughput plot, alert-volume comparison), `docs/EXPERIMENTAL_METHODOLOGY.md` with environment, seeds, commands. One command reproduces everything: `python experiments/run_all.py --seeds 10`.

---

## 9. SECURITY, TESTING, DOCS

### 9.1 Testing (run and record outputs)
- **Unit**: token generation/uniqueness/safety, each rule (positive + negative), correlation, scoring math (golden values), dedupe, auth/RBAC, audit chain, retention.
- **Integration**: deploy → touch → event → alert → incident, with real SQLite and real watcher in a temp dir.
- **E2E (scripted via API)**: login → create token → deploy → simulated touch → alert → incident → analyst note + status change → audit entries present.
- **Security tests**: IDOR/role bypass on every endpoint, path traversal on deploy, SQL injection attempts on filters, oversized/malformed events, log injection strings, JWT tampering/expiry, rate-limit behavior, secret-not-in-artifact check.
- **Tooling**: `ruff`, `bandit -r backend`, `pip-audit`, `npm audit`; fix real findings, justify any suppression in `docs/SECURITY_ASSESSMENT.md`.
- Save test and scan outputs under `docs/evidence/`. Do not claim a pass without a saved log.

### 9.2 Documentation (consolidated)
1. `README.md`: overview, quickstart (`docker compose up` and native), demo workflow, screenshots, limitations.
2. `docs/ARCHITECTURE.md`: components, data flow, schema, pipeline, alert lifecycle.
3. `docs/DETECTION_METHODOLOGY.md`: rules, correlation, scoring formula + sensitivity, suppression, false-positive handling.
4. `docs/THREAT_MODEL.md`: STRIDE-lite table for the *platform and the deception layer*: assets, actors, trust boundaries, threats, mitigations, residual risk, plus attacker-evasion section (e.g., attacker recognizes decoys, avoids tokens, tampers with collector).
5. `docs/SECURITY_ASSESSMENT.md`: tests run, findings, fixes, residual risks, privacy/retention notes.
6. `docs/EXPERIMENTAL_METHODOLOGY.md` + results summary.
7. `docs/RELATED_WORK.md`: **short** (target 10–15 verified sources) covering Canarytokens, OpenCanary, Wazuh, MITRE ATT&CK, Sigma, and a handful of genuine academic papers on honeytokens/insider-threat/deception. Table columns: source, year, approach, token type, evaluation, limitation, and how HITD differs. Verify every reference by opening it via search; include DOI/URL only if confirmed. Include licence notes for anything reused (default: reuse nothing, reference only) → also `docs/THIRD_PARTY_NOTICES.md` listing actual dependencies and licences.
8. `docs/DECISIONS.md` (running log), `docs/KNOWN_LIMITATIONS.md` (running), `PROJECT_STATUS.md` (running).

### 9.3 Claims discipline for novelty
State contribution as: "a lightweight, explainable, multi-token-type honeytoken platform combining incident correlation and bounded context-aware scoring, evaluated against ablation baselines on synthetic data." Do **not** claim a new algorithm or real-world validation unless the evidence supports it.

---

## 10. RESEARCH PAPER (MANDATORY)

Deliverable: `paper/` containing `main.tex` (IEEE conference template, `IEEEtran`), `references.bib`, `figures/` (copied from `results/figures/`), a build script, and the compiled `paper.pdf`. If LaTeX is unavailable, produce Markdown + a pandoc/IEEE-style conversion and note it.

**Working title (not a novelty claim):** "Honeytoken-Based Insider Threat Detection Through Event Correlation and Context-Aware Risk Scoring: A Lightweight, Explainable Platform"

**Length and structure (6–8 pages):** Abstract; Keywords; I. Introduction (problem, motivation, contributions as a bullet list); II. Background and Related Work (grouped: honeytokens/canary tokens, deception platforms, UEBA/SIEM-based insider detection, risk-based alerting; end with a short gap statement); III. Threat Model and Assumptions; IV. System Design (architecture figure, token types, ingestion, pipeline); V. Detection, Correlation and Risk Scoring (rules, incident grouping, formula, explainability); VI. Experimental Setup (generator, 7 scenarios, ablation B0–B3, seeds, metrics, environment); VII. Results (ablation table, PR curves, alert-volume and false-alert comparison, latency/throughput, sensitivity analysis); VIII. Discussion, Threats to Validity and Limitations (synthetic data, label circularity, rules authored by same team, OS attribution limits, evasion by attackers who recognise decoys); IX. Security and Privacy Considerations (short); X. Conclusion and Future Work; References.

**Scientific-integrity rules (non-negotiable)**
1. Every number, table and figure comes from files in `results/`; add a `paper/TRACEABILITY.md` mapping each table/figure/claim → source file and command.
2. References: 20–30 sources, all verified by actually opening them (publisher page, DOI resolver, arXiv, or official project page). Mark nothing as verified that was not opened. Remove anything that cannot be confirmed. Never invent authors, venues, years, DOIs or page numbers. Include a `paper/REFERENCE_CHECK.md` listing each reference, the URL opened, and the verification date.
3. Claims: "our contribution" = the integrated lightweight platform + incident correlation + bounded explainable scoring + ablation evidence on synthetic data. Do not claim a new algorithm, state-of-the-art performance, real-world validation, or detection of all insider threats. Use hedged language where evidence is limited ("in our synthetic evaluation...").
4. Differentiate clearly: existing capability vs. what was implemented here vs. what was measured.
5. Report negative or null results honestly (e.g., if B3 does not beat B2 on some scenarios, say so and explain).
6. Include a Threats-to-Validity subsection and a Reproducibility statement (repo layout, seeds, one-command reproduction).
7. No AI-generated filler or generic claims. Prose should be concrete and specific to what was built and measured.

**Paper gate (part of M8 exit):** compiles cleanly; page count within target; all figures render; TRACEABILITY and REFERENCE_CHECK files complete; a final self-review pass lists any unsupported sentence and fixes or removes it; abstract numbers match the results tables exactly.

---

## 11. ACCEPTANCE CHECKLIST (maintain in `PROJECT_STATUS.md`, each row needs an evidence path)

1. Token generation for 4 types works; safety test passes.
2. Deployment confined to sandbox roots.
3. Real file touch produces an ingested event.
4. All 6 rules pass positive and negative tests.
5. Correlation groups events into incidents.
6. Score is bounded, reproducible, and explained.
7. Alerts dedupe; incidents have timeline and notes; export works.
8. Auth + 3-role RBAC enforced by tests.
9. Audit log chained; tamper test detects modification.
10. Dashboard 5 pages use real API data; synthetic data labelled.
11. Malformed/oversized events handled safely.
12. ruff/bandit/pip-audit/npm audit executed; findings handled.
13. Experiments reproducible with one command; 10 seeds; raw logs saved.
14. Ablation table and figures generated from real runs.
15. Throughput/latency measured and reported.
16. Clean-clone install verified; demo script works.
17. Docs complete; limitations honest.
18. **Paper complete** (`paper/paper.pdf`), with TRACEABILITY.md and REFERENCE_CHECK.md; every figure/number traceable to `results/`.
19. Final zip built with no secrets, venvs, caches, or node_modules.

Mark a row done only with a pointer to the log, test, or file that proves it. Unfinished rows stay open and are listed in `KNOWN_LIMITATIONS.md`.

---

## 12. FINAL DELIVERY
`python scripts/build_zip.py` → `dist/HITD_Final.zip` containing source, docs, configs, experiment scripts, saved results, screenshots, and the paper (`paper/` source + compiled PDF). Exclude `.env`, `node_modules`, `.venv`, caches, DB files, build output.

**First action now:** run M0 (inspect repo, write `docs/DECISIONS.md` and `PROJECT_STATUS.md` with the milestone table and checklist, confirm platform), then proceed to M1. Start `paper/` skeleton and `references.bib` in M0 and keep them current. Report progress at each milestone gate with evidence, not at each file creation.
