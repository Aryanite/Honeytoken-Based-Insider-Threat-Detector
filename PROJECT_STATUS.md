# Honeytoken Insider Threat Detector (HITD) — Project Status

Last updated: 2026-11-26

## Milestones

| # | Milestone | Status | Summary & Evidence |
|---|---|---|---|
| M0 | Recon and plan | DONE | Repo inspected; `docs/DECISIONS.md`, `docs/KNOWN_LIMITATIONS.md`, `PROJECT_STATUS.md`, `paper/` scaffold created; `backend/tests/unit/test_health.py` passed (`GET /health`) |
| M1 | Core vertical slice | PENDING | File token API → sandbox deploy → touch → ingest → R1 → alert row → `GET /api/v1/alerts` |
| M2 | Detection, correlation, scoring | PENDING | 6 rules + negative tests, incident correlation, bounded risk score + explanations, dedupe |
| M3 | All token types + lifecycle | PENDING | File, credential, DB, web decoy tokens; lifecycle; 1000-token safety test; path traversal tests |
| M4 | Auth, RBAC, audit | PENDING | 3 roles (`admin`, `analyst`, `viewer`), hash-chained audit log + tamper detection |
| M5 | Dashboard | PENDING | 5 React pages against real API, SSE live updates (<5s), synthetic-data banner |
| M6 | Evaluation | PENDING | Generator, 7 scenarios, B0–B3 ablation, 10 seeds, `results/tables/*.csv`, `results/figures/*.png` |
| M7 | Hardening and docs | PENDING | `ruff`, `bandit`, `pip-audit`, `npm audit`, security tests, clean-clone check, all docs |
| M8 | Paper and final delivery | PENDING | IEEE 6–8 page paper (`paper/paper.pdf`), `TRACEABILITY.md`, `REFERENCE_CHECK.md`, `dist/HITD_Final.zip` |

## Acceptance Checklist (§11)

| # | Requirement | Status | Evidence Path |
|---|---|---|---|
| 1 | Token generation for 4 types works; safety test passes | OPEN | — |
| 2 | Deployment confined to sandbox roots | OPEN | — |
| 3 | Real file touch produces an ingested event | OPEN | — |
| 4 | All 6 rules pass positive and negative tests | OPEN | — |
| 5 | Correlation groups events into incidents | OPEN | — |
| 6 | Score is bounded, reproducible, and explained | OPEN | — |
| 7 | Alerts dedupe; incidents have timeline and notes; export works | OPEN | — |
| 8 | Auth + 3-role RBAC enforced by tests | OPEN | — |
| 9 | Audit log chained; tamper test detects modification | OPEN | — |
| 10 | Dashboard 5 pages use real API data; synthetic data labelled | OPEN | — |
| 11 | Malformed/oversized events handled safely | OPEN | — |
| 12 | ruff/bandit/pip-audit/npm audit executed; findings handled | OPEN | — |
| 13 | Experiments reproducible with one command; 10 seeds; raw logs saved | OPEN | — |
| 14 | Ablation table and figures generated from real runs | OPEN | — |
| 15 | Throughput/latency measured and reported | OPEN | — |
| 16 | Clean-clone install verified; demo script works | OPEN | — |
| 17 | Docs complete; limitations honest | OPEN | — |
| 18 | Paper complete (`paper/paper.pdf`), with TRACEABILITY.md and REFERENCE_CHECK.md | OPEN | — |
| 19 | Final zip built with no secrets, venvs, caches, or node_modules | OPEN | — |
