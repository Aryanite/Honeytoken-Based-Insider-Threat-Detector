# Honeytoken Insider Threat Detector (HITD) — Project Status

Last updated: 2026-11-26

## Milestones

| # | Milestone | Status | Summary & Evidence |
|---|---|---|---|
| M0 | Recon and plan | DONE | Repo inspected; `docs/DECISIONS.md`, `docs/KNOWN_LIMITATIONS.md`, `PROJECT_STATUS.md`, `paper/` scaffold created; `GET /health` tested |
| M1 | Core vertical slice | DONE | File token API → sandbox deploy → real `watchdog` touch → `asyncio.Queue` → R1 → alert (`docs/evidence/m1_test.log`) |
| M2 | Detection, correlation, scoring | DONE | 6 rules + suppression unit-tested (positive/negative), correlation, bounded scoring, dedupe, notes, export (`docs/evidence/m2_test.log`) |
| M3 | All token types + lifecycle | DONE | 4 token types + lifecycle + 4,000-token safety test + path-traversal tests (`docs/evidence/m3_test.log`) |
| M4 | Auth, RBAC, audit | DONE | 3 roles (`admin`, `analyst`, `viewer`), HMAC collector auth, hash-chained audit tamper test, retention purge (`docs/evidence/m4_test.log`) |
| M5 | Dashboard | DONE | 5 React pages (`Overview`, `Honeytokens`, `Live Events`, `Incidents`, `Admin`), Recharts trends/rules, SSE live stream <5s (`docs/evidence/m5_frontend_build.log`, `docs/evidence/m5_sse_test.log`) |
| M6 | Evaluation | IN PROGRESS | Generator, 7 scenarios, B0–B3 ablation, 10 seeds, `results/tables/*.csv`, `results/figures/*.png` |
| M7 | Hardening and docs | PENDING | `ruff`, `bandit`, `pip-audit`, `npm audit`, security tests, clean-clone check, all docs |
| M8 | Paper and final delivery | PENDING | IEEE 6–8 page paper (`paper/paper.pdf`), `TRACEABILITY.md`, `REFERENCE_CHECK.md`, `dist/HITD_Final.zip` |

## Acceptance Checklist (§11)

| # | Requirement | Status | Evidence Path |
|---|---|---|---|
| 1 | Token generation for 4 types works; safety test passes | DONE | `docs/evidence/m3_test.log` (`test_1000_tokens_per_type_safety_and_uniqueness`, `test_all_four_token_types_and_lifecycle`) |
| 2 | Deployment confined to sandbox roots | DONE | `docs/evidence/m3_test.log` (`test_path_traversal_and_sandbox_confinement`) |
| 3 | Real file touch produces an ingested event | DONE | `docs/evidence/m1_test.log` (`test_m1_vertical_slice_file_touch_generates_alert`) |
| 4 | All 6 rules pass positive and negative tests | DONE | `docs/evidence/m2_test.log` (`tests/unit/test_detection_and_scoring.py`) |
| 5 | Correlation groups events into incidents | DONE | `docs/evidence/m2_test.log` (`test_correlation_groups_within_window`, `test_incident_correlation_dedupe_notes_and_export`) |
| 6 | Score is bounded, reproducible, and explained | DONE | `docs/evidence/m2_test.log` (`test_scoring_golden_values_and_bounds`) |
| 7 | Alerts dedupe; incidents have timeline and notes; export works | DONE | `docs/evidence/m2_test.log` (`test_incident_correlation_dedupe_notes_and_export`) |
| 8 | Auth + 3-role RBAC enforced by tests | DONE | `docs/evidence/m4_test.log` (`test_rbac_audit_tamper_detection_and_retention`) |
| 9 | Audit log chained; tamper test detects modification | DONE | `docs/evidence/m4_test.log` (`test_rbac_audit_tamper_detection_and_retention`), `scripts/verify_audit.py` |
| 10 | Dashboard 5 pages use real API data; synthetic data labelled | DONE | `docs/evidence/m5_frontend_build.log`, `docs/evidence/m5_sse_test.log`, `frontend/src/pages/` |
| 11 | Malformed/oversized events handled safely | OPEN | — |
| 12 | ruff/bandit/pip-audit/npm audit executed; findings handled | OPEN | — |
| 13 | Experiments reproducible with one command; 10 seeds; raw logs saved | OPEN | — |
| 14 | Ablation table and figures generated from real runs | OPEN | — |
| 15 | Throughput/latency measured and reported | OPEN | — |
| 16 | Clean-clone install verified; demo script works | OPEN | — |
| 17 | Docs complete; limitations honest | OPEN | — |
| 18 | Paper complete (`paper/paper.pdf`), with TRACEABILITY.md and REFERENCE_CHECK.md | OPEN | — |
| 19 | Final zip built with no secrets, venvs, caches, or node_modules | OPEN | — |
