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
| M6 | Evaluation | DONE | 7 scenarios, B0–B3 ablation across 10 seeds, Wilcoxon B2 vs B3, sensitivity, 1k/10k/50k load bench, 5 PNG figures (`results/`, `docs/evidence/m6_run_all.log`) |
| M7 | Hardening and docs | DONE | 23/23 pytest pass, `ruff`, `bandit` (0 High/Med), `pip-audit` (0 CVEs), `npm audit`, clean-venv install & demo script verified, all core docs complete |
| M8 | Paper and final delivery | DONE | IEEE 6-page two-column paper (`paper/paper.pdf`), `paper/main.tex`, `paper/main.typ`, `paper/TRACEABILITY.md`, `paper/REFERENCE_CHECK.md` (26 verified refs), `dist/HITD_Final.zip` |

## Acceptance Checklist (§11)

| # | Requirement | Status | Evidence Path |
|---|---|---|---|
| 1 | Token generation for 4 types works; safety test passes | DONE | `docs/evidence/m3_test.log` (`test_1000_tokens_per_type_safety_and_uniqueness`, `test_all_four_token_types_and_lifecycle`) |
| 2 | Deployment confined to sandbox roots | DONE | `docs/evidence/m3_test.log` (`test_path_traversal_and_sandbox_confinement`), `docs/evidence/m7_full_pytest.log` |
| 3 | Real file touch produces an ingested event | DONE | `docs/evidence/m1_test.log` (`test_m1_vertical_slice_file_touch_generates_alert`), `docs/evidence/m5_sse_test.log` |
| 4 | All 6 rules pass positive and negative tests | DONE | `docs/evidence/m2_test.log` (`tests/unit/test_detection_and_scoring.py`) |
| 5 | Correlation groups events into incidents | DONE | `docs/evidence/m2_test.log` (`test_correlation_groups_within_window`, `test_incident_correlation_dedupe_notes_and_export`) |
| 6 | Score is bounded, reproducible, and explained | DONE | `docs/evidence/m2_test.log` (`test_scoring_golden_values_and_bounds`) |
| 7 | Alerts dedupe; incidents have timeline and notes; export works | DONE | `docs/evidence/m2_test.log` (`test_incident_correlation_dedupe_notes_and_export`) |
| 8 | Auth + 3-role RBAC enforced by tests | DONE | `docs/evidence/m4_test.log` (`test_rbac_audit_tamper_detection_and_retention`) |
| 9 | Audit log chained; tamper test detects modification | DONE | `docs/evidence/m4_test.log` (`test_rbac_audit_tamper_detection_and_retention`), `scripts/verify_audit.py` |
| 10 | Dashboard 5 pages use real API data; synthetic data labelled | DONE | `docs/evidence/m5_frontend_build.log`, `docs/evidence/m5_sse_test.log`, `frontend/src/pages/` |
| 11 | Malformed/oversized events handled safely | DONE | `docs/evidence/m7_full_pytest.log` (`tests/security/test_m7_security.py`) |
| 12 | ruff/bandit/pip-audit/npm audit executed; findings handled | DONE | `docs/evidence/ruff.log`, `docs/evidence/bandit.log`, `docs/evidence/clean_pip_audit.log`, `docs/evidence/npm_audit.json`, `docs/SECURITY_ASSESSMENT.md` |
| 13 | Experiments reproducible with one command; 10 seeds; raw logs saved | DONE | `experiments/run_all.py`, `results/logs/seed_01..10.json`, `docs/evidence/m6_run_all.log` |
| 14 | Ablation table and figures generated from real runs | DONE | `results/tables/ablation_summary.csv`, `results/tables/wilcoxon_b2_vs_b3.csv`, `results/figures/*.png` |
| 15 | Throughput/latency measured and reported | DONE | `results/tables/load_benchmark.csv`, `results/figures/latency_throughput.png` |
| 16 | Clean-clone install verified; demo script works | DONE | `docs/evidence/clean_install.log`, `docs/evidence/demo_run.log`, `scripts/demo.ps1`, `scripts/demo.sh` |
| 17 | Docs complete; limitations honest | DONE | `README.md`, `docs/ARCHITECTURE.md`, `docs/DETECTION_METHODOLOGY.md`, `docs/THREAT_MODEL.md`, `docs/SECURITY_ASSESSMENT.md`, `docs/EXPERIMENTAL_METHODOLOGY.md`, `docs/RELATED_WORK.md`, `docs/KNOWN_LIMITATIONS.md` |
| 18 | Paper complete (`paper/paper.pdf`), with TRACEABILITY.md and REFERENCE_CHECK.md | DONE | `paper/paper.pdf` (6 pages), `paper/main.tex`, `paper/main.typ`, `paper/references.bib`, `paper/TRACEABILITY.md`, `paper/REFERENCE_CHECK.md` |
| 19 | Final zip built with no secrets, venvs, caches, or node_modules | DONE | `scripts/build_zip.py`, `dist/HITD_Final.zip` |
