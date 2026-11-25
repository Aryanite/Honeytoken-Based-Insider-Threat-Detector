# Honeytoken Insider Threat Detector (HITD) — Project Status

Last updated: 2026-11-26

## Milestones

| # | Milestone | Status | Summary & Evidence |
|---|---|---|---|
| M0–M8 | Core platform, evaluation & initial paper | DONE | FastAPI + SQLite WAL + React 5-page SOC console + 6 rules + initial 6-page paper (`paper/paper.pdf`) |
| Follow-up A0 | Repair git log tracking | DONE | Updated `.gitignore` to track `docs/evidence/*.log` and exclude `*.egg-info/`; committed `m7_full_pytest.log` (`637e6a8`) |
| Follow-up A1–A4 | Hard scenarios, held-out protocol & stats | DONE | Added hard family (`H1`–`H7`, `experiments/scenarios/hard/*.yaml`), label noise (`0%/5%/10%`), tuning on seeds `1..10` (`configs/frozen_params.yaml`), 30 held-out seeds `101..130`, `B1b` + ablations, 95% bootstrap CIs, exact Wilcoxon + Holm, incident & event tables, 90/90 unique seed hashes |
| Follow-up A5 | Honest SQLite + in-memory performance | DONE | Measured `1k, 10k, 50k, 100k` real SQLite WAL (`37.26–124.84 eps`, `286.55 MB` DB at `100k`), `1k` async API (`12.05 eps`), pure in-memory (`718–759 eps`), `psutil` RSS, and host hardware (`results/tables/perf_*.csv`) |
| Follow-up A6 | Real-collector functional validation | DONE | Executed live `file_watcher`, `db_decoy_wrapper`, and `web_decoy` actions in sandbox (`results/tables/real_collector_coverage.csv`, `docs/evidence/a6_real_validation.log`); Linux WSL2/Docker marked `NOT_RUN` (`UNAVAILABLE_ON_HOST`) |
| Follow-up A7 | Automated BibTeX verification | DONE | `scripts/verify_references.py` checked all 26 entries (`9 PASS`, `5 MISMATCH`, `12 NO-DOI / NEEDS MANUAL CHECK` -> `paper/REFERENCE_CHECK.md`) |
| Follow-up A8–A9 | Security/QA triage & release readiness | DONE | `24/24` pytest pass (`docs/evidence/a8_full_pytest.log`), `0` Bandit High/Med (`docs/evidence/a8_bandit.log`), `0` CVEs in `pip-audit` (`docs/evidence/a8_pip_audit.log`), 4 `npm audit` & 56 Ruff heuristic findings documented (`docs/SECURITY_ASSESSMENT.md`), `CITATION.cff`, `CONTRIBUTING.md`, `requirements.lock`, clean-clone test pass (`docs/evidence/a9_clean_clone.log`) |
| Follow-up B | Freeze & release prep (`v1.0.0`) | DONE | `results/FINAL_NUMBERS.json` frozen from CSVs (`scripts/freeze_final_numbers.py`), methodology/limitations docs synced, clean `dist/HITD_Final.zip` rebuilt, tagged `v1.0.0` |
| Follow-up C | Venue-targeted paper revision | BLOCKED | Awaits user confirmation of installed paper-writing skill and target venue |

## Acceptance Checklist

| # | Requirement | Status | Evidence Path |
|---|---|---|---|
| 1 | Token generation for 4 types passes 4,000-token safety & uniqueness tests | DONE | `docs/evidence/a8_full_pytest.log` (`test_1000_tokens_per_type_safety_and_uniqueness`) |
| 2 | Deployment confined to sandbox roots; traversal rejected (`400`) | DONE | `docs/evidence/a8_full_pytest.log` (`test_path_traversal_and_sandbox_confinement`) |
| 3 | Real collector validation covers `file_decoy`, `credential_file`, `db_decoy`, `web_decoy` | DONE | `results/tables/real_collector_coverage.csv`, `docs/evidence/a6_real_validation.log` |
| 4 | All 6 rules pass positive/negative unit tests + sync/async ingest parity | DONE | `docs/evidence/a8_full_pytest.log` (`test_detection_and_scoring.py`, `test_sync_ingest_parity`) |
| 5 | Correlation groups events within window; score bounded & explained | DONE | `docs/evidence/a8_full_pytest.log` (`test_incident_correlation_dedupe_notes_and_export`, `test_scoring_golden_values_and_bounds`) |
| 6 | Auth, 3-role RBAC, HMAC collector auth, audit chain & tamper detection | DONE | `docs/evidence/a8_full_pytest.log` (`test_m4_security.py`, `test_m4_rbac_audit_retention.py`), `scripts/verify_audit.py` |
| 7 | Dashboard 5 pages built and SSE live stream verified `<5s` | DONE | `docs/evidence/m5_frontend_build.log`, `docs/evidence/a8_full_pytest.log` (`test_sse_receives_live_event_within_5s`) |
| 8 | Hard family (`H1`–`H7`) + label noise (`0%/5%/10%`) + held-out (`101..130`) complete | DONE | `configs/frozen_params.yaml`, `results/tables/heldout_*.csv`, `results/tables/label_noise_robustness.csv`, `results/logs/seed_hashes.csv` |
| 9 | Fair baselines (`B0, B1, B1b, B2, B3-no-suppression, B3-no-context, B3`) + Wilcoxon + Holm + bootstrap CIs | DONE | `results/tables/heldout_incident_metrics.csv`, `results/tables/heldout_event_metrics.csv`, `results/tables/heldout_statistical_tests.csv` |
| 10 | SQLite WAL (`1k..100k`) + async API + pure in-memory throughput, latency, RSS, `100k` DB size | DONE | `results/tables/perf_sqlite_end_to_end.csv`, `results/tables/perf_in_memory.csv`, `docs/evidence/a5_run_all.log` |
| 11 | Reference verification completed without silent auto-edits | DONE | `scripts/verify_references.py`, `paper/REFERENCE_CHECK.md`, `docs/evidence/a7_ref_check.log` |
| 12 | Security/QA triage (`ruff`, `bandit`, `pip-audit`, `npm audit`) complete & documented | DONE | `docs/SECURITY_ASSESSMENT.md`, `docs/evidence/a8_*.log`, `docs/evidence/a8_npm_audit.json` |
| 13 | Artifact & clean-clone reproducibility (`CITATION.cff`, `requirements.lock`, `v1.0.0`) | DONE | `CITATION.cff`, `CONTRIBUTING.md`, `requirements.lock`, `docs/evidence/a9_clean_clone.log` |
| 14 | Frozen paper data ledger (`FINAL_NUMBERS.json`) & clean `HITD_Final.zip` | DONE | `results/FINAL_NUMBERS.json`, `scripts/build_zip.py`, `dist/HITD_Final.zip` |
