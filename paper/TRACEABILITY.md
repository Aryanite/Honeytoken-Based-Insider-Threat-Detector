# Paper Traceability Matrix

Maps every quantitative claim, table, and figure in `paper/main.tex` and `paper/main.typ` (`paper/paper.pdf`) strictly to `results/FINAL_NUMBERS.json`, its underlying source artifact, and reproducing command.

| Paper Element | Claim / Metric | `FINAL_NUMBERS.json` Key & Source Artifact | Reproducing Command |
|---|---|---|---|
| Abstract & Sec. VI-A | Frozen tuning parameters (`threshold=35.0`, `K=18.75`, `window=90m`, `b1b_distinct_n=1`, tuning F1 `0.8188` vs `0.6475`) & 45-point grid | `frozen_params` / `configs/frozen_params.yaml`, `results/logs/tuning/` | `python experiments/run_all.py --family all --tune --heldout` |
| Sec. VI-A | 90/90 unique dataset SHA-256 hashes across `easy`, `hard`, `all` (`101..130`) | `seed_verification` / `results/logs/seed_hashes.csv` | `python experiments/run_all.py --family all --tune --heldout` |
| Abstract, Sec. VII-A & Table III | Held-out incident metrics across Easy, Hard, Combined (all 7 baselines, 95% CIs, false alerts) | `heldout_incident_metrics` / `results/tables/heldout_incident_metrics.csv` | `python experiments/run_all.py --family all --tune --heldout` |
| Sec. VII-A & Table IV | Held-out event-level metrics (Precision, Recall, F1, Balanced Accuracy, 95% CIs) | `heldout_event_metrics` / `results/tables/heldout_event_metrics.csv` | `python experiments/run_all.py --family all --tune --heldout` |
| Abstract, Sec. VII-A & Table V | Paired Wilcoxon + Holm tests (`B3` vs `B1b` Hard F1 `p_holm=0.016417`, 11W/19L; Balanced Acc `1e-5`, 30/30W) | `heldout_statistical_tests` / `results/tables/heldout_statistical_tests.csv` | `python experiments/run_all.py --family all --tune --heldout` |
| Sec. VII-B & Figs. 1–4 | Ablation bar chart, PR curves, alert volume, and per-scenario accuracy (`H1=0.000`, `H3=0.4292`) | `scenario_coverage` / `results/tables/scenario_coverage.csv`, `results/figures/*.png` | `python experiments/run_all.py --family all --tune --heldout` |
| Sec. VII-B & Fig. 5 | Label noise robustness ($0\%$, $5\%$, $10\%$) across Hard & Combined | `label_noise_robustness` / `results/tables/label_noise_robustness.csv`, `results/figures/label_noise_robustness.png` | `python experiments/run_all.py --family all --tune --heldout` |
| Abstract, Sec. VII-C, Table VI & Fig. 6 | In-memory (`718–759 eps`), SQLite Sync (`37.26–124.84 eps`, `286.55 MB` @ 100k), Async API (`12.05 eps`), RSS & hardware | `performance_in_memory_pipeline`, `performance_sqlite_end_to_end`, `hardware` / `results/tables/perf_*.csv` | `python experiments/run_all.py --family all --tune --heldout` |
| Abstract, Sec. VII-D & Table VII | Real-collector coverage on Windows 11 (`93.15–205.35 ms`, 0 read/open/copy events) & Linux `NOT_RUN` | `real_collector_coverage` / `results/tables/real_collector_coverage.csv`, `docs/evidence/a6_real_validation.log` | `python experiments/real_collector_validation.py` |
| Sec. VIII (Security & QA) | `24/24` pytest, Bandit `0` High/Med (`3,791` LOC), `pip-audit` `0` CVEs, Ruff/npm triage, clean clone pass | `qa_and_security` / `docs/evidence/a8_*.log`, `docs/evidence/a8_npm_audit.json`, `docs/evidence/a9_clean_clone.log` | `pytest backend/tests -v` |
| References (`[1]`–`[15]`) | 15/15 verified `PASS` citations (`0 MISMATCH`, `0 NO-DOI`) | `reference_verification` / `paper/REFERENCE_CHECK.md` | `python scripts/verify_references.py` |
