# Paper Traceability Matrix

Maps every quantitative claim, table, and figure in `paper/main.tex` and `paper/main.typ` (`paper/paper.pdf`) to its exact source artifact under `results/` or `docs/evidence/` and reproducing command.

| Paper Element | Claim / Metric | Source File | Reproducing Command |
|---|---|---|---|
| Abstract & Table VI (`ablation_summary.csv`) | B0–B3 Precision, Recall, F1, Balanced Acc., Alerts/1k, False Alerts/run (10 seeds) | `results/tables/ablation_summary.csv`, `results/logs/seed_01..10.json` | `python experiments/run_all.py --seeds 10` |
| Section VII-A & Table VII (`wilcoxon_b2_vs_b3.csv`) | B2 vs. B3 paired Wilcoxon ($p = 0.001953$, $d_z = 22.33, 14.98, -8.13$) | `results/tables/wilcoxon_b2_vs_b3.csv` | `python experiments/run_all.py --seeds 10` |
| Figure 1 (`ablation_comparison.png`) | B0–B3 Mean ± SD bar chart | `results/figures/ablation_comparison.png` | `python experiments/run_all.py --seeds 10` |
| Figure 2 (`pr_curves.png`) | Pooled Precision-Recall curves (B1–B3) | `results/figures/pr_curves.png` | `python experiments/run_all.py --seeds 10` |
| Figure 3 (`alert_volume_comparison.png`) | Alerts/1k events & false alerts/run | `results/figures/alert_volume_comparison.png` | `python experiments/run_all.py --seeds 10` |
| Figure 4 (`scenario_coverage.png`) | S1–S7 per-scenario accuracy across B0–B3 | `results/figures/scenario_coverage.png`, `results/tables/scenario_coverage.csv` | `python experiments/run_all.py --seeds 10` |
| Table VIII (`sensitivity_analysis.csv`) | B3 sensitivity to $\pm 25\%$ changes in $K$ and weights | `results/tables/sensitivity_analysis.csv` | `python experiments/run_all.py --seeds 10` |
| Table IX (`ablation_summary.csv`) | Alerts/1k events, dedupe ratio, PR-AUC, mean TTD (events) | `results/tables/ablation_summary.csv` | `python experiments/run_all.py --seeds 10` |
| Section VII-B & Figure 5 (`latency_throughput.png`) | 1k/10k/50k throughput ($6736.58 / 5828.82 / 5700.44$ eps), p50/p95 latency, peak memory, SQLite size ($2{,}588{,}672$ B / 500 ev, $493.75$ MB/100k) | `results/tables/load_benchmark.csv`, `results/figures/latency_throughput.png` | `python experiments/run_all.py --seeds 10` |
| Section IX (Security & Tests) | 23/23 pytest pass, 4,000-token safety pass, Bandit 0 High/Med | `docs/evidence/m7_full_pytest.log`, `docs/evidence/bandit.log`, `docs/evidence/ruff.log` | `pytest backend/tests -v` |
