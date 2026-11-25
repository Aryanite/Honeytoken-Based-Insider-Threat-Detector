# Experimental Methodology & Results Summary

> **Important Disclosure**: All evaluation results below are derived from **synthetic, seeded simulation runs** (`synthetic=true`). The synthetic generator, the seven scenarios (S1–S7), and the six detection rules (R1–R6) were authored by the same team. These results measure internal ablation behavior and do **not** validate effectiveness in real-world organizations.

## 1. Environment & Reproducibility
- **OS / Runtime**: Windows 11 host, Python 3.12.10, FastAPI / SQLAlchemy 2 / SQLite WAL / NumPy / SciPy / Matplotlib.
- **Seeds**: `1..10` (`--seeds 10`).
- **One-Command Reproduction**:
  ```bash
  python experiments/run_all.py --seeds 10
  ```
- **Saved Artifacts**:
  - Raw per-seed logs: `results/logs/seed_01.json` … `results/logs/seed_10.json`
  - Summary CSVs: `results/tables/ablation_summary.csv`, `results/tables/scenario_coverage.csv`, `results/tables/wilcoxon_b2_vs_b3.csv`, `results/tables/sensitivity_analysis.csv`, `results/tables/load_benchmark.csv`
  - Figures: `results/figures/*.png`

## 2. Synthetic Generator & 7 Scenarios (`experiments/generator.py`)
Each seed generates `N = 25` identities, `M = 12` workstations, known-host mappings, an authorized 3-hour red-team window, and 80 labelled incidents across 7 scenarios:
- **S1 (`benign`, 18/seed)**: Automated service (`backup-svc`, `vuln-scanner`) touching 1–3 decoys on allowlisted hosts.
- **S2 (`benign`, 18/seed)**: Accidental single touch by normal employee during business hours on known host.
- **S3 (`malicious`, 10/seed)**: Single suspicious touch of high-value `credential_file` or `db_decoy` off-hours and from an unusual host.
- **S4 (`malicious`, 10/seed)**: Repeated touches (3–5×) of the same token within 10 minutes.
- **S5 (`malicious`, 10/seed)**: Multi-token access (2–3 distinct tokens) or rapid 5-token enumeration burst within 60 seconds.
- **S6 (`malicious`, 8/seed)**: Multi-stage escalation sequence (`file_decoy → credential_file → db_decoy`).
- **S7 (`benign`, 6/seed)**: Authorized red-team exercise (`redteam-01`) inside a configured suppression window.

## 3. Ablation Baselines (`B0`–`B3`)
Evaluated on identical generated events per seed (alert threshold = `25.0`):
- **B0**: Alert on every token touch (no correlation, no suppression, no threshold).
- **B1**: Rules R1–R2 only, per token (no cross-token correlation, no context/suppression).
- **B2**: + Sliding-window incident correlation (`R1–R4`, `R6`), without `R5` context or suppression.
- **B3**: Full HITD (`R1–R6` + correlation + context multipliers + suppression down-weighting).

## 4. Measured Results (10 Seeds, Mean ± SD)
From `results/tables/ablation_summary.csv`:

| Baseline | Precision | Recall | F1 | Balanced Acc | PR-AUC | Alerts / 1k Events | False Alerts / Run |
|---|---|---|---|---|---|---|---|
| **B0** | 0.4750 ± 0.0000 | 1.0000 ± 0.0000 | 0.6441 ± 0.0000 | 0.5000 ± 0.0000 | 0.3241 ± 0.0000 | 1000.00 ± 0.00 | 67.10 ± 3.07 |
| **B1** | 0.9909 ± 0.0287 | 0.2632 ± 0.0000 | 0.4158 ± 0.0027 | 0.6304 ± 0.0038 | 0.8223 ± 0.0267 | 56.70 ± 2.82 | 0.10 ± 0.32 |
| **B2** | 0.6149 ± 0.0257 | 0.7368 ± 0.0000 | 0.6701 ± 0.0148 | 0.6589 ± 0.0211 | 0.8451 ± 0.0124 | 428.96 ± 9.87 | 23.00 ± 2.83 |
| **B3** | 1.0000 ± 0.0000 | 1.0000 ± 0.0000 | 1.0000 ± 0.0000 | 1.0000 ± 0.0000 | 1.0000 ± 0.0000 | 394.94 ± 7.55 | 0.00 ± 0.00 |

- **Paired Wilcoxon (B2 vs B3)**: `p = 0.001953` across F1 (`d_z = 22.33`), Precision (`d_z = 14.98`), Balanced Accuracy (`d_z = 16.13`), False Alerts (`d_z = -8.13`), and Alerts/1k (`d_z = -2.54`).
- **Why B2 struggles on S1/S3/S7**: Without R5 context, B2 misses single high-risk off-hours/unusual-host touches (S3 accuracy `0.0`); without suppression, B2 false-alerts on multi-file backups (S1 accuracy `0.3556 ± 0.0987`) and authorized red-team drills (S7 accuracy `0.0`).
- **Sensitivity Check (`results/tables/sensitivity_analysis.csv`)**: Varying `K` and `token_weights` by ±25% shows that lowering `K` to `18.75` (`0.75×`) or raising weights to `1.25×` at `K=25.0` causes the down-weighted S7 red-team score to cross the `25.0` alert threshold (`Precision` drops to `0.8837` and `0.9411`, `F1` to `0.9383` and `0.9695`), highlighting the sensitivity of the suppression boundary.

## 5. Operational Load Benchmark (`results/tables/load_benchmark.csv`)
- **1,000 events**: `6,736.58 events/s`, `p50 = 0.1509 ms`, `p95 = 0.1916 ms`, peak traced memory `0.020 MB`.
- **10,000 events**: `5,828.82 events/s`, `p50 = 0.1562 ms`, `p95 = 0.2416 ms`, peak traced memory `0.089 MB`.
- **50,000 events**: `5,700.44 events/s`, `p50 = 0.1570 ms`, `p95 = 0.2564 ms`, peak traced memory `0.089 MB`.
- **SQLite WAL Storage**: `2,588,672 bytes` measured across 500 persisted full-pipeline events (including `rule_hits`, `risk_assessments`, `incidents`, `alerts`, and indexes), extrapolating linearly to `493.75 MB per 100k events`.
