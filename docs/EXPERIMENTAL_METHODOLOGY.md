# Experimental Methodology & Evaluation Protocol

> **Circularity & Label-Generation Disclosure**: Both synthetic scenario families (`easy`: `S1`–`S7`; `hard`: `H1`–`H7`) and the deterministic detection rules (`R1`–`R6`) were authored by the same team. Ground-truth binary incident labels (`benign=0`, `malicious=1`) are assigned per scenario by the synthetic generator at generation time, and event-level labels inherit the parent incident's ground-truth class. Because rules `R1`–`R6` directly inspect attributes emitted by the generator (e.g., off-hours timestamps, allowlisted service IDs, token categories), headline F1 scores measure internal pipeline ablation behavior and robustness rather than real-world organizational efficacy.

## 1. Two Scenario Families & Label Noise (`experiments/generator.py`)
1. **Easy Family (`experiments/generator.py`, `S1`–`S7`, 80 incidents/seed)**:
   - Benign allowlisted scanner (`S1`), benign single business-hour touch (`S2`), authorized red-team window (`S7`), and clearly malicious attacks (`S3` off-hours high-value touch, `S4` repeated touches, `S5` multi-token/burst, `S6` staged escalation).
2. **Hard Family (`experiments/scenarios/hard/*.yaml`, `H1`–`H7`, ~90 incidents/seed)**:
   Designed independently of specific rule thresholds to probe failure modes:
   - **`H1` (`benign` multi-token)**: Legitimate admin share audits, new-hire folder exploration, or helpdesk resets touching 2–5 distinct decoys.
   - **`H2` (`benign` off-hours)**: Legitimate on-call engineer touching 1 token at night on a known host.
   - **`H3` (`malicious` slow-and-low)**: 1 token/day across several days without repeats within the correlation window.
   - **`H4` (`malicious` evasion)**: Low-sensitivity touches or inter-event spacing just beyond the sliding window.
   - **`H5` (shared/rotating identity)**: Mixed benign and malicious touches attributed to a shared service account.
   - **`H6` (telemetry robustness)**: Timestamp jitter, duplicated deliveries, out-of-order timestamps, and missing optional fields (`host_id`, `source_ip`).
   - **`H7` (allowlist vs non-allowlist scanner)**: Background scanner touching many tokens inside the allowlist vs identical enumeration from an un-allowlisted identity.
3. **Label Noise Axis**: Random symmetric label flipping (`0%`, `5%`, `10%`) applied per seed via `--family all` sweep (`results/tables/label_noise_robustness.csv`).

## 2. Tuning vs. Held-Out Evaluation Protocol
- **Tuning Split (`seeds 1..10`)**: Small grid search over `alert_threshold_score ∈ {25, 30, 35}`, `K ∈ {18.75, 25.0, 31.25}`, `incident_window_minutes ∈ {30, 60, 90}`, and simple count baseline threshold `N ∈ {1, 2, 3, 4}` (`results/logs/tuning/`). Selected configuration is frozen into `configs/frozen_params.yaml` (`alert_threshold_score=35.0`, `K=18.75`, `incident_window_minutes=90`, `b1b_distinct_n=1`).
- **Held-Out Test Split (`seeds 101..130`)**: 30 independent seeds evaluated with zero further parameter changes. Per-seed dataset SHA-256 hashes and event counts are logged in `results/logs/seed_hashes.csv` to verify seed diversity (`90/90` unique dataset hashes across `easy`, `hard`, `all`).

## 3. Baselines & Ablations
- **`B0`**: Alert on every token event.
- **`B1`**: Per-token `R1–R2` only (no multi-token correlation, context, or suppression).
- **`B1b`**: Fair count/threshold baseline — alert when an identity touches `>= N` distinct tokens within `incident_window_minutes` (`N = 1` selected on tuning seeds; `results/logs/tuning/tuning_b1b.csv`).
- **`B2`**: Sliding-window correlation (`R1–R4`, `R6`) without `R5` context or suppression.
- **`B3-no-suppression`**: Full scoring without allowlist/window suppression down-weighting.
- **`B3-no-context`**: Full scoring + suppression without `R5` off-hours/unusual-host/prior-incident context multipliers.
- **`B3`**: Complete frozen HITD pipeline.

## 4. Metrics & Statistical Rigor (`experiments/metrics.py`)
- Incident-level (`results/tables/heldout_incident_metrics.csv`) and event-level (`results/tables/heldout_event_metrics.csv`) precision, recall, F1, specificity, balanced accuracy, PR-AUC, ROC-AUC, and operational alert burden are reported separately.
- For every held-out metric, we report mean, standard deviation, and 2,000-resample 95% bootstrap confidence intervals across the 30 held-out seeds.
- Paired comparisons (`B3` vs every comparator in `results/tables/heldout_statistical_tests.csv`) report paired difference mean ± SD, 95% bootstrap CI of the difference, exact win/tie/loss counts across 30 seeds, two-sided paired Wilcoxon statistic and exact/asymptotic p-value, and **Holm–Bonferroni adjusted p-values** (`p_value_holm`) within each metric family. Pairs with near-zero difference variance (`std < 1e-9`) are flagged `near-zero variance` rather than inflating standardized effect sizes (`d_z`).

## 5. Performance & Real-Collector Validation Protocols
- **Performance (`A5`)**: End-to-end throughput, `p50`/`p95`/`p99` per-event latency, `psutil` RSS memory, and exact checkpointed SQLite WAL database size are measured across `1,000`, `10,000`, `50,000`, and `100,000` events (`results/tables/perf_sqlite_end_to_end.csv`), alongside pure in-memory pipeline runs (`results/tables/perf_in_memory.csv`) and host hardware metadata.
- **Functional Collector Validation (`A6`)**: Real deployed decoys (`file_decoy`, `credential_file`, `db_decoy`, `web_decoy`) are exercised inside an authorized temporary sandbox against scripted file/DB/HTTP actions (`experiments/real_collector_validation.py` -> `results/tables/real_collector_coverage.csv`), measuring actual event capture and action-to-alert latency on the host OS.
