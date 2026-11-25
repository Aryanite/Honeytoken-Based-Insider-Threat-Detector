# HITD Detection, Correlation, and Scoring Methodology

## 1. Detection Rules (`configs/detection_rules.yaml`)
All rules are implemented as pure functions in `backend/app/pipeline/detect.py`:

| ID | Rule | Logic & Defaults | Severity |
|---|---|---|---|
| **R1** | Direct touch of active token | Fires whenever `token_status == "active"` | `low` |
| **R2** | Repeated touch of same token | `>= 3` events on same `(token_id, identity)` within `10 min` | `medium` |
| **R3** | Multi-token touch | `>= 2` distinct `token_id`s touched by same `identity` within `30 min` | `high` |
| **R4** | Suspicious sequence | Chronological subsequence match on `token_category` (e.g., `file_decoy -> credential_file -> db_decoy`) within `60 min` | `critical` |
| **R5** | Off-hours / unusual host | Outside configured UTC working hours (08:00–18:00 Mon–Fri) OR `host_id` not in `known_hosts_by_identity` | `medium` |
| **R6** | Enumeration | `>= 5` distinct `token_id`s touched by same `identity` within `60 s` | `high` |

## 2. Suppression & False-Positive Handling
Rather than silently dropping benign automated or authorized red-team events, `evaluate_suppression()` **stores and labels** matching events (`suppressed=true`, `suppression_reason=...`):
- `allowlisted_identities` (e.g., `backup-svc`, `vuln-scanner`)
- `allowlisted_hosts` (e.g., `srv-backup-01`)
- `authorized_windows` (`start_utc`, `end_utc`, optional `identities` and `hosts`)

Suppressed events receive a `0.2` context multiplier, and when all events in an incident are suppressed, rule bonuses are likewise weighted by `0.2`.

## 3. Incident Correlation (`backend/app/pipeline/correlate.py`)
Events are grouped by `(identity, optional host_id)` into the active `open`/`investigating` incident whenever `current_ts - last_seen <= incident_window_minutes` (default `60 min`). Each new event triggers full re-evaluation of the incident's risk score and explanation.

## 4. Bounded Context-Aware Risk Scoring (`backend/app/pipeline/score.py`)
```text
raw = sum_{e in incident} w(category(e)) * m_ctx(e) * f_repeat(e)
    + sum_{r in distinct(R2..R6)} bonus(r) * supp_factor

score = 100 * (1 - exp(-raw / K))
```
- **Token weights (`w`)**: `credential_file=5.0`, `db_decoy=4.0`, `financial_file=3.0`, `file_decoy=2.0`, `web_decoy=1.5`.
- **Context multiplier (`m_ctx`)**: product of applicable factors (`off_hours=1.3`, `unusual_host=1.3`, `prior_incident=1.2`, `suppressed=0.2`), capped at `2.0`.
- **Repeat factor (`f_repeat`)**: `1 + 0.25 * min(n_prior_same_token, 4)`.
- **Normalization (`K=25.0`)**: saturating exponential map into `[0, 100]` with bands: Info (`0-19.99`), Low (`20-39.99`), Medium (`40-59.99`), High (`60-79.99`), Critical (`80-100`).
- **Explainability**: Every score emits per-factor `{factor, value, contribution}`, non-malicious `alternative_explanations[]`, and a coarse heuristic `confidence` (`low`/`medium`/`high` — explicitly not a calibrated probability).

## 5. Sensitivity Analysis
`experiments/run_all.py` varies `K` (±25%: `18.75`, `25.0`, `31.25`) and `token_weights` (±25%: `0.75x`, `1.0x`, `1.25x`) across all 10 seeds and writes results to `results/tables/sensitivity_analysis.csv`.
