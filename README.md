# Honeytoken Insider Threat Detector (HITD)

A lightweight, single-process, explainable honeytoken-based insider-threat detection platform with multi-token deception, deterministic YAML detection rules, sliding-window incident correlation, bounded context-aware risk scoring, hash-chained audit logging, and a React SOC console.

> **Defensive Use Only**: HITD is designed strictly for authorized local/lab defensive monitoring. All generated honeytokens contain synthetic, non-functional data (e.g., `AKIAHITDFAKE...`, `.invalid` domains) with zero outbound callbacks. A honeytoken touch is **evidence, not proof**.

---

## Features
- **4 Synthetic Token Types**: File decoys, fake credential files (`.env`, AWS-style, SSH-looking), SQLite database decoy records (`db_decoy_wrapper`), and local-only web decoy endpoints (`/decoy/{marker_id}`).
- **Sandbox Confinement & Safety**: Allowlist-inverse credential safety checks (tested across 4,000 generated tokens) and strict sandbox root path validation.
- **6 Deterministic Rules (`configs/detection_rules.yaml`)**: `R1` direct touch, `R2` repeated touch, `R3` multi-token, `R4` suspicious multi-stage sequence, `R5` off-hours/unusual host, `R6` enumeration, plus non-destructive suppression labelling.
- **Correlation & Bounded Scoring (`configs/scoring.yaml`)**: Sliding-window incident grouping and saturating 0–100 score (`100 * (1 - exp(-raw/K))`) with per-factor contributions and non-malicious alternative explanations (`configs/frozen_params.yaml`).
- **Security & Audit**: Argon2id + JWT auth, 3-role RBAC (`admin`, `analyst`, `viewer`), HMAC-SHA256 collector authentication, and SHA-256 hash-chained `audit_log` (`scripts/verify_audit.py`).
- **5-Page React Dashboard**: Overview (+ Recharts analytics & synthetic-data banner), Honeytokens, Live Events (SSE + 3s polling fallback), Incidents (timeline, explanations, notes, JSON/MD export), and Admin.

---

## Quickstart

### 1. Native Setup (Backend + Frontend)
```bash
# Backend (pinned dependencies in requirements.lock)
cp .env.example .env
python -m venv .venv
source .venv/bin/activate   # Windows: .venv\Scripts\activate
pip install -r requirements.lock
pip install --no-deps -e ./backend
uvicorn app.main:app --app-dir backend --host 127.0.0.1 --port 8000

# Frontend (new terminal)
cd frontend
npm ci
npm run dev
```
Open `http://127.0.0.1:5173` and sign in with the configured default admin (`admin` / `ChangeMeNow123!` in `.env.example` — **change in real environments**).

### 2. Docker Compose
```bash
docker compose up --build
```
- API: `http://127.0.0.1:8000` (OpenAPI docs at `/docs`)
- Frontend: `http://127.0.0.1:5173`

### 3. One-Command Demo
- **Windows (PowerShell)**: `pwsh -File scripts/demo.ps1`
- **Linux/macOS**: `bash scripts/demo.sh`

---

## Reproduce the Paper's Results

All experiments, statistical tests, figures, collector checks, and frozen metrics can be reproduced cleanly from a fresh clone:

```bash
# 1. Automated unit, integration, and security test suite (~15 s)
PYTHONPATH=backend pytest backend/tests -v

# 2. Reproduce ALL tables and figures with tuning + held-out evaluation + 1k..100k SQLite WAL & in-memory benchmarks
# Expected runtime on Windows 11 (16-core Intel, 16 GB RAM):
#   - Full run (includes 1k/10k/50k/100k real SQLite WAL persistence): ~58 min
#   - Detection, tuning, held-out stats, and noise sweep only (--skip-perf): ~1 min
python experiments/run_all.py --family all --tune --heldout

# 3. Functional validation of real collectors in an authorized temp sandbox (~25 s)
python experiments/real_collector_validation.py

# 4. Crossref/arXiv/URL verification of references.bib (~15 s, requires internet)
python scripts/verify_references.py

# 5. Freeze results/FINAL_NUMBERS.json from generated CSVs (< 1 s)
python scripts/freeze_final_numbers.py

# 6. Verify audit log hash chain offline (< 1 s)
PYTHONPATH=backend python scripts/verify_audit.py
```

### Summary of Held-Out Results (Seeds `101..130`, `results/tables/heldout_incident_metrics.csv`)
- **Easy Family (`S1..S7`, 30 seeds)**: `B3` achieves `F1 = 1.0000` (`False Alerts = 0.00`), vs `B1b` (`0.6441`, `42.0` FA), `B2` (`0.6702 ± 0.0163`, `22.67` FA), `B3-no-suppression` (`0.8068`), `B3-no-context` (`0.8485`).
- **Hard Family (`H1..H7`, 30 seeds)**: `B3` achieves `F1 = 0.6202 ± 0.0313` (`Balanced Acc = 0.5824 ± 0.0340`, `Precision = 0.5296`, `Recall = 0.7491`, `False Alerts = 35.83`). A naive `>= 1` distinct-token baseline (`B1b`, selected on tuning seeds) gets slightly higher raw `F1` (`0.6358 ± 0.0291`, Holm `p = 0.0164`, 11 wins / 19 losses) purely from `1.000` recall at `0.000` specificity, while `B3` outperforms `B1b` on Balanced Accuracy (`p_holm = 1e-5`, 30/30 wins) and beats `B2` (`0.5393`), `B3-no-suppression` (`0.5794`), and `B3-no-context` (`0.5830`) on F1 (`p_holm <= 9e-6`).
- **Combined Easy + Hard (30 seeds)**: `B3` achieves `F1 = 0.8117 ± 0.0163` and `Balanced Acc = 0.8092 ± 0.0162`, outperforming all comparators (`p_holm <= 2e-6`, 30/30 wins).

*Note: All scenario metrics come from synthetic simulations whose labels and rules were authored by the same team and do not establish real-world organizational effectiveness.*

---

## Documentation Index
- [Architecture](docs/ARCHITECTURE.md)
- [Detection Methodology](docs/DETECTION_METHODOLOGY.md)
- [Threat Model](docs/THREAT_MODEL.md)
- [Security & QA Assessment](docs/SECURITY_ASSESSMENT.md)
- [Experimental Methodology](docs/EXPERIMENTAL_METHODOLOGY.md)
- [Related Work](docs/RELATED_WORK.md)
- [Decisions](docs/DECISIONS.md) & [Known Limitations](docs/KNOWN_LIMITATIONS.md)
- [Contributing](CONTRIBUTING.md) & [Citation](CITATION.cff)
