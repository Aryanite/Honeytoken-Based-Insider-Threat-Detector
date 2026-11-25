# Honeytoken Insider Threat Detector (HITD)

A lightweight, single-process, explainable honeytoken-based insider-threat detection platform with multi-token deception, deterministic YAML detection rules, sliding-window incident correlation, bounded context-aware risk scoring, hash-chained audit logging, and a React SOC console.

> **Defensive Use Only**: HITD is designed strictly for authorized local/lab defensive monitoring. All generated honeytokens contain synthetic, non-functional data (e.g., `AKIAHITDFAKE...`, `.invalid` domains) with zero outbound callbacks. A honeytoken touch is **evidence, not proof**.

---

## Features
- **4 Synthetic Token Types**: File decoys, fake credential files (`.env`, AWS-style, SSH-looking), SQLite database decoy records (`db_decoy_wrapper`), and local-only web decoy endpoints (`/decoy/{marker_id}`).
- **Sandbox Confinement & Safety**: Allowlist-inverse credential safety checks (tested across 4,000 generated tokens) and strict sandbox root path validation.
- **6 Deterministic Rules (`configs/detection_rules.yaml`)**: `R1` direct touch, `R2` repeated touch, `R3` multi-token, `R4` suspicious multi-stage sequence, `R5` off-hours/unusual host, `R6` enumeration, plus non-destructive suppression labelling.
- **Correlation & Bounded Scoring (`configs/scoring.yaml`)**: 60-minute sliding-window incident grouping and saturating 0–100 score (`100 * (1 - exp(-raw/K))`) with per-factor contributions and non-malicious alternative explanations.
- **Security & Audit**: Argon2id + JWT auth, 3-role RBAC (`admin`, `analyst`, `viewer`), HMAC-SHA256 collector authentication, and SHA-256 hash-chained `audit_log` (`scripts/verify_audit.py`).
- **5-Page React Dashboard**: Overview (+ Recharts analytics & synthetic-data banner), Honeytokens, Live Events (SSE + 3s polling fallback), Incidents (timeline, explanations, notes, JSON/MD export), and Admin.

---

## Quickstart

### 1. Native Setup (Backend + Frontend)
```bash
# Backend
cp .env.example .env
pip install -e "./backend[dev,eval]"
uvicorn app.main:app --app-dir backend --host 127.0.0.1 --port 8000

# Frontend (new terminal)
cd frontend
npm install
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

## Reproducible Evaluation & Tests
```bash
# Run full unit, integration, and security test suite
pytest backend/tests -v

# Reproduce 10-seed ablation (B0-B3), sensitivity, load benchmark, and figures
python experiments/run_all.py --seeds 10

# Verify audit log hash chain offline
python scripts/verify_audit.py
```

### Summary of 10-Seed Synthetic Ablation (`results/tables/ablation_summary.csv`)
- **B0** (Alert on every touch): `F1 = 0.6441`, `False Alerts/run = 67.10 ± 3.07`, `Alerts/1k = 1000.00`
- **B1** (`R1–R2` only): `F1 = 0.4158 ± 0.0027`, `Recall = 0.2632`, `False Alerts/run = 0.10 ± 0.32`
- **B2** (`+ Correlation R3/R4/R6`): `F1 = 0.6701 ± 0.0148`, `False Alerts/run = 23.00 ± 2.83`
- **B3** (`Full HITD + Context + Suppression`): `F1 = 1.0000`, `False Alerts/run = 0.00`, `Alerts/1k = 394.94 ± 7.55` (Wilcoxon B2 vs B3 `p = 0.001953`)

*Note: All evaluation metrics are from synthetic scenarios authored by the same team and do not measure real-world deployment accuracy.*

---

## Documentation Index
- [Architecture](docs/ARCHITECTURE.md)
- [Detection Methodology](docs/DETECTION_METHODOLOGY.md)
- [Threat Model](docs/THREAT_MODEL.md)
- [Security Assessment](docs/SECURITY_ASSESSMENT.md)
- [Experimental Methodology](docs/EXPERIMENTAL_METHODOLOGY.md)
- [Related Work](docs/RELATED_WORK.md)
- [Decisions](docs/DECISIONS.md) & [Known Limitations](docs/KNOWN_LIMITATIONS.md)
