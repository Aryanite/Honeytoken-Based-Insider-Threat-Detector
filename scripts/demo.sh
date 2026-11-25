#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
mkdir -p "${ROOT_DIR}/sandbox"
export HITD_DB_URL="sqlite+aiosqlite:///${ROOT_DIR}/sandbox/demo_hitd.db"
export HITD_SANDBOX_ROOTS="${ROOT_DIR}/sandbox"

echo "[1/3] Starting HITD backend on http://127.0.0.1:8000 ..."
uvicorn app.main:app --app-dir "${ROOT_DIR}/backend" --host 127.0.0.1 --port 8000 &
API_PID=$!
trap 'kill ${API_PID} 2>/dev/null || true' EXIT

sleep 2
echo "[2/3] Authenticating, creating a file decoy, and simulating a real file touch..."
python - <<'PY'
import time
from pathlib import Path
import httpx

client = httpx.Client(base_url="http://127.0.0.1:8000", timeout=10.0)
tok = client.post("/api/v1/auth/login", json={"username": "admin", "password": "ChangeMeNow123!"}).json()["access_token"]
hdrs = {"Authorization": f"Bearer {tok}"}

ht = client.post("/api/v1/honeytokens", json={"name": "Demo Executive Compensation", "token_type": "credential_file"}, headers=hdrs).json()
dep = client.post(f"/api/v1/honeytokens/{ht['id']}/deploy", json={"target_path": "demo/.env", "assigned_identity": "demo-insider"}, headers=hdrs).json()
path = Path(dep["target_path"])
time.sleep(0.3)
with path.open("a", encoding="utf-8") as fh:
    fh.write("\n# demo touch\n")
time.sleep(0.8)
print("Alerts:", client.get("/api/v1/alerts", headers=hdrs).json())
PY

echo "[3/3] Demo complete. Start frontend with: cd frontend && npm run dev"
