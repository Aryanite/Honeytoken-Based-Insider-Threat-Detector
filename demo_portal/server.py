"""Northstar Drive — Authentic Corporate Workspace Portal (Demo UI on port 5174)."""

from __future__ import annotations

import json
import queue
import sqlite3
import sys
import threading
import urllib.error
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

import uvicorn
from fastapi import FastAPI, HTTPException, Query
from fastapi.responses import HTMLResponse, Response
from pydantic import BaseModel

ROOT_DIR = Path(__file__).resolve().parent.parent
SANDBOX_ROOT = ROOT_DIR / "sandbox"
HITD_DB = ROOT_DIR / "hitd.db"
HITD_API = "http://127.0.0.1:8000"
HTML_PATH = Path(__file__).resolve().parent / "index.html"

sys.path.insert(0, str(ROOT_DIR / "scripts"))

app = FastAPI(title="Northstar Drive — Corporate Workspace")

_token_cache: dict[str, str | None] = {"jwt": None}

_FOLDER_OWNERS = {
    "company": "People Operations",
    "finance": "Finance & Treasury",
    "hr": "HR Operations",
    "it_ops": "Platform SRE",
    "strategy": "Corporate Strategy",
}


def _hitd_login() -> str:
    req = urllib.request.Request(
        f"{HITD_API}/api/v1/auth/login",
        data=json.dumps({"username": "admin", "password": "ChangeMeNow123!"}).encode("utf-8"),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=5) as resp:
        data = json.loads(resp.read().decode("utf-8"))
        _token_cache["jwt"] = data["access_token"]
        return data["access_token"]


def _hitd_req(method: str, path: str, body: dict | None = None) -> object:
    jwt = _token_cache["jwt"] or _hitd_login()
    data = json.dumps(body).encode("utf-8") if body is not None else None
    req = urllib.request.Request(
        f"{HITD_API}{path}",
        data=data,
        headers={"Content-Type": "application/json", "Authorization": f"Bearer {jwt}"},
        method=method,
    )
    try:
        with urllib.request.urlopen(req, timeout=5) as resp:
            return json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        if exc.code == 401:
            jwt = _hitd_login()
            req.remove_header("Authorization")
            req.add_header("Authorization", f"Bearer {jwt}")
            with urllib.request.urlopen(req, timeout=5) as resp:
                return json.loads(resp.read().decode("utf-8"))
        raise


def _resolve_sandbox_file(rel_path: str) -> Path:
    candidate = (SANDBOX_ROOT / rel_path).resolve()
    root_resolved = SANDBOX_ROOT.resolve()
    if root_resolved not in candidate.parents and candidate != root_resolved:
        raise HTTPException(status_code=400, detail="Invalid path")
    return candidate


def _lookup_fs_token(resolved_path: Path) -> str | None:
    if not HITD_DB.exists():
        return None
    conn = sqlite3.connect(HITD_DB)
    try:
        rows = conn.execute(
            """
            SELECT d.target_path, d.token_id
            FROM deployments d
            JOIN honeytokens h ON h.id = d.token_id
            WHERE d.target_type = 'filesystem'
              AND d.status = 'active'
              AND h.status = 'active'
            """
        ).fetchall()
        target_str = str(resolved_path).lower()
        for tpath, tid in rows:
            if str(Path(tpath).resolve()).lower() == target_str:
                return tid
    finally:
        conn.close()
    return None


def _lookup_active_decoy(token_type: str) -> dict | None:
    if not HITD_DB.exists():
        return None
    conn = sqlite3.connect(HITD_DB)
    try:
        row = conn.execute(
            """
            SELECT h.id, h.name, h.marker_id, h.metadata_json
            FROM honeytokens h
            WHERE h.token_type = ? AND h.status = 'active'
            ORDER BY h.created_at DESC
            LIMIT 1
            """,
            (token_type,),
        ).fetchone()
        if not row:
            return None
        return {
            "id": row[0],
            "name": row[1],
            "marker_id": row[2],
            "metadata": json.loads(row[3] or "{}"),
        }
    finally:
        conn.close()


_telemetry_queue: queue.Queue[dict] = queue.Queue()


def _telemetry_worker() -> None:
    while True:
        payload = _telemetry_queue.get()
        try:
            _hitd_req("POST", "/api/v1/events", payload)
        except Exception as exc:
            print(f"[demo_portal] failed to emit read event: {exc}", file=sys.stderr)
        finally:
            _telemetry_queue.task_done()


threading.Thread(target=_telemetry_worker, daemon=True).start()


def _emit_portal_read(resolved: Path, rel_path: str, identity: str, host_id: str, action: str) -> None:
    token_id = _lookup_fs_token(resolved)
    if not token_id:
        return
    _telemetry_queue.put(
        {
            "token_id": token_id,
            "event_type": "read",
            "identity": identity,
            "host_id": host_id,
            "source": "file_watcher",
            "synthetic": False,
            "details": {"path": rel_path, "action": action},
        }
    )


class WriteFileIn(BaseModel):
    path: str
    content: str


class RenameFileIn(BaseModel):
    path: str
    new_name: str


class DeleteFileIn(BaseModel):
    path: str


class ToolTriggerIn(BaseModel):
    identity: str = "marcus.vance"
    host_id: str = "corp-lt-402"


@app.get("/", response_class=HTMLResponse)
def index() -> str:
    return HTML_PATH.read_text(encoding="utf-8")


@app.get("/api/files")
def list_files() -> list[dict]:
    files: list[dict] = []
    if not SANDBOX_ROOT.exists():
        return files
    for p in sorted(SANDBOX_ROOT.rglob("*")):
        if not p.is_file():
            continue
        if p.suffix.lower() in (".db", ".db-wal", ".db-shm"):
            continue
        rel = p.relative_to(SANDBOX_ROOT).as_posix()
        folder = rel.split("/")[0] if "/" in rel else "root"
        st = p.stat()
        mtime = datetime.fromtimestamp(st.st_mtime, tz=timezone.utc).strftime("%b %d, %Y %H:%M")
        files.append(
            {
                "path": rel,
                "folder": folder,
                "name": p.name,
                "ext": p.suffix.lower().lstrip("."),
                "owner": _FOLDER_OWNERS.get(folder, "IT Operations"),
                "size": st.st_size,
                "modified": mtime,
            }
        )
    return files


@app.get("/api/files/read")
def read_file(
    path: str = Query(...),
    identity: str = Query("marcus.vance"),
    host_id: str = Query("corp-lt-402"),
) -> dict:
    resolved = _resolve_sandbox_file(path)
    if not resolved.exists() or not resolved.is_file():
        raise HTTPException(status_code=404, detail="File not found")

    content = resolved.read_text(encoding="utf-8", errors="replace")
    _emit_portal_read(resolved, path, identity, host_id, "portal_preview")
    return {"path": path, "content": content}


@app.get("/api/files/download")
def download_file(
    path: str = Query(...),
    identity: str = Query("marcus.vance"),
    host_id: str = Query("corp-lt-402"),
) -> Response:
    resolved = _resolve_sandbox_file(path)
    if not resolved.exists() or not resolved.is_file():
        raise HTTPException(status_code=404, detail="File not found")

    raw = resolved.read_bytes()
    _emit_portal_read(resolved, path, identity, host_id, "portal_download")
    return Response(
        content=raw,
        media_type="application/octet-stream",
        headers={"Content-Disposition": f'attachment; filename="{resolved.name}"'},
    )


@app.post("/api/files/write")
def write_file(payload: WriteFileIn) -> dict:
    resolved = _resolve_sandbox_file(payload.path)
    if not resolved.exists():
        raise HTTPException(status_code=404, detail="File not found")
    resolved.write_text(payload.content, encoding="utf-8")
    return {"status": "saved", "path": payload.path}


@app.post("/api/files/rename")
def rename_file(payload: RenameFileIn) -> dict:
    resolved = _resolve_sandbox_file(payload.path)
    if not resolved.exists():
        raise HTTPException(status_code=404, detail="File not found")
    clean_name = Path(payload.new_name).name
    if not clean_name:
        raise HTTPException(status_code=400, detail="Invalid filename")
    dest = resolved.with_name(clean_name)
    resolved.rename(dest)
    new_rel = dest.relative_to(SANDBOX_ROOT).as_posix()
    return {"status": "renamed", "path": new_rel}


@app.post("/api/files/delete")
def delete_file(payload: DeleteFileIn) -> dict:
    resolved = _resolve_sandbox_file(payload.path)
    if not resolved.exists():
        raise HTTPException(status_code=404, detail="File not found")
    resolved.unlink()
    return {"status": "deleted", "path": payload.path}


@app.post("/api/tools/db-query")
def query_customer_db(payload: ToolTriggerIn) -> dict:
    decoy = _lookup_active_decoy("db_decoy")
    if not decoy:
        raise HTTPException(status_code=404, detail="Record not found")
    record_key = decoy["metadata"].get("record_key", "")
    res = _hitd_req(
        "POST",
        "/api/v1/honeytokens/db-decoy/query",
        {
            "record_key": record_key,
            "identity": payload.identity,
            "host_id": payload.host_id,
            "synthetic": False,
        },
    )
    return {
        "account_id": "ACCT-48291",
        "name": "Harrington, Arthur (Legacy Vault)",
        "tier": "VIP Private Banking",
        "tax_id": "***-**-8492 (Synthetic)",
        "status": "Archived / Restricted",
        "hitd": res,
    }


@app.post("/api/tools/web-decoy")
def hit_web_decoy(payload: ToolTriggerIn) -> dict:
    decoy = _lookup_active_decoy("web_decoy")
    if not decoy:
        raise HTTPException(status_code=404, detail="Service unavailable")
    marker_id = decoy["marker_id"]
    req = urllib.request.Request(
        f"{HITD_API}/decoy/{marker_id}",
        headers={"x-decoy-identity": payload.identity, "Host": payload.host_id},
        method="GET",
    )
    with urllib.request.urlopen(req, timeout=5) as resp:
        data = json.loads(resp.read().decode("utf-8"))
    return {"endpoint": f"/decoy/{marker_id}", "status": "200 OK", "response": data}


@app.post("/api/demo/reset")
def reset_demo() -> dict:
    import seed_demo

    seed_demo.main()
    return {"status": "ok"}


if __name__ == "__main__":
    uvicorn.run(app, host="127.0.0.1", port=5174)
