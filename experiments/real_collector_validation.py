"""Phase A6 functional validation of real collectors against an authorized sandbox directory.

Tests real file-system watchdog collection (file_decoy, credential_file), database decoy
wrapper (db_decoy), and local HTTP decoy endpoint (web_decoy) through the full FastAPI
lifespan, async ingestion queue, SQLite persistence, and alerting pipeline.

Does NOT simulate a human user study; measures actual collector event coverage and
action-to-alert latency on the active host OS, and checks whether Linux (WSL2/Docker)
is available for cross-OS comparison.
"""

from __future__ import annotations

import csv
import os
import platform
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

from fastapi.testclient import TestClient

REPO_ROOT = Path(__file__).resolve().parent.parent
BACKEND_DIR = REPO_ROOT / "backend"
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from app.core.config import get_settings  # noqa: E402
from app.main import create_app  # noqa: E402

OUT_CSV = REPO_ROOT / "results" / "tables" / "real_collector_coverage.csv"


def _probe_linux_runtime() -> tuple[bool, str]:
    """Return whether WSL2 or Docker Linux runtime is usable on the host."""
    try:
        wsl_res = subprocess.run(["wsl", "-l", "-q"], capture_output=True, text=True, timeout=5)
        distros = [line.strip().replace("\x00", "") for line in wsl_res.stdout.splitlines() if line.strip()]
        if wsl_res.returncode == 0 and distros:
            return True, f"WSL2 distros: {', '.join(distros)}"
    except Exception:
        pass
    try:
        dk_res = subprocess.run(["docker", "ps"], capture_output=True, text=True, timeout=5)
        if dk_res.returncode == 0:
            return True, "Docker engine available"
    except Exception:
        pass
    return False, "No WSL2 distro installed and no running Docker/Podman Linux VM on host"


def _poll_new_counts(
    client: TestClient,
    headers: dict[str, str],
    seen_event_ids: set[str],
    seen_alert_ids: set[str],
    target_token_ids: set[str],
    t0: float,
    timeout_s: float = 1.8,
) -> tuple[list[dict[str, Any]], float | None, float | None]:
    deadline = t0 + timeout_s
    event_ms: float | None = None
    alert_ms: float | None = None
    matched_events: list[dict[str, Any]] = []
    while time.perf_counter() < deadline:
        evs = client.get("/api/v1/events", params={"limit": 100}, headers=headers).json()
        als = client.get("/api/v1/alerts", params={"limit": 100}, headers=headers).json()
        now = time.perf_counter()
        new_evs = [
            e for e in evs if e["id"] not in seen_event_ids and e["token_id"] in target_token_ids
        ]
        new_als = [
            a for a in als if a["id"] not in seen_alert_ids and a["token_id"] in target_token_ids
        ]
        if event_ms is None and new_evs:
            event_ms = round((now - t0) * 1000.0, 2)
            matched_events = new_evs
        if alert_ms is None and new_als:
            alert_ms = round((now - t0) * 1000.0, 2)
        if event_ms is not None and alert_ms is not None:
            return matched_events, event_ms, alert_ms
        time.sleep(0.025)
    evs = client.get("/api/v1/events", params={"limit": 100}, headers=headers).json()
    matched_events = [
        e for e in evs if e["id"] not in seen_event_ids and e["token_id"] in target_token_ids
    ]
    return matched_events, event_ms, alert_ms


def run_validation() -> list[dict[str, Any]]:
    host_os = f"{platform.system()} {platform.release()}"
    rows: list[dict[str, Any]] = []

    with tempfile.TemporaryDirectory(prefix="hitd_real_val_") as tmp_dir:
        tmp_path = Path(tmp_dir)
        sandbox = tmp_path / "sandbox"
        sandbox.mkdir(parents=True, exist_ok=True)
        db_file = tmp_path / "real_val.db"

        os.environ["HITD_DB_URL"] = f"sqlite+aiosqlite:///{db_file.as_posix()}"
        os.environ["HITD_SANDBOX_ROOTS"] = str(sandbox)
        os.environ["HITD_DEFAULT_ADMIN_USER"] = "valadmin"
        os.environ["HITD_DEFAULT_ADMIN_PASSWORD"] = "ValAdminPass!123"
        os.environ["HITD_JWT_SECRET"] = "validation-secret-minimum-32-chars-xx"
        os.environ["HITD_RETENTION_DAYS"] = "0"
        get_settings.cache_clear()

        app = create_app()
        with TestClient(app) as client:
            tok_resp = client.post(
                "/api/v1/auth/login",
                json={"username": "valadmin", "password": "ValAdminPass!123"},
            )
            tok_resp.raise_for_status()
            headers = {"Authorization": f"Bearer {tok_resp.json()['access_token']}"}

            # Deploy 1 file_decoy, 1 extra file_decoy for move/delete, 1 credential_file, 1 db_decoy, 1 web_decoy
            # Also deploy 3 extra tokens for rapid enumeration (so total 4 tokens touched in burst -> high risk alert)
            f1 = client.post(
                "/api/v1/honeytokens",
                json={"name": "FinDecoy", "token_type": "file_decoy", "category": "file_decoy"},
                headers=headers,
            ).json()
            d1 = client.post(
                f"/api/v1/honeytokens/{f1['id']}/deploy",
                json={"target_path": "finance/salaries_decoy.csv", "host_id": "ws-val-01", "assigned_identity": "val-user-1"},
                headers=headers,
            ).json()
            f1_path = Path(d1["target_path"])

            f2 = client.post(
                "/api/v1/honeytokens",
                json={"name": "MoveDelDecoy", "token_type": "file_decoy", "category": "file_decoy"},
                headers=headers,
            ).json()
            d2 = client.post(
                f"/api/v1/honeytokens/{f2['id']}/deploy",
                json={"target_path": "ops/runbook_decoy.txt", "host_id": "ws-val-01", "assigned_identity": "val-user-2"},
                headers=headers,
            ).json()
            f2_path = Path(d2["target_path"])

            c1 = client.post(
                "/api/v1/honeytokens",
                json={"name": "CredDecoy", "token_type": "credential_file", "category": "credential_file"},
                headers=headers,
            ).json()
            dc1 = client.post(
                f"/api/v1/honeytokens/{c1['id']}/deploy",
                json={"target_path": "creds/aws_decoy.env", "host_id": "ws-val-01", "assigned_identity": "val-user-3"},
                headers=headers,
            ).json()
            c1_path = Path(dc1["target_path"])

            db_tok = client.post(
                "/api/v1/honeytokens",
                json={"name": "DbDecoyVal", "token_type": "db_decoy", "category": "db_decoy"},
                headers=headers,
            ).json()
            db_dep = client.post(
                f"/api/v1/honeytokens/{db_tok['id']}/deploy",
                json={"target_path": "sqlite", "host_id": "db-val-01", "assigned_identity": "val-user-db"},
                headers=headers,
            ).json()
            record_key = db_dep["target_path"].split("db_decoy_records:", 1)[1]

            web_tok = client.post(
                "/api/v1/honeytokens",
                json={"name": "WebDecoyVal", "token_type": "web_decoy", "category": "web_decoy"},
                headers=headers,
            ).json()
            web_dep = client.post(
                f"/api/v1/honeytokens/{web_tok['id']}/deploy",
                json={"target_path": "local-web", "host_id": "web-val-01", "assigned_identity": "val-user-web"},
                headers=headers,
            ).json()
            web_path = web_dep["target_path"]

            # Extra 4 tokens for rapid enumeration test (4 tokens in 1 identity)
            enum_paths: list[Path] = []
            enum_ids: set[str] = set()
            for idx in range(4):
                etok = client.post(
                    "/api/v1/honeytokens",
                    json={"name": f"EnumDoc{idx}", "token_type": "file_decoy", "category": "file_decoy"},
                    headers=headers,
                ).json()
                edep = client.post(
                    f"/api/v1/honeytokens/{etok['id']}/deploy",
                    json={
                        "target_path": f"enum/doc_{idx}.txt",
                        "host_id": "ws-val-01",
                        "assigned_identity": "val-enum-user",
                    },
                    headers=headers,
                ).json()
                enum_paths.append(Path(edep["target_path"]))
                enum_ids.add(etok["id"])

            # Wait briefly for initial deploy mtime/observer settle
            time.sleep(0.5)

            def measure_action(
                token_type: str,
                action_name: str,
                target_token_ids: set[str],
                fn: Any,
                *,
                notes: str = "",
                timeout_s: float = 1.6,
            ) -> None:
                seen_ev = {
                    e["id"] for e in client.get("/api/v1/events", params={"limit": 100}, headers=headers).json()
                }
                seen_al = {
                    a["id"] for a in client.get("/api/v1/alerts", params={"limit": 100}, headers=headers).json()
                }
                t0 = time.perf_counter()
                fn()
                new_evs, ev_ms, al_ms = _poll_new_counts(
                    client, headers, seen_ev, seen_al, target_token_ids, t0, timeout_s=timeout_s
                )
                mapped = ",".join(sorted({e["event_type"] for e in new_evs})) if new_evs else "NONE"
                rows.append(
                    {
                        "os": host_os,
                        "collector": (
                            "watchdog_fs"
                            if token_type in ("file_decoy", "credential_file")
                            else ("db_decoy_wrapper" if token_type == "db_decoy" else "web_decoy_endpoint")
                        ),
                        "token_type": token_type,
                        "action": action_name,
                        "event_received": "YES" if new_evs else "NO",
                        "mapped_event_type": mapped,
                        "alert_generated": "YES" if al_ms is not None else "NO",
                        "action_to_event_ms": f"{ev_ms:.2f}" if ev_ms is not None else "NA",
                        "action_to_alert_ms": f"{al_ms:.2f}" if al_ms is not None else "NA",
                        "notes": notes,
                    }
                )
                time.sleep(0.35)

            # 1. file_decoy actions
            def _open_only(p: Path) -> None:
                with p.open("r", encoding="utf-8"):
                    pass

            def _read_only(p: Path) -> None:
                _ = p.read_text(encoding="utf-8")

            def _modify(p: Path) -> None:
                with p.open("a", encoding="utf-8") as fh:
                    fh.write("\n# accessed\n")

            def _copy_file(p: Path) -> None:
                shutil.copy2(p, p.parent / f"copied_{p.name}")

            def _move_file(p: Path) -> Path:
                dst = p.parent / f"moved_{p.name}"
                shutil.move(str(p), str(dst))
                return dst

            def _delete_file(p: Path) -> None:
                p.unlink()

            measure_action(
                "file_decoy",
                "open",
                {f1["id"]},
                lambda: _open_only(f1_path),
                notes="Windows ReadDirectoryChangesW does not emit open-only handle events",
            )
            measure_action(
                "file_decoy",
                "read",
                {f1["id"]},
                lambda: _read_only(f1_path),
                notes="Windows ReadDirectoryChangesW does not emit file read events without SACL/ETW",
            )
            measure_action(
                "file_decoy",
                "copy",
                {f1["id"]},
                lambda: _copy_file(f1_path),
                notes="Copying source decoy only reads src and writes an unregistered destination path",
            )
            measure_action(
                "file_decoy",
                "modify",
                {f1["id"]},
                lambda: _modify(f1_path),
                notes="Watchdog detects modified content",
            )
            moved_dst = f2_path.parent / f"moved_{f2_path.name}"
            measure_action(
                "file_decoy",
                "move",
                {f2["id"]},
                lambda: shutil.move(str(f2_path), str(moved_dst)),
                notes="Watchdog reports FileMovedEvent for registered src_path",
            )
            # Re-test delete on f1_path (registered path still tracked)
            measure_action(
                "file_decoy",
                "delete",
                {f1["id"]},
                lambda: _delete_file(f1_path),
                notes="Watchdog reports FileDeletedEvent for registered decoy path",
            )

            # Rapid enumeration: first read-only across 4 tokens, then write-touch across 4 tokens
            measure_action(
                "file_decoy",
                "rapid_enumeration_read_only",
                enum_ids,
                lambda: [p.read_text(encoding="utf-8") for p in enum_paths],
                notes="Read-only sweep of 4 tokens produces zero watchdog events on Windows",
            )
            measure_action(
                "file_decoy",
                "rapid_enumeration_modify",
                enum_ids,
                lambda: [_modify(p) for p in enum_paths],
                notes="Mutating sweep across 4 tokens triggers R3+R6 enumeration alerts",
            )

            # 2. credential_file actions
            measure_action(
                "credential_file",
                "open",
                {c1["id"]},
                lambda: _open_only(c1_path),
                notes="Windows ReadDirectoryChangesW does not emit open events",
            )
            measure_action(
                "credential_file",
                "read",
                {c1["id"]},
                lambda: _read_only(c1_path),
                notes="Windows ReadDirectoryChangesW does not emit read events",
            )
            measure_action(
                "credential_file",
                "modify",
                {c1["id"]},
                lambda: _modify(c1_path),
                notes="Watchdog detects modification of credential decoy (sensitivity=5.0 -> alert)",
            )
            measure_action(
                "credential_file",
                "delete",
                {c1["id"]},
                lambda: _delete_file(c1_path),
                notes="Watchdog detects deletion of credential decoy",
            )

            # 3. db_decoy action
            measure_action(
                "db_decoy",
                "query",
                {db_tok["id"]},
                lambda: client.post(
                    "/api/v1/honeytokens/db-decoy/query",
                    json={"record_key": record_key, "identity": "val-user-db", "host_id": "db-val-01"},
                    headers=headers,
                ),
                notes="Application-level DB decoy wrapper emits query event directly (sensitivity=4.0)",
            )

            # 4. web_decoy action
            measure_action(
                "web_decoy",
                "http_request",
                {web_tok["id"]},
                lambda: client.get(web_path, headers={"x-decoy-identity": "val-user-web"}),
                notes="FastAPI web decoy route emits http_request event (single hit below high-score threshold)",
            )

    # Probe Linux runtime (WSL2 / Docker) cleanly without fabricating results
    linux_ok, linux_note = _probe_linux_runtime()
    if not linux_ok:
        for ttype, action in [
            ("file_decoy", "open"),
            ("file_decoy", "read"),
            ("file_decoy", "modify"),
            ("file_decoy", "move"),
            ("file_decoy", "delete"),
            ("credential_file", "open"),
            ("credential_file", "read"),
        ]:
            rows.append(
                {
                    "os": "Linux (WSL2/Docker)",
                    "collector": "watchdog_inotify",
                    "token_type": ttype,
                    "action": action,
                    "event_received": "NOT_RUN",
                    "mapped_event_type": "NOT_RUN",
                    "alert_generated": "NOT_RUN",
                    "action_to_event_ms": "NA",
                    "action_to_alert_ms": "NA",
                    "notes": f"UNAVAILABLE_ON_HOST: {linux_note}",
                }
            )

    get_settings.cache_clear()

    OUT_CSV.parent.mkdir(parents=True, exist_ok=True)
    fieldnames = [
        "os",
        "collector",
        "token_type",
        "action",
        "event_received",
        "mapped_event_type",
        "alert_generated",
        "action_to_event_ms",
        "action_to_alert_ms",
        "notes",
    ]
    with OUT_CSV.open("w", newline="", encoding="utf-8") as fh:
        writer = csv.DictWriter(fh, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(rows)

    print(f"Wrote {len(rows)} validation rows -> {OUT_CSV}")
    for r in rows:
        print(
            f"  [{r['os']}] {r['token_type']}.{r['action']}: "
            f"event={r['event_received']} ({r['mapped_event_type']}), "
            f"alert={r['alert_generated']}, ev_ms={r['action_to_event_ms']}, al_ms={r['action_to_alert_ms']}"
        )
    return rows


if __name__ == "__main__":
    run_validation()
