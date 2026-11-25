"""M5 SSE live-stream test: verify real file touch produces SSE live_event within <5s over HTTP."""

from __future__ import annotations

import asyncio
import json
import socket
import threading
import time
from pathlib import Path

import httpx
import pytest
import uvicorn

from app.core.config import get_settings
from app.main import create_app


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


@pytest.mark.asyncio
async def test_sse_receives_live_event_within_5s(tmp_path: Path, monkeypatch) -> None:
    sandbox_dir = tmp_path / "sandbox"
    sandbox_dir.mkdir()
    db_file = tmp_path / "test_m5_sse.db"

    monkeypatch.setenv("HITD_DB_URL", f"sqlite+aiosqlite:///{db_file.as_posix()}")
    monkeypatch.setenv("HITD_SANDBOX_ROOTS", str(sandbox_dir))
    get_settings.cache_clear()

    settings = get_settings()
    app = create_app()
    port = _free_port()
    config = uvicorn.Config(app, host="127.0.0.1", port=port, log_level="warning")
    server = uvicorn.Server(config)
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()

    try:
        base_url = f"http://127.0.0.1:{port}"
        async with httpx.AsyncClient(base_url=base_url, timeout=10.0) as client:
            for _ in range(40):
                try:
                    h = await client.get("/health")
                    if h.status_code == 200:
                        break
                except httpx.HTTPError:
                    await asyncio.sleep(0.1)

            login_resp = await client.post(
                "/api/v1/auth/login",
                json={"username": settings.default_admin_user, "password": settings.default_admin_password},
            )
            assert login_resp.status_code == 200
            jwt_token = login_resp.json()["access_token"]
            hdrs = {"Authorization": f"Bearer {jwt_token}"}

            tok = (
                await client.post(
                    "/api/v1/honeytokens",
                    json={"name": "Live SSE Doc", "token_type": "file_decoy"},
                    headers=hdrs,
                )
            ).json()
            dep = (
                await client.post(
                    f"/api/v1/honeytokens/{tok['id']}/deploy",
                    json={"target_path": "live_sse.txt", "assigned_identity": "sse-user"},
                    headers=hdrs,
                )
            ).json()
            fpath = Path(dep["target_path"])

            received: list[dict] = []
            connected_evt = asyncio.Event()

            async def _read_stream():
                async with client.stream("GET", f"/api/v1/events/stream?token={jwt_token}") as resp:
                    assert resp.status_code == 200
                    async for line in resp.aiter_lines():
                        if '"status": "ok"' in line:
                            connected_evt.set()
                        elif line.startswith("data: ") and '"identity"' in line:
                            received.append(json.loads(line[6:]))
                            break

            stream_task = asyncio.create_task(_read_stream())
            await asyncio.wait_for(connected_evt.wait(), timeout=3.0)

            t_start = time.monotonic()
            with fpath.open("a", encoding="utf-8") as fh:
                fh.write("\n# live sse touch\n")

            await asyncio.wait_for(stream_task, timeout=5.0)
            elapsed = time.monotonic() - t_start
            assert elapsed < 5.0
            assert len(received) == 1
            assert received[0]["token_id"] == tok["id"]
            assert received[0]["source"] == "file_watcher"
    finally:
        server.should_exit = True
        thread.join(timeout=3.0)
        get_settings.cache_clear()
