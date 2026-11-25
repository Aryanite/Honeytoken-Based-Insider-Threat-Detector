"""M1 vertical slice integration test: create -> deploy -> real FS touch -> watchdog -> R1 -> alert."""

from __future__ import annotations

import time
from pathlib import Path

from fastapi.testclient import TestClient

from app.core.config import get_settings
from app.main import create_app


def _auth_headers(client: TestClient) -> dict[str, str]:
    settings = get_settings()
    resp = client.post(
        "/api/v1/auth/login",
        json={"username": settings.default_admin_user, "password": settings.default_admin_password},
    )
    assert resp.status_code == 200, resp.text
    return {"Authorization": f"Bearer {resp.json()['access_token']}"}


def test_m1_vertical_slice_file_touch_generates_alert(tmp_path: Path, monkeypatch) -> None:
    sandbox_dir = tmp_path / "sandbox"
    sandbox_dir.mkdir()
    db_file = tmp_path / "test_m1.db"

    monkeypatch.setenv("HITD_DB_URL", f"sqlite+aiosqlite:///{db_file.as_posix()}")
    monkeypatch.setenv("HITD_SANDBOX_ROOTS", str(sandbox_dir))
    get_settings.cache_clear()

    app = create_app()
    with TestClient(app) as client:
        headers = _auth_headers(client)

        create_resp = client.post(
            "/api/v1/honeytokens",
            json={"name": "Q4 Payroll Forecast", "token_type": "file_decoy", "category": "financial_file"},
            headers=headers,
        )
        assert create_resp.status_code == 201, create_resp.text
        token = create_resp.json()
        token_id = token["id"]
        assert token["status"] == "draft"

        deploy_resp = client.post(
            f"/api/v1/honeytokens/{token_id}/deploy",
            json={
                "target_path": "finance/q4_payroll.csv",
                "host_id": "ws-test-01",
                "assigned_identity": "insider-alice",
            },
            headers=headers,
        )
        assert deploy_resp.status_code == 201, deploy_resp.text
        deployed_path = Path(deploy_resp.json()["target_path"])
        assert deployed_path.exists()

        for i in range(3):
            time.sleep(0.15)
            with deployed_path.open("a", encoding="utf-8") as fh:
                fh.write(f"\n# accessed {i}\n")

        alerts = []
        deadline = time.monotonic() + 3.0
        while time.monotonic() < deadline:
            resp = client.get("/api/v1/alerts", headers=headers)
            assert resp.status_code == 200
            alerts = resp.json()
            if alerts:
                break
            time.sleep(0.1)

        assert len(alerts) >= 1, "Expected alert generated from real file touch"
        alert = alerts[0]
        assert alert["token_id"] == token_id
        assert alert["status"] == "open"
        assert alert["synthetic"] is False

        events_resp = client.get("/api/v1/events", headers=headers)
        assert events_resp.status_code == 200
        events = events_resp.json()
        assert any(e["token_id"] == token_id and e["source"] == "file_watcher" for e in events)

    get_settings.cache_clear()
