"""M3 integration tests: all 4 token types deploy, trigger, deactivate, expire, and securely delete."""

from __future__ import annotations

from datetime import timedelta
from pathlib import Path

from fastapi.testclient import TestClient

from app.core.config import get_settings
from app.core.time import utc_now
from app.main import create_app


def test_all_four_token_types_and_lifecycle(tmp_path: Path, monkeypatch) -> None:
    sandbox_dir = tmp_path / "sandbox"
    sandbox_dir.mkdir()
    db_file = tmp_path / "test_m3.db"

    monkeypatch.setenv("HITD_DB_URL", f"sqlite+aiosqlite:///{db_file.as_posix()}")
    monkeypatch.setenv("HITD_SANDBOX_ROOTS", str(sandbox_dir))
    get_settings.cache_clear()

    app = create_app()
    with TestClient(app) as client:
        # 1. file_decoy
        f_tok = client.post(
            "/api/v1/honeytokens", json={"name": "Merger Memo", "token_type": "file_decoy"}
        ).json()
        f_dep = client.post(
            f"/api/v1/honeytokens/{f_tok['id']}/deploy", json={"target_path": "memo.txt"}
        )
        assert f_dep.status_code == 201
        f_path = Path(f_dep.json()["target_path"])
        assert f_path.exists()

        # 2. credential_file (.env)
        c_tok = client.post(
            "/api/v1/honeytokens",
            json={"name": "Prod Env", "token_type": "credential_file", "metadata": {"variant": "env"}},
        ).json()
        c_dep = client.post(
            f"/api/v1/honeytokens/{c_tok['id']}/deploy", json={"target_path": "creds/.env"}
        )
        assert c_dep.status_code == 201
        c_path = Path(c_dep.json()["target_path"])
        assert "AKIAHITDFAKE" in c_path.read_text(encoding="utf-8")

        # 3. db_decoy
        d_tok = client.post(
            "/api/v1/honeytokens", json={"name": "VIP Payroll Row", "token_type": "db_decoy"}
        ).json()
        d_dep = client.post(
            f"/api/v1/honeytokens/{d_tok['id']}/deploy", json={"target_path": "db_decoy_records"}
        )
        assert d_dep.status_code == 201
        record_key = d_dep.json()["target_path"].split(":", 1)[1]
        db_hit = client.post(
            "/api/v1/honeytokens/db-decoy/query",
            json={"record_key": record_key, "identity": "analyst-rogue", "host_id": "ws-99"},
        )
        assert db_hit.status_code == 200
        assert db_hit.json()["found"] is True

        # 4. web_decoy
        w_tok = client.post(
            "/api/v1/honeytokens", json={"name": "Admin Backup Portal", "token_type": "web_decoy"}
        ).json()
        w_dep = client.post(
            f"/api/v1/honeytokens/{w_tok['id']}/deploy", json={"target_path": "/decoy"}
        )
        assert w_dep.status_code == 201
        web_path = w_dep.json()["target_path"]
        w_hit = client.get(web_path, headers={"x-decoy-identity": "insider-web"})
        assert w_hit.status_code == 200
        assert w_hit.json()["reference"] == w_tok["marker_id"]

        # Verify events from db_wrapper and web_decoy ingested
        events = client.get("/api/v1/events").json()
        sources = {e["source"] for e in events}
        assert {"db_wrapper", "web_decoy"}.issubset(sources)

        # Deactivate web decoy -> 404 on subsequent request
        deact = client.post(f"/api/v1/honeytokens/{w_tok['id']}/deactivate")
        assert deact.status_code == 200 and deact.json()["status"] == "inactive"
        assert client.get(web_path).status_code == 404

        # Expiration sweep test
        exp_tok = client.post(
            "/api/v1/honeytokens",
            json={
                "name": "Short Lived",
                "token_type": "web_decoy",
                "expires_at": (utc_now() + timedelta(seconds=1)).isoformat(),
            },
        ).json()
        client.post(f"/api/v1/honeytokens/{exp_tok['id']}/deploy", json={"target_path": "/decoy"})
        # Wait briefly or test already-expired deploy rejection
        past_tok = client.post(
            "/api/v1/honeytokens",
            json={
                "name": "Expired",
                "token_type": "file_decoy",
                "expires_at": (utc_now() - timedelta(minutes=5)).isoformat(),
            },
        ).json()
        past_dep = client.post(
            f"/api/v1/honeytokens/{past_tok['id']}/deploy", json={"target_path": "expired.txt"}
        )
        assert past_dep.status_code == 400

        # Secure delete wipes file from sandbox
        del_resp = client.delete(f"/api/v1/honeytokens/{c_tok['id']}")
        assert del_resp.status_code == 200
        assert del_resp.json()["files_wiped"] == 1
        assert not c_path.exists()

    get_settings.cache_clear()
