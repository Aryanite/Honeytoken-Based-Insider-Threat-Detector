"""M3 integration tests: all 4 token types deploy, trigger, deactivate, expire, and securely delete."""

from __future__ import annotations

from datetime import timedelta
from pathlib import Path

from fastapi.testclient import TestClient

from app.core.config import get_settings
from app.core.time import utc_now
from app.main import create_app


def _auth_headers(client: TestClient) -> dict[str, str]:
    settings = get_settings()
    resp = client.post(
        "/api/v1/auth/login",
        json={"username": settings.default_admin_user, "password": settings.default_admin_password},
    )
    assert resp.status_code == 200
    return {"Authorization": f"Bearer {resp.json()['access_token']}"}


def test_all_four_token_types_and_lifecycle(tmp_path: Path, monkeypatch) -> None:
    sandbox_dir = tmp_path / "sandbox"
    sandbox_dir.mkdir()
    db_file = tmp_path / "test_m3.db"

    monkeypatch.setenv("HITD_DB_URL", f"sqlite+aiosqlite:///{db_file.as_posix()}")
    monkeypatch.setenv("HITD_SANDBOX_ROOTS", str(sandbox_dir))
    get_settings.cache_clear()

    app = create_app()
    with TestClient(app) as client:
        headers = _auth_headers(client)

        f_tok = client.post(
            "/api/v1/honeytokens", json={"name": "Merger Memo", "token_type": "file_decoy"}, headers=headers
        ).json()
        f_dep = client.post(
            f"/api/v1/honeytokens/{f_tok['id']}/deploy", json={"target_path": "memo.txt"}, headers=headers
        )
        assert f_dep.status_code == 201
        assert Path(f_dep.json()["target_path"]).exists()

        c_tok = client.post(
            "/api/v1/honeytokens",
            json={"name": "Prod Env", "token_type": "credential_file", "metadata": {"variant": "env"}},
            headers=headers,
        ).json()
        c_dep = client.post(
            f"/api/v1/honeytokens/{c_tok['id']}/deploy", json={"target_path": "creds/.env"}, headers=headers
        )
        assert c_dep.status_code == 201
        c_path = Path(c_dep.json()["target_path"])
        assert "AKIAHITDFAKE" in c_path.read_text(encoding="utf-8")

        d_tok = client.post(
            "/api/v1/honeytokens", json={"name": "VIP Payroll Row", "token_type": "db_decoy"}, headers=headers
        ).json()
        d_dep = client.post(
            f"/api/v1/honeytokens/{d_tok['id']}/deploy", json={"target_path": "db_decoy_records"}, headers=headers
        )
        assert d_dep.status_code == 201
        record_key = d_dep.json()["target_path"].split(":", 1)[1]
        db_hit = client.post(
            "/api/v1/honeytokens/db-decoy/query",
            json={"record_key": record_key, "identity": "analyst-rogue", "host_id": "ws-99"},
            headers=headers,
        )
        assert db_hit.status_code == 200
        assert db_hit.json()["found"] is True

        w_tok = client.post(
            "/api/v1/honeytokens", json={"name": "Admin Backup Portal", "token_type": "web_decoy"}, headers=headers
        ).json()
        w_dep = client.post(
            f"/api/v1/honeytokens/{w_tok['id']}/deploy", json={"target_path": "/decoy"}, headers=headers
        )
        assert w_dep.status_code == 201
        web_path = w_dep.json()["target_path"]
        w_hit = client.get(web_path, headers={"x-decoy-identity": "insider-web"})
        assert w_hit.status_code == 200
        assert w_hit.json()["reference"] == w_tok["marker_id"]

        events = client.get("/api/v1/events", headers=headers).json()
        sources = {e["source"] for e in events}
        assert {"db_wrapper", "web_decoy"}.issubset(sources)

        deact = client.post(f"/api/v1/honeytokens/{w_tok['id']}/deactivate", headers=headers)
        assert deact.status_code == 200 and deact.json()["status"] == "inactive"
        assert client.get(web_path).status_code == 404

        past_tok = client.post(
            "/api/v1/honeytokens",
            json={
                "name": "Expired",
                "token_type": "file_decoy",
                "expires_at": (utc_now() - timedelta(minutes=5)).isoformat(),
            },
            headers=headers,
        ).json()
        past_dep = client.post(
            f"/api/v1/honeytokens/{past_tok['id']}/deploy", json={"target_path": "expired.txt"}, headers=headers
        )
        assert past_dep.status_code == 400

        del_resp = client.delete(f"/api/v1/honeytokens/{c_tok['id']}", headers=headers)
        assert del_resp.status_code == 200
        assert del_resp.json()["files_wiped"] == 1
        assert not c_path.exists()

    get_settings.cache_clear()
