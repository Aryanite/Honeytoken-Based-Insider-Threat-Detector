"""M4 integration tests: 3-role RBAC enforcement, collector HMAC ingestion, audit tamper check, retention."""

from __future__ import annotations

import sqlite3
import time
from datetime import timedelta
from pathlib import Path

from fastapi.testclient import TestClient

from app.core.config import get_settings
from app.core.security import sign_collector_payload
from app.core.time import utc_now
from app.main import create_app


def _login(client: TestClient, username: str, password: str) -> dict[str, str]:
    r = client.post("/api/v1/auth/login", json={"username": username, "password": password})
    assert r.status_code == 200, r.text
    return {"Authorization": f"Bearer {r.json()['access_token']}"}


def test_rbac_audit_tamper_detection_and_retention(tmp_path: Path, monkeypatch) -> None:
    sandbox_dir = tmp_path / "sandbox"
    sandbox_dir.mkdir()
    db_file = tmp_path / "test_m4.db"

    monkeypatch.setenv("HITD_DB_URL", f"sqlite+aiosqlite:///{db_file.as_posix()}")
    monkeypatch.setenv("HITD_SANDBOX_ROOTS", str(sandbox_dir))
    get_settings.cache_clear()

    settings = get_settings()
    app = create_app()
    with TestClient(app) as client:
        # Unauthenticated blocked
        assert client.get("/api/v1/honeytokens").status_code == 401
        assert client.get("/api/v1/audit").status_code == 401

        admin_hdr = _login(client, settings.default_admin_user, settings.default_admin_password)

        # Create analyst and viewer users
        assert (
            client.post(
                "/api/v1/auth/users",
                json={"username": "analyst1", "password": "Password123!", "role": "analyst"},
                headers=admin_hdr,
            ).status_code
            == 201
        )
        assert (
            client.post(
                "/api/v1/auth/users",
                json={"username": "viewer1", "password": "Password123!", "role": "viewer"},
                headers=admin_hdr,
            ).status_code
            == 201
        )

        analyst_hdr = _login(client, "analyst1", "Password123!")
        viewer_hdr = _login(client, "viewer1", "Password123!")

        # Viewer can read, cannot create/ingest/admin
        assert client.get("/api/v1/honeytokens", headers=viewer_hdr).status_code == 200
        assert client.get("/api/v1/analytics/summary", headers=viewer_hdr).status_code == 200
        assert (
            client.post(
                "/api/v1/honeytokens",
                json={"name": "Nope", "token_type": "file_decoy"},
                headers=viewer_hdr,
            ).status_code
            == 403
        )
        assert client.get("/api/v1/audit", headers=viewer_hdr).status_code == 403

        # Analyst can create/deploy/ingest, cannot access admin endpoints
        tok = client.post(
            "/api/v1/honeytokens",
            json={"name": "Analyst Token", "token_type": "file_decoy"},
            headers=analyst_hdr,
        )
        assert tok.status_code == 201
        tok_id = tok.json()["id"]
        assert (
            client.post(
                f"/api/v1/honeytokens/{tok_id}/deploy",
                json={"target_path": "analyst_doc.txt"},
                headers=analyst_hdr,
            ).status_code
            == 201
        )
        assert client.get("/api/v1/audit", headers=analyst_hdr).status_code == 403
        assert client.get("/api/v1/settings", headers=analyst_hdr).status_code == 403

        # Admin creates collector key and ingests event with HMAC signature
        ck_resp = client.post(
            "/api/v1/auth/collector-keys", json={"name": "linux-agent-1"}, headers=admin_hdr
        )
        assert ck_resp.status_code == 201
        ck = ck_resp.json()
        raw_body = (
            f'{{"token_id":"{tok_id}","event_type":"open","identity":"charlie","source":"api","synthetic":true}}'
        ).encode("utf-8")
        ts_str = str(int(time.time()))
        sig = sign_collector_payload(ck["secret_hmac"], ts_str, raw_body)
        ing_resp = client.post(
            "/api/v1/events",
            content=raw_body,
            headers={
                "Content-Type": "application/json",
                "X-Collector-Key": ck["key_id"],
                "X-Collector-Timestamp": ts_str,
                "X-Collector-Signature": sig,
            },
        )
        assert ing_resp.status_code == 201, ing_resp.text

        # Audit chain valid right now
        verify_ok = client.post("/api/v1/audit/verify", headers=admin_hdr)
        assert verify_ok.status_code == 200
        assert verify_ok.json()["valid"] is True
        assert verify_ok.json()["total_entries"] >= 5

        # Retention purge runs and audits
        old_ts = (utc_now() - timedelta(days=120)).isoformat()
        with sqlite3.connect(db_file) as conn:
            conn.execute("UPDATE events SET ts_utc = ?", (old_ts,))
            conn.commit()
        ret_resp = client.post("/api/v1/settings/retention-run?retention_days=90", headers=admin_hdr)
        assert ret_resp.status_code == 200
        assert ret_resp.json()["deleted_events"] == 1

        # Tamper with an audit row directly in SQLite -> verifier MUST catch it
        with sqlite3.connect(db_file) as conn:
            conn.execute("UPDATE audit_log SET action = 'tampered.action' WHERE id = 2")
            conn.commit()

        verify_fail = client.post("/api/v1/audit/verify", headers=admin_hdr)
        assert verify_fail.status_code == 200
        assert verify_fail.json()["valid"] is False
        assert verify_fail.json()["broken_at_id"] == 2

    get_settings.cache_clear()
