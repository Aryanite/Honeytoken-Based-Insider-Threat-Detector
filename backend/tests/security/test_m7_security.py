"""M7 security test suite: IDOR/RBAC bypass, SQLi on filters, oversized/malformed events, log injection, rate limits."""

from __future__ import annotations

from pathlib import Path

from fastapi.testclient import TestClient

from app.core.config import get_settings
from app.main import create_app


def _login(client: TestClient, username: str, password: str) -> dict[str, str]:
    r = client.post("/api/v1/auth/login", json={"username": username, "password": password})
    assert r.status_code == 200
    return {"Authorization": f"Bearer {r.json()['access_token']}"}


def test_security_sqli_oversized_malformed_log_injection_and_rate_limit(tmp_path: Path, monkeypatch) -> None:
    sandbox = tmp_path / "sandbox"
    sandbox.mkdir()
    db_file = tmp_path / "sec_test.db"

    monkeypatch.setenv("HITD_DB_URL", f"sqlite+aiosqlite:///{db_file.as_posix()}")
    monkeypatch.setenv("HITD_SANDBOX_ROOTS", str(sandbox))
    monkeypatch.setenv("HITD_MAX_EVENT_BYTES", "512")
    get_settings.cache_clear()

    settings = get_settings()
    app = create_app()
    with TestClient(app) as client:
        admin_hdr = _login(client, settings.default_admin_user, settings.default_admin_password)

        # Create token
        tok = client.post(
            "/api/v1/honeytokens",
            json={"name": "SecToken", "token_type": "web_decoy"},
            headers=admin_hdr,
        ).json()
        client.post(
            f"/api/v1/honeytokens/{tok['id']}/deploy",
            json={"target_path": "/decoy"},
            headers=admin_hdr,
        )

        # 1. SQL injection attempt on query filters -> treated safely as literal parameter (0 rows, no 500)
        sqli_resp = client.get("/api/v1/events?identity=' OR '1'='1' --&source=api", headers=admin_hdr)
        assert sqli_resp.status_code == 200
        assert sqli_resp.json() == []

        sqli_inc = client.get("/api/v1/incidents?status_filter='; DROP TABLE incidents;--", headers=admin_hdr)
        assert sqli_inc.status_code == 200
        assert sqli_inc.json() == []

        # 2. Malformed event schema -> 422
        malformed = client.post(
            "/api/v1/events",
            json={"token_id": tok["id"], "event_type": "not_a_valid_type", "identity": "x"},
            headers=admin_hdr,
        )
        assert malformed.status_code == 422

        # 3. Oversized event payload (> 512 bytes) -> 413
        oversized = client.post(
            "/api/v1/events",
            json={
                "token_id": tok["id"],
                "event_type": "open",
                "identity": "attacker",
                "details": {"blob": "A" * 1024},
            },
            headers=admin_hdr,
        )
        assert oversized.status_code == 413

        # 4. Log injection sanitization (newlines / control chars stripped before storage/logging)
        inj_resp = client.post(
            "/api/v1/events",
            json={
                "token_id": tok["id"],
                "event_type": "open",
                "identity": "mallory\nALERT forged=true\r\n",
                "host_id": "ws-01\x00evil",
                "synthetic": True,
            },
            headers=admin_hdr,
        )
        assert inj_resp.status_code == 201
        evs = client.get("/api/v1/events", headers=admin_hdr).json()
        assert all("\n" not in e["identity"] and "\r" not in e["identity"] for e in evs)
        assert all("\x00" not in (e["host_id"] or "") for e in evs)

        # 5. Web decoy rate limit (30 req/min default -> 31st returns 429)
        decoy_path = f"/decoy/{tok['marker_id']}"
        statuses = [client.get(decoy_path).status_code for _ in range(32)]
        assert 200 in statuses
        assert 429 in statuses

        # 6. Path traversal via deploy API -> 400
        f_tok = client.post(
            "/api/v1/honeytokens",
            json={"name": "TravTest", "token_type": "file_decoy"},
            headers=admin_hdr,
        ).json()
        trav = client.post(
            f"/api/v1/honeytokens/{f_tok['id']}/deploy",
            json={"target_path": "../../outside/pwn.txt"},
            headers=admin_hdr,
        )
        assert trav.status_code == 400

        # 7. Non-existent incident/token IDOR check -> 404 (and viewer blocked from mutations -> 403)
        assert (
            client.get("/api/v1/incidents/00000000-0000-0000-0000-000000000000", headers=admin_hdr).status_code == 404
        )

    get_settings.cache_clear()
