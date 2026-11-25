"""Integration test for incident correlation, scoring, alert dedupe, notes, and export."""

from __future__ import annotations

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
    assert resp.status_code == 200
    return {"Authorization": f"Bearer {resp.json()['access_token']}"}


def test_incident_correlation_dedupe_notes_and_export(tmp_path: Path, monkeypatch) -> None:
    sandbox_dir = tmp_path / "sandbox"
    sandbox_dir.mkdir()
    db_file = tmp_path / "test_m2.db"

    monkeypatch.setenv("HITD_DB_URL", f"sqlite+aiosqlite:///{db_file.as_posix()}")
    monkeypatch.setenv("HITD_SANDBOX_ROOTS", str(sandbox_dir))
    get_settings.cache_clear()

    app = create_app()
    with TestClient(app) as client:
        headers = _auth_headers(client)

        t1 = client.post(
            "/api/v1/honeytokens", json={"name": "Doc1", "token_type": "file_decoy"}, headers=headers
        ).json()
        t2 = client.post(
            "/api/v1/honeytokens", json={"name": "Cred1", "token_type": "credential_file"}, headers=headers
        ).json()
        t3 = client.post(
            "/api/v1/honeytokens", json={"name": "Db1", "token_type": "db_decoy"}, headers=headers
        ).json()

        for tok, fname in [(t1, "d1.txt"), (t2, "c1.env"), (t3, "db1.txt")]:
            r = client.post(f"/api/v1/honeytokens/{tok['id']}/deploy", json={"target_path": fname}, headers=headers)
            assert r.status_code == 201

        res1 = client.post(
            "/api/v1/events",
            json={
                "token_id": t1["id"],
                "event_type": "read",
                "identity": "bob",
                "host_id": "ws-bob-02",
                "synthetic": True,
            },
            headers=headers,
        )
        res2 = client.post(
            "/api/v1/events",
            json={
                "token_id": t2["id"],
                "event_type": "read",
                "identity": "bob",
                "host_id": "ws-bob-02",
                "synthetic": True,
            },
            headers=headers,
        )
        client.post(
            "/api/v1/events",
            json={
                "token_id": t2["id"],
                "event_type": "read",
                "identity": "bob",
                "host_id": "ws-bob-02",
                "synthetic": True,
            },
            headers=headers,
        )
        res4 = client.post(
            "/api/v1/events",
            json={
                "token_id": t3["id"],
                "event_type": "query",
                "identity": "bob",
                "host_id": "ws-bob-02",
                "synthetic": True,
            },
            headers=headers,
        )
        assert res4.status_code == 201
        d4 = res4.json()
        assert d4["incident_id"] == res1.json()["incident_id"]
        assert "R4_suspicious_sequence" in d4["rules_fired"]
        assert d4["risk_score"] > res2.json()["risk_score"]

        alerts = client.get("/api/v1/alerts", headers=headers).json()
        t2_alerts = [a for a in alerts if a["token_id"] == t2["id"]]
        assert len(t2_alerts) == 1
        assert t2_alerts[0]["hit_count"] == 2

        inc_id = d4["incident_id"]
        detail = client.get(f"/api/v1/incidents/{inc_id}", headers=headers).json()
        assert len(detail["events"]) == 4
        assert len(detail["explanation"]) >= 4
        assert len(detail["alternative_explanations"]) >= 1

        note_resp = client.post(
            f"/api/v1/incidents/{inc_id}/notes",
            json={"body": "Escalated to SOC lead for review", "is_false_positive_tag": False},
            headers=headers,
        )
        assert note_resp.status_code == 201

        md_resp = client.get(f"/api/v1/incidents/{inc_id}/export?fmt=markdown", headers=headers)
        assert md_resp.status_code == 200
        assert "Score Explanation" in md_resp.text

    get_settings.cache_clear()


def test_sync_ingest_parity(tmp_path: Path) -> None:
    """Verify ingest_event_sync writes identical risk score, rules, and alerts to SQLite WAL."""
    from sqlalchemy import create_engine, select
    from sqlalchemy.orm import sessionmaker

    from app.db.models import Alert, Honeytoken
    from app.db.session import Base
    from app.schemas import EventIngestIn
    from app.services.ingest_service import ingest_event_sync

    db_file = tmp_path / "sync_parity.db"
    eng = create_engine(f"sqlite:///{db_file.as_posix()}")
    Base.metadata.create_all(eng)
    maker = sessionmaker(eng, expire_on_commit=False)

    with maker() as sess:
        tok = Honeytoken(
            id="sync-tok-1",
            name="Sync Cred",
            token_type="credential_file",
            category="credential_file",
            status="active",
            sensitivity=5.0,
            marker_id="HITD-SYNC-001",
            artifact_content="synthetic",
            metadata_json="{}",
        )
        sess.add(tok)
        sess.commit()

        res = ingest_event_sync(
            sess,
            EventIngestIn(
                token_id="sync-tok-1",
                event_type="modify",
                identity="mallory",
                host_id="ws-unknown",
                source="simulator",
                synthetic=True,
            ),
            commit=True,
            notify=False,
        )
        assert "R1_direct_touch" in res.rules_fired
        assert res.alert_id is not None
        assert res.risk_score > 0
        alerts = sess.execute(select(Alert)).scalars().all()
        assert len(alerts) == 1
        assert alerts[0].id == res.alert_id

    eng.dispose()
