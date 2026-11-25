"""Integration test for incident correlation, scoring, alert dedupe, notes, and export."""

from __future__ import annotations

from pathlib import Path

from fastapi.testclient import TestClient

from app.core.config import get_settings
from app.main import create_app


def test_incident_correlation_dedupe_notes_and_export(tmp_path: Path, monkeypatch) -> None:
    sandbox_dir = tmp_path / "sandbox"
    sandbox_dir.mkdir()
    db_file = tmp_path / "test_m2.db"

    monkeypatch.setenv("HITD_DB_URL", f"sqlite+aiosqlite:///{db_file.as_posix()}")
    monkeypatch.setenv("HITD_SANDBOX_ROOTS", str(sandbox_dir))
    get_settings.cache_clear()

    app = create_app()
    with TestClient(app) as client:
        # Create and activate 3 tokens of different categories
        t1 = client.post("/api/v1/honeytokens", json={"name": "Doc1", "token_type": "file_decoy"}).json()
        t2 = client.post("/api/v1/honeytokens", json={"name": "Cred1", "token_type": "credential_file"}).json()
        t3 = client.post("/api/v1/honeytokens", json={"name": "Db1", "token_type": "db_decoy"}).json()

        for tok, fname in [(t1, "d1.txt"), (t2, "c1.env"), (t3, "db1.txt")]:
            r = client.post(f"/api/v1/honeytokens/{tok['id']}/deploy", json={"target_path": fname})
            assert r.status_code == 201

        # Simulate sequence for bob across the 3 tokens + repeat on t2
        res1 = client.post(
            "/api/v1/events",
            json={"token_id": t1["id"], "event_type": "read", "identity": "bob", "host_id": "ws-bob-02", "synthetic": True},
        )
        res2 = client.post(
            "/api/v1/events",
            json={"token_id": t2["id"], "event_type": "read", "identity": "bob", "host_id": "ws-bob-02", "synthetic": True},
        )
        res3 = client.post(
            "/api/v1/events",
            json={"token_id": t2["id"], "event_type": "read", "identity": "bob", "host_id": "ws-bob-02", "synthetic": True},
        )
        res4 = client.post(
            "/api/v1/events",
            json={"token_id": t3["id"], "event_type": "query", "identity": "bob", "host_id": "ws-bob-02", "synthetic": True},
        )
        assert res4.status_code == 201
        d4 = res4.json()
        assert d4["incident_id"] == res1.json()["incident_id"]
        assert "R4_suspicious_sequence" in d4["rules_fired"]
        assert d4["risk_score"] > res2.json()["risk_score"]

        # Alert dedupe: t2 was touched twice in one incident -> single alert with hit_count == 2
        alerts = client.get("/api/v1/alerts").json()
        t2_alerts = [a for a in alerts if a["token_id"] == t2["id"]]
        assert len(t2_alerts) == 1
        assert t2_alerts[0]["hit_count"] == 2

        # Incident detail, note, status, export
        inc_id = d4["incident_id"]
        detail = client.get(f"/api/v1/incidents/{inc_id}").json()
        assert len(detail["events"]) == 4
        assert len(detail["explanation"]) >= 4
        assert len(detail["alternative_explanations"]) >= 1

        note_resp = client.post(
            f"/api/v1/incidents/{inc_id}/notes",
            json={"body": "Escalated to SOC lead for review", "is_false_positive_tag": False},
        )
        assert note_resp.status_code == 201

        md_resp = client.get(f"/api/v1/incidents/{inc_id}/export?fmt=markdown")
        assert md_resp.status_code == 200
        assert "Score Explanation" in md_resp.text

    get_settings.cache_clear()
