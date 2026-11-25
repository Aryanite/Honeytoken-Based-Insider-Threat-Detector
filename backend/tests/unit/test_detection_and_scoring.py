"""Unit tests for all 6 detection rules (positive + negative), suppression, correlation, and scoring."""

from __future__ import annotations

import math
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from app.core.config import load_yaml_config
from app.pipeline.correlate import cluster_events_into_incidents
from app.pipeline.detect import (
    NormalizedEvent,
    evaluate_all_rules,
    evaluate_r1,
    evaluate_r2,
    evaluate_r3,
    evaluate_r4,
    evaluate_r5,
    evaluate_r6,
    evaluate_suppression,
)
from app.pipeline.score import compute_incident_score


def _ev(
    idx: int,
    *,
    ts: datetime,
    token_id: str = "tok-1",
    category: str = "file_decoy",
    status: str = "active",
    identity: str = "alice",
    host_id: str | None = "ws-alice-01",
    source: str = "api",
    suppressed: bool = False,
    suppression_reason: str | None = None,
) -> NormalizedEvent:
    return NormalizedEvent(
        event_id=f"ev-{idx}",
        ts_utc=ts,
        token_id=token_id,
        token_category=category,
        token_status=status,
        event_type="read",
        identity=identity,
        host_id=host_id,
        source=source,
        synthetic=True,
        suppressed=suppressed,
        suppression_reason=suppression_reason,
    )


@pytest.fixture
def configs():
    return (
        load_yaml_config("default.yaml"),
        load_yaml_config("detection_rules.yaml"),
        load_yaml_config("scoring.yaml"),
    )


def test_r1_positive_and_negative(configs) -> None:
    _, rules_cfg, _ = configs
    t0 = datetime(2026, 11, 25, 10, 0, tzinfo=UTC)
    assert evaluate_r1(_ev(1, ts=t0, status="active"), rules_cfg) is not None
    assert evaluate_r1(_ev(2, ts=t0, status="inactive"), rules_cfg) is None
    assert evaluate_r1(_ev(3, ts=t0, status="expired"), rules_cfg) is None


def test_r2_repeated_touch_positive_and_negative(configs) -> None:
    _, rules_cfg, _ = configs
    t0 = datetime(2026, 11, 25, 10, 0, tzinfo=UTC)
    two_hits = [_ev(1, ts=t0), _ev(2, ts=t0 + timedelta(minutes=2))]
    assert evaluate_r2(two_hits[-1], two_hits, rules_cfg) is None

    three_hits = two_hits + [_ev(3, ts=t0 + timedelta(minutes=5))]
    m = evaluate_r2(three_hits[-1], three_hits, rules_cfg)
    assert m is not None and m.rule_id == "R2_repeated_touch"

    # Outside 10-minute window -> negative
    spread_hits = [
        _ev(1, ts=t0),
        _ev(2, ts=t0 + timedelta(minutes=12)),
        _ev(3, ts=t0 + timedelta(minutes=24)),
    ]
    assert evaluate_r2(spread_hits[-1], spread_hits, rules_cfg) is None


def test_r3_multi_token_positive_and_negative(configs) -> None:
    _, rules_cfg, _ = configs
    t0 = datetime(2026, 11, 25, 10, 0, tzinfo=UTC)
    same_tok = [_ev(1, ts=t0, token_id="t1"), _ev(2, ts=t0 + timedelta(minutes=5), token_id="t1")]
    assert evaluate_r3(same_tok[-1], same_tok, rules_cfg) is None

    two_toks = [_ev(1, ts=t0, token_id="t1"), _ev(2, ts=t0 + timedelta(minutes=5), token_id="t2")]
    m = evaluate_r3(two_toks[-1], two_toks, rules_cfg)
    assert m is not None and m.rule_id == "R3_multi_token"


def test_r4_sequence_positive_and_negative(configs) -> None:
    _, rules_cfg, _ = configs
    t0 = datetime(2026, 11, 25, 10, 0, tzinfo=UTC)
    # Wrong order -> negative
    wrong = [
        _ev(1, ts=t0, token_id="t1", category="db_decoy"),
        _ev(2, ts=t0 + timedelta(minutes=5), token_id="t2", category="credential_file"),
    ]
    assert evaluate_r4(wrong[-1], wrong, rules_cfg) is None

    # Correct progression -> positive
    right = [
        _ev(1, ts=t0, token_id="t1", category="file_decoy"),
        _ev(2, ts=t0 + timedelta(minutes=5), token_id="t2", category="credential_file"),
        _ev(3, ts=t0 + timedelta(minutes=10), token_id="t3", category="db_decoy"),
    ]
    m = evaluate_r4(right[-1], right, rules_cfg)
    assert m is not None and m.rule_id == "R4_suspicious_sequence"


def test_r5_off_hours_and_unusual_host(configs) -> None:
    default_cfg, rules_cfg, _ = configs
    work_ts = datetime(2026, 11, 25, 11, 0, tzinfo=UTC)  # Wednesday 11:00 UTC
    off_ts = datetime(2026, 11, 25, 23, 0, tzinfo=UTC)   # Wednesday 23:00 UTC

    # Normal hours + known host -> negative
    assert evaluate_r5(_ev(1, ts=work_ts, identity="alice", host_id="ws-alice-01"), rules_cfg, default_cfg) is None
    # Off hours -> positive
    m1 = evaluate_r5(_ev(2, ts=off_ts, identity="alice", host_id="ws-alice-01"), rules_cfg, default_cfg)
    assert m1 is not None and m1.details["off_hours"] is True
    # Unusual host -> positive
    m2 = evaluate_r5(_ev(3, ts=work_ts, identity="alice", host_id="ws-rogue-99"), rules_cfg, default_cfg)
    assert m2 is not None and m2.details["unusual_host"] is True
    # Missing host handled gracefully -> negative during work hours
    assert evaluate_r5(_ev(4, ts=work_ts, identity="alice", host_id=None), rules_cfg, default_cfg) is None


def test_r6_enumeration_positive_and_negative(configs) -> None:
    _, rules_cfg, _ = configs
    t0 = datetime(2026, 11, 25, 10, 0, tzinfo=UTC)
    four = [_ev(i, ts=t0 + timedelta(seconds=i * 5), token_id=f"t{i}") for i in range(4)]
    assert evaluate_r6(four[-1], four, rules_cfg) is None

    five = [_ev(i, ts=t0 + timedelta(seconds=i * 5), token_id=f"t{i}") for i in range(5)]
    m = evaluate_r6(five[-1], five, rules_cfg)
    assert m is not None and m.rule_id == "R6_enumeration"

    # Too slow (> 60s) -> negative
    slow = [_ev(i, ts=t0 + timedelta(seconds=i * 25), token_id=f"t{i}") for i in range(5)]
    assert evaluate_r6(slow[-1], slow, rules_cfg) is None


def test_suppression_labels_allowlisted_and_windows(configs) -> None:
    _, rules_cfg, _ = configs
    t0 = datetime(2026, 11, 25, 10, 0, tzinfo=UTC)
    s1 = evaluate_suppression("backup-svc", "srv-backup-01", t0, rules_cfg)
    assert s1.suppressed is True

    rules_with_win = {
        **rules_cfg,
        "suppression": {
            **rules_cfg["suppression"],
            "authorized_windows": [
                {
                    "name": "drill",
                    "start_utc": "2026-11-25T09:00:00Z",
                    "end_utc": "2026-11-25T11:00:00Z",
                    "identities": ["redteam-1"],
                }
            ],
        },
    }
    s2 = evaluate_suppression("redteam-1", "ws-rt", t0, rules_with_win)
    assert s2.suppressed is True
    s3 = evaluate_suppression("alice", "ws-alice-01", t0, rules_with_win)
    assert s3.suppressed is False


def test_correlation_groups_within_window() -> None:
    t0 = datetime(2026, 11, 25, 10, 0, tzinfo=UTC)
    evs = [
        _ev(1, ts=t0, token_id="t1"),
        _ev(2, ts=t0 + timedelta(minutes=20), token_id="t2"),
        _ev(3, ts=t0 + timedelta(minutes=95), token_id="t3"),  # gap 75 min > 60 min
    ]
    clusters = cluster_events_into_incidents(evs, incident_window_minutes=60)
    assert len(clusters) == 2
    assert len(clusters[0]) == 2
    assert len(clusters[1]) == 1


def test_scoring_golden_values_and_bounds(configs) -> None:
    default_cfg, rules_cfg, scoring_cfg = configs
    t0 = datetime(2026, 11, 25, 10, 0, tzinfo=UTC)  # work hours, known host
    ev = _ev(1, ts=t0, token_id="t1", category="file_decoy", identity="alice", host_id="ws-alice-01")
    hits = evaluate_all_rules(ev, [ev], rules_cfg, default_cfg)
    res = compute_incident_score([ev], hits, scoring_cfg, rules_cfg, default_cfg)

    expected_raw = 2.0
    expected_norm = round(100.0 * (1.0 - math.exp(-expected_raw / 25.0)), 2)
    assert res.raw_score == expected_raw
    assert res.normalized_score == expected_norm
    assert res.band == "Info"
    assert res.confidence == "low"
    assert len(res.explanation) >= 1
    assert len(res.alternative_explanations) >= 1

    # Suppressed down-weighting
    ev_supp = _ev(
        2,
        ts=t0,
        token_id="t1",
        category="file_decoy",
        identity="backup-svc",
        host_id="srv-backup-01",
        suppressed=True,
        suppression_reason="allowlisted_identity:backup-svc",
    )
    res_supp = compute_incident_score([ev_supp], hits, scoring_cfg, rules_cfg, default_cfg)
    assert res_supp.raw_score == pytest.approx(0.4, abs=1e-4)
    assert res_supp.normalized_score < 5.0
