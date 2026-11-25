"""Ingestion service: normalize -> store -> detect -> correlate -> score -> alert -> notify -> SSE."""

from __future__ import annotations

import hashlib
import json
from datetime import datetime, timedelta
from typing import Any
from uuid import uuid4

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import Session

from app.core.config import load_yaml_config
from app.core.logging import sanitize_log_value
from app.core.security import pseudonymize_identity
from app.core.time import ensure_utc, utc_now
from app.db.models import (
    Alert,
    Event,
    Honeytoken,
    Incident,
    IncidentEvent,
    RiskAssessment,
    RuleHit,
)
from app.notify.console import emit_console_alert
from app.notify.webhook import send_webhook_alert
from app.pipeline.correlate import events_correlate
from app.pipeline.detect import NormalizedEvent, RuleMatch, evaluate_all_rules, evaluate_suppression
from app.pipeline.score import ScoreResult, compute_incident_score
from app.schemas import EventIngestIn, IngestResultOut
from app.services.sse_bus import broadcaster


def _compute_raw_hash(payload: EventIngestIn, ts_iso: str) -> str:
    raw = json.dumps(
        {
            "token_id": payload.token_id,
            "event_type": payload.event_type,
            "identity": payload.identity,
            "host_id": payload.host_id,
            "source": payload.source,
            "ts": ts_iso,
        },
        sort_keys=True,
    )
    return hashlib.sha256(raw.encode()).hexdigest()


def _prepare_event(
    payload: EventIngestIn,
    token: Honeytoken,
    rules_cfg: dict[str, Any],
) -> tuple[datetime, str, str | None, str | None, str, Any, Event, NormalizedEvent]:
    now = ensure_utc(payload.source_ts) if payload.synthetic and payload.source_ts else utc_now()
    if now is None:
        raise RuntimeError("Failed to determine UTC timestamp")
    event_id = str(uuid4())

    clean_identity = sanitize_log_value(payload.identity, 128)
    clean_host = sanitize_log_value(payload.host_id, 128) if payload.host_id else None
    clean_ip = sanitize_log_value(payload.source_ip, 64) if payload.source_ip else None
    clean_proc = sanitize_log_value(payload.process, 128) if payload.process else None

    supp = evaluate_suppression(clean_identity, clean_host, now, rules_cfg)
    stored_identity = pseudonymize_identity(clean_identity)
    raw_hash = _compute_raw_hash(payload, now.isoformat())

    event_row = Event(
        id=event_id,
        ts_utc=now,
        source_ts=ensure_utc(payload.source_ts),
        token_id=token.id,
        event_type=payload.event_type,
        identity=stored_identity,
        host_id=clean_host,
        source_ip=clean_ip,
        process=clean_proc,
        source=payload.source,
        synthetic=payload.synthetic,
        suppressed=supp.suppressed,
        suppression_reason=supp.reason,
        raw_hash=raw_hash,
        payload_json=json.dumps(payload.details),
    )
    current_norm = NormalizedEvent(
        event_id=event_id,
        ts_utc=now,
        token_id=token.id,
        token_category=token.category,
        token_status=token.status,
        event_type=payload.event_type,
        identity=stored_identity,
        host_id=clean_host,
        source=payload.source,
        synthetic=payload.synthetic,
        suppressed=supp.suppressed,
        suppression_reason=supp.reason,
    )
    return now, event_id, clean_host, stored_identity, supp, event_row, current_norm


def _rows_to_norm(rows: list[Any], exclude_event_id: str, extra: NormalizedEvent) -> list[NormalizedEvent]:
    out = [
        NormalizedEvent(
            event_id=ev_row.id,
            ts_utc=ensure_utc(ev_row.ts_utc),  # type: ignore[arg-type]
            token_id=ev_row.token_id,
            token_category=cat,
            token_status=tstatus,
            event_type=ev_row.event_type,
            identity=ev_row.identity,
            host_id=ev_row.host_id,
            source=ev_row.source,
            synthetic=ev_row.synthetic,
            suppressed=ev_row.suppressed,
            suppression_reason=ev_row.suppression_reason,
        )
        for ev_row, cat, tstatus in rows
        if ev_row.id != exclude_event_id
    ]
    out.append(extra)
    out.sort(key=lambda e: e.ts_utc)
    return out


def _select_incident(
    all_id_incidents: list[Incident],
    clean_host: str | None,
    now: datetime,
    incident_window: int,
    group_by_host: bool,
) -> tuple[Incident | None, bool]:
    candidate: Incident | None = None
    for inc_cand in all_id_incidents:
        if inc_cand.status not in ("open", "investigating"):
            continue
        if group_by_host and inc_cand.host_id != clean_host:
            continue
        candidate = inc_cand
        break

    incident: Incident | None = None
    if candidate is not None:
        last_seen = ensure_utc(candidate.last_seen_utc)
        if last_seen is not None and events_correlate(last_seen, now, incident_window_minutes=incident_window):
            incident = candidate

    has_prior = any((incident is None or row.id != incident.id) for row in all_id_incidents)
    return incident, has_prior


def _update_incident_and_assessment(
    incident: Incident,
    inc_events: list[NormalizedEvent],
    score_res: ScoreResult,
    now: datetime,
    clean_host: str | None,
    synthetic: bool,
) -> RiskAssessment:
    incident.last_seen_utc = max(ensure_utc(incident.last_seen_utc) or now, now)
    incident.risk_score = score_res.normalized_score
    incident.severity_band = score_res.band
    incident.confidence = score_res.confidence
    incident.suppressed = all(e.suppressed for e in inc_events)
    incident.synthetic = incident.synthetic or synthetic
    incident.explanation_json = json.dumps(score_res.explanation)
    incident.alternative_explanations_json = json.dumps(score_res.alternative_explanations)
    if clean_host and not incident.host_id:
        incident.host_id = clean_host
    return RiskAssessment(
        incident_id=incident.id,
        raw_score=score_res.raw_score,
        normalized_score=score_res.normalized_score,
        band=score_res.band,
        confidence=score_res.confidence,
        factors_json=json.dumps(score_res.explanation),
        alternatives_json=json.dumps(score_res.alternative_explanations),
        ts_utc=now,
    )


def _apply_alert(
    existing_alert: Alert | None,
    incident: Incident,
    token: Honeytoken,
    score_res: ScoreResult,
    dedupe_key: str,
    now: datetime,
    synthetic: bool,
) -> tuple[Alert, bool]:
    if existing_alert is None:
        alert = Alert(
            id=str(uuid4()),
            incident_id=incident.id,
            token_id=token.id,
            title=f"Honeytoken activity on {token.name} ({score_res.band})",
            severity=score_res.band.lower(),
            risk_score=score_res.normalized_score,
            status="open",
            dedupe_key=dedupe_key,
            hit_count=1,
            first_seen_utc=now,
            last_seen_utc=now,
            synthetic=synthetic,
        )
        return alert, True
    existing_alert.hit_count += 1
    existing_alert.last_seen_utc = now
    existing_alert.risk_score = score_res.normalized_score
    existing_alert.severity = score_res.band.lower()
    existing_alert.title = f"Honeytoken activity on {token.name} ({score_res.band})"
    return existing_alert, False


def _publish_sse(
    event_id: str,
    now: datetime,
    token: Honeytoken,
    payload: EventIngestIn,
    stored_identity: str,
    clean_host: str | None,
    suppressed: bool,
    score_res: ScoreResult,
    rules_fired: list[str],
    incident_id: str,
    alert_id: str | None,
) -> None:
    broadcaster.publish(
        {
            "id": event_id,
            "ts_utc": now.isoformat(),
            "token_id": token.id,
            "token_name": token.name,
            "token_category": token.category,
            "event_type": payload.event_type,
            "identity": stored_identity,
            "host_id": clean_host,
            "source": payload.source,
            "synthetic": payload.synthetic,
            "suppressed": suppressed,
            "severity_band": score_res.band,
            "risk_score": score_res.normalized_score,
            "rules_fired": rules_fired,
            "incident_id": incident_id,
            "alert_id": alert_id,
        }
    )


def _new_incident(
    stored_identity: str,
    clean_host: str | None,
    now: datetime,
    suppressed: bool,
    synthetic: bool,
) -> Incident:
    return Incident(
        id=str(uuid4()),
        identity=stored_identity,
        host_id=clean_host,
        status="open",
        first_seen_utc=now,
        last_seen_utc=now,
        risk_score=0.0,
        severity_band="Info",
        confidence="low",
        suppressed=suppressed,
        synthetic=synthetic,
        explanation_json="[]",
        alternative_explanations_json="[]",
    )


async def ingest_event(
    session: AsyncSession, payload: EventIngestIn, *, commit: bool = True
) -> IngestResultOut:
    """Universal async event ingestion pipeline entrypoint."""
    token = await session.get(Honeytoken, payload.token_id)
    if token is None:
        raise ValueError(f"Unknown token_id: {payload.token_id}")

    default_cfg = load_yaml_config("default.yaml")
    rules_cfg = load_yaml_config("detection_rules.yaml")
    scoring_cfg = load_yaml_config("scoring.yaml")

    corr_cfg = default_cfg.get("correlation", {})
    incident_window = int(corr_cfg.get("incident_window_minutes", 60))
    dedupe_window = int(corr_cfg.get("dedupe_window_minutes", 10))
    group_by_host = bool(corr_cfg.get("group_by_host", False))
    alert_threshold = float(corr_cfg.get("alert_threshold_score", 25.0))

    now, event_id, clean_host, stored_identity, supp, event_row, current_norm = _prepare_event(
        payload, token, rules_cfg
    )
    session.add(event_row)

    history_cutoff = now - timedelta(minutes=max(incident_window, 60))
    with session.no_autoflush:
        hist_stmt = (
            select(Event, Honeytoken.category, Honeytoken.status)
            .join(Honeytoken, Honeytoken.id == Event.token_id)
            .where(Event.identity == stored_identity, Event.ts_utc >= history_cutoff)
            .order_by(Event.ts_utc.asc())
        )
        hist_rows = (await session.execute(hist_stmt)).all()
    history_norm = _rows_to_norm(list(hist_rows), event_id, current_norm)

    matches = evaluate_all_rules(current_norm, history_norm, rules_cfg, default_cfg)

    with session.no_autoflush:
        id_inc_stmt = (
            select(Incident)
            .where(Incident.identity == stored_identity)
            .order_by(Incident.last_seen_utc.desc())
        )
        all_id_incidents = list((await session.execute(id_inc_stmt)).scalars().all())

    incident, has_prior = _select_incident(all_id_incidents, clean_host, now, incident_window, group_by_host)
    is_new_incident = incident is None
    if incident is None:
        incident = _new_incident(stored_identity, clean_host, now, supp.suppressed, payload.synthetic)
        session.add(incident)
        await session.flush()

    session.add(IncidentEvent(incident_id=incident.id, event_id=event_id))
    rules_fired = [m.rule_id for m in matches]
    for match in matches:
        session.add(
            RuleHit(
                event_id=event_id,
                incident_id=incident.id,
                rule_id=match.rule_id,
                rule_name=match.rule_name,
                severity=match.severity,
                details_json=json.dumps(match.details),
                ts_utc=now,
            )
        )

    if is_new_incident:
        inc_events = [current_norm]
        inc_rule_matches = list(matches)
    else:
        with session.no_autoflush:
            inc_events_stmt = (
                select(Event, Honeytoken.category, Honeytoken.status)
                .join(IncidentEvent, IncidentEvent.event_id == Event.id)
                .join(Honeytoken, Honeytoken.id == Event.token_id)
                .where(IncidentEvent.incident_id == incident.id)
                .order_by(Event.ts_utc.asc())
            )
            prior_inc_rows = (await session.execute(inc_events_stmt)).all()
            inc_hits_stmt = select(RuleHit).where(RuleHit.incident_id == incident.id)
            prior_hit_rows = (await session.execute(inc_hits_stmt)).scalars().all()
        inc_events = _rows_to_norm(list(prior_inc_rows), event_id, current_norm)
        inc_rule_matches = [
            RuleMatch(rule_id=rh.rule_id, rule_name=rh.rule_name, severity=rh.severity, details={})
            for rh in prior_hit_rows
            if rh.event_id != event_id
        ]
        inc_rule_matches.extend(matches)

    score_res = compute_incident_score(
        inc_events, inc_rule_matches, scoring_cfg, rules_cfg, default_cfg, has_prior_incident=has_prior
    )
    session.add(
        _update_incident_and_assessment(incident, inc_events, score_res, now, clean_host, payload.synthetic)
    )

    alert_id: str | None = None
    if matches and score_res.normalized_score >= alert_threshold:
        dedupe_key = f"{incident.id}:{token.id}"
        dedupe_cutoff = now - timedelta(minutes=dedupe_window)
        existing_alert: Alert | None = None
        if not is_new_incident:
            with session.no_autoflush:
                alert_stmt = (
                    select(Alert)
                    .where(
                        Alert.dedupe_key == dedupe_key,
                        Alert.status == "open",
                        Alert.last_seen_utc >= dedupe_cutoff,
                    )
                    .order_by(Alert.last_seen_utc.desc())
                    .limit(1)
                )
                existing_alert = (await session.execute(alert_stmt)).scalar_one_or_none()
        alert, created = _apply_alert(
            existing_alert, incident, token, score_res, dedupe_key, now, payload.synthetic
        )
        if created:
            session.add(alert)
        alert_id = alert.id

        emit_console_alert(alert.id, alert.title, alert.severity, alert.risk_score, stored_identity)
        await send_webhook_alert(
            {
                "alert_id": alert.id,
                "incident_id": incident.id,
                "token_id": token.id,
                "identity": stored_identity,
                "severity": alert.severity,
                "risk_score": alert.risk_score,
                "synthetic": payload.synthetic,
            }
        )

    if commit:
        await session.commit()
    else:
        await session.flush()

    _publish_sse(
        event_id,
        now,
        token,
        payload,
        stored_identity,
        clean_host,
        supp.suppressed,
        score_res,
        rules_fired,
        incident.id,
        alert_id,
    )
    return IngestResultOut(
        event_id=event_id,
        incident_id=incident.id,
        alert_id=alert_id,
        risk_score=score_res.normalized_score,
        severity_band=score_res.band,
        rules_fired=rules_fired,
    )


def ingest_event_sync(
    session: Session,
    payload: EventIngestIn,
    *,
    commit: bool = True,
    notify: bool = True,
) -> IngestResultOut:
    """Synchronous SQLite WAL ingestion path eliminating asyncio thread-queue IPC overhead."""
    token = session.get(Honeytoken, payload.token_id)
    if token is None:
        raise ValueError(f"Unknown token_id: {payload.token_id}")

    default_cfg = load_yaml_config("default.yaml")
    rules_cfg = load_yaml_config("detection_rules.yaml")
    scoring_cfg = load_yaml_config("scoring.yaml")

    corr_cfg = default_cfg.get("correlation", {})
    incident_window = int(corr_cfg.get("incident_window_minutes", 60))
    dedupe_window = int(corr_cfg.get("dedupe_window_minutes", 10))
    group_by_host = bool(corr_cfg.get("group_by_host", False))
    alert_threshold = float(corr_cfg.get("alert_threshold_score", 25.0))

    now, event_id, clean_host, stored_identity, supp, event_row, current_norm = _prepare_event(
        payload, token, rules_cfg
    )
    session.add(event_row)

    history_cutoff = now - timedelta(minutes=max(incident_window, 60))
    with session.no_autoflush:
        hist_rows = session.execute(
            select(Event, Honeytoken.category, Honeytoken.status)
            .join(Honeytoken, Honeytoken.id == Event.token_id)
            .where(Event.identity == stored_identity, Event.ts_utc >= history_cutoff)
            .order_by(Event.ts_utc.asc())
        ).all()
    history_norm = _rows_to_norm(list(hist_rows), event_id, current_norm)

    matches = evaluate_all_rules(current_norm, history_norm, rules_cfg, default_cfg)

    with session.no_autoflush:
        all_id_incidents = list(
            session.execute(
                select(Incident)
                .where(Incident.identity == stored_identity)
                .order_by(Incident.last_seen_utc.desc())
            )
            .scalars()
            .all()
        )

    incident, has_prior = _select_incident(all_id_incidents, clean_host, now, incident_window, group_by_host)
    is_new_incident = incident is None
    if incident is None:
        incident = _new_incident(stored_identity, clean_host, now, supp.suppressed, payload.synthetic)
        session.add(incident)
        session.flush()

    session.add(IncidentEvent(incident_id=incident.id, event_id=event_id))
    rules_fired = [m.rule_id for m in matches]
    for match in matches:
        session.add(
            RuleHit(
                event_id=event_id,
                incident_id=incident.id,
                rule_id=match.rule_id,
                rule_name=match.rule_name,
                severity=match.severity,
                details_json=json.dumps(match.details),
                ts_utc=now,
            )
        )

    if is_new_incident:
        inc_events = [current_norm]
        inc_rule_matches = list(matches)
    else:
        with session.no_autoflush:
            prior_inc_rows = session.execute(
                select(Event, Honeytoken.category, Honeytoken.status)
                .join(IncidentEvent, IncidentEvent.event_id == Event.id)
                .join(Honeytoken, Honeytoken.id == Event.token_id)
                .where(IncidentEvent.incident_id == incident.id)
                .order_by(Event.ts_utc.asc())
            ).all()
            prior_hit_rows = session.execute(select(RuleHit).where(RuleHit.incident_id == incident.id)).scalars().all()
        inc_events = _rows_to_norm(list(prior_inc_rows), event_id, current_norm)
        inc_rule_matches = [
            RuleMatch(rule_id=rh.rule_id, rule_name=rh.rule_name, severity=rh.severity, details={})
            for rh in prior_hit_rows
            if rh.event_id != event_id
        ]
        inc_rule_matches.extend(matches)

    score_res = compute_incident_score(
        inc_events, inc_rule_matches, scoring_cfg, rules_cfg, default_cfg, has_prior_incident=has_prior
    )
    session.add(
        _update_incident_and_assessment(incident, inc_events, score_res, now, clean_host, payload.synthetic)
    )

    alert_id: str | None = None
    if matches and score_res.normalized_score >= alert_threshold:
        dedupe_key = f"{incident.id}:{token.id}"
        dedupe_cutoff = now - timedelta(minutes=dedupe_window)
        existing_alert: Alert | None = None
        if not is_new_incident:
            with session.no_autoflush:
                existing_alert = session.execute(
                    select(Alert)
                    .where(
                        Alert.dedupe_key == dedupe_key,
                        Alert.status == "open",
                        Alert.last_seen_utc >= dedupe_cutoff,
                    )
                    .order_by(Alert.last_seen_utc.desc())
                    .limit(1)
                ).scalar_one_or_none()
        alert, created = _apply_alert(
            existing_alert, incident, token, score_res, dedupe_key, now, payload.synthetic
        )
        if created:
            session.add(alert)
        alert_id = alert.id
        if notify:
            emit_console_alert(alert.id, alert.title, alert.severity, alert.risk_score, stored_identity)

    if commit:
        session.commit()
    else:
        session.flush()

    if notify:
        _publish_sse(
            event_id,
            now,
            token,
            payload,
            stored_identity,
            clean_host,
            supp.suppressed,
            score_res,
            rules_fired,
            incident.id,
            alert_id,
        )
    return IngestResultOut(
        event_id=event_id,
        incident_id=incident.id,
        alert_id=alert_id,
        risk_score=score_res.normalized_score,
        severity_band=score_res.band,
        rules_fired=rules_fired,
    )
