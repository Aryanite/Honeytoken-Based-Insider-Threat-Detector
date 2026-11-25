"""Ingestion service: normalize -> store -> detect -> correlate -> score -> alert -> notify -> SSE."""

from __future__ import annotations

import hashlib
import json
from datetime import timedelta
from uuid import uuid4

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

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
from app.pipeline.score import compute_incident_score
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
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


async def ingest_event(session: AsyncSession, payload: EventIngestIn) -> IngestResultOut:
    """Universal event ingestion pipeline entrypoint."""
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
    session.add(event_row)
    await session.flush()

    history_cutoff = now - timedelta(minutes=max(incident_window, 60))
    hist_stmt = (
        select(Event, Honeytoken.category, Honeytoken.status)
        .join(Honeytoken, Honeytoken.id == Event.token_id)
        .where(Event.identity == stored_identity, Event.ts_utc >= history_cutoff)
        .order_by(Event.ts_utc.asc())
    )
    hist_rows = (await session.execute(hist_stmt)).all()
    history_norm: list[NormalizedEvent] = []
    current_norm: NormalizedEvent | None = None
    for ev_row, cat, tstatus in hist_rows:
        ne = NormalizedEvent(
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
        history_norm.append(ne)
        if ev_row.id == event_id:
            current_norm = ne

    if current_norm is None:
        raise RuntimeError("Ingested event not found in history query")

    matches = evaluate_all_rules(current_norm, history_norm, rules_cfg, default_cfg)

    inc_stmt = (
        select(Incident)
        .where(
            Incident.identity == stored_identity,
            Incident.status.in_(["open", "investigating"]),
        )
        .order_by(Incident.last_seen_utc.desc())
    )
    if group_by_host:
        inc_stmt = inc_stmt.where(Incident.host_id == clean_host)
    candidate_incident = (await session.execute(inc_stmt.limit(1))).scalar_one_or_none()

    incident: Incident | None = None
    if candidate_incident is not None:
        last_seen = ensure_utc(candidate_incident.last_seen_utc)
        if last_seen is not None and events_correlate(last_seen, now, incident_window_minutes=incident_window):
            incident = candidate_incident

    prior_stmt = select(Incident.id).where(Incident.identity == stored_identity)
    if incident is not None:
        prior_stmt = prior_stmt.where(Incident.id != incident.id)
    has_prior = (await session.execute(prior_stmt.limit(1))).scalar_one_or_none() is not None

    if incident is None:
        incident = Incident(
            id=str(uuid4()),
            identity=stored_identity,
            host_id=clean_host,
            status="open",
            first_seen_utc=now,
            last_seen_utc=now,
            risk_score=0.0,
            severity_band="Info",
            confidence="low",
            suppressed=supp.suppressed,
            synthetic=payload.synthetic,
            explanation_json="[]",
            alternative_explanations_json="[]",
        )
        session.add(incident)
        await session.flush()

    session.add(IncidentEvent(incident_id=incident.id, event_id=event_id))

    rules_fired: list[str] = []
    for match in matches:
        rules_fired.append(match.rule_id)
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
    await session.flush()

    inc_events_stmt = (
        select(Event, Honeytoken.category, Honeytoken.status)
        .join(IncidentEvent, IncidentEvent.event_id == Event.id)
        .join(Honeytoken, Honeytoken.id == Event.token_id)
        .where(IncidentEvent.incident_id == incident.id)
        .order_by(Event.ts_utc.asc())
    )
    inc_events = [
        NormalizedEvent(
            event_id=e.id,
            ts_utc=ensure_utc(e.ts_utc),  # type: ignore[arg-type]
            token_id=e.token_id,
            token_category=cat,
            token_status=st,
            event_type=e.event_type,
            identity=e.identity,
            host_id=e.host_id,
            source=e.source,
            synthetic=e.synthetic,
            suppressed=e.suppressed,
            suppression_reason=e.suppression_reason,
        )
        for e, cat, st in (await session.execute(inc_events_stmt)).all()
    ]

    inc_hits_stmt = select(RuleHit).where(RuleHit.incident_id == incident.id)
    inc_rule_matches = [
        RuleMatch(rule_id=rh.rule_id, rule_name=rh.rule_name, severity=rh.severity, details={})
        for rh in (await session.execute(inc_hits_stmt)).scalars().all()
    ]

    score_res = compute_incident_score(
        inc_events,
        inc_rule_matches,
        scoring_cfg,
        rules_cfg,
        default_cfg,
        has_prior_incident=has_prior,
    )

    incident.last_seen_utc = max(ensure_utc(incident.last_seen_utc) or now, now)
    incident.risk_score = score_res.normalized_score
    incident.severity_band = score_res.band
    incident.confidence = score_res.confidence
    incident.suppressed = all(e.suppressed for e in inc_events)
    incident.synthetic = incident.synthetic or payload.synthetic
    incident.explanation_json = json.dumps(score_res.explanation)
    incident.alternative_explanations_json = json.dumps(score_res.alternative_explanations)
    if clean_host and not incident.host_id:
        incident.host_id = clean_host

    session.add(
        RiskAssessment(
            incident_id=incident.id,
            raw_score=score_res.raw_score,
            normalized_score=score_res.normalized_score,
            band=score_res.band,
            confidence=score_res.confidence,
            factors_json=json.dumps(score_res.explanation),
            alternatives_json=json.dumps(score_res.alternative_explanations),
            ts_utc=now,
        )
    )

    alert_id: str | None = None
    if matches and score_res.normalized_score >= alert_threshold:
        dedupe_key = f"{incident.id}:{token.id}"
        dedupe_cutoff = now - timedelta(minutes=dedupe_window)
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
        alert = (await session.execute(alert_stmt)).scalar_one_or_none()
        if alert is None:
            alert_id = str(uuid4())
            alert = Alert(
                id=alert_id,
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
                synthetic=payload.synthetic,
            )
            session.add(alert)
        else:
            alert_id = alert.id
            alert.hit_count += 1
            alert.last_seen_utc = now
            alert.risk_score = score_res.normalized_score
            alert.severity = score_res.band.lower()
            alert.title = f"Honeytoken activity on {token.name} ({score_res.band})"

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

    await session.commit()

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
            "suppressed": supp.suppressed,
            "severity_band": score_res.band,
            "risk_score": score_res.normalized_score,
            "rules_fired": rules_fired,
            "incident_id": incident.id,
            "alert_id": alert_id,
        }
    )

    return IngestResultOut(
        event_id=event_id,
        incident_id=incident.id,
        alert_id=alert_id,
        risk_score=score_res.normalized_score,
        severity_band=score_res.band,
        rules_fired=rules_fired,
    )
