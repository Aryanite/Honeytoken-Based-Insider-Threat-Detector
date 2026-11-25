"""Incidents API router with RBAC and audit logging."""

from __future__ import annotations

import json
from uuid import uuid4

from fastapi import APIRouter, Depends, HTTPException, Response, status
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.deps import ActorContext, require_roles
from app.db.models import Event, Incident, IncidentEvent, Note, RuleHit
from app.db.session import get_db
from app.schemas import (
    EventOut,
    IncidentDetailOut,
    IncidentOut,
    IncidentStatusUpdate,
    NoteCreate,
    NoteOut,
    RuleHitOut,
)
from app.services.audit_service import append_audit_entry

router = APIRouter(prefix="/incidents", tags=["incidents"])


@router.get("", response_model=list[IncidentOut])
async def list_incidents(
    status_filter: str | None = None,
    _actor: ActorContext = Depends(require_roles("viewer", "analyst", "admin")),
    db: AsyncSession = Depends(get_db),
) -> list[IncidentOut]:
    stmt = select(Incident).order_by(Incident.last_seen_utc.desc())
    if status_filter:
        stmt = stmt.where(Incident.status == status_filter)
    rows = (await db.execute(stmt)).scalars().all()
    return [IncidentOut.model_validate(r) for r in rows]


async def _build_detail(db: AsyncSession, inc: Incident) -> IncidentDetailOut:
    ev_stmt = (
        select(Event)
        .join(IncidentEvent, IncidentEvent.event_id == Event.id)
        .where(IncidentEvent.incident_id == inc.id)
        .order_by(Event.ts_utc.asc())
    )
    events = (await db.execute(ev_stmt)).scalars().all()

    hits_stmt = select(RuleHit).where(RuleHit.incident_id == inc.id).order_by(RuleHit.ts_utc.asc())
    hits = (await db.execute(hits_stmt)).scalars().all()

    notes_stmt = select(Note).where(Note.incident_id == inc.id).order_by(Note.created_at.asc())
    notes = (await db.execute(notes_stmt)).scalars().all()

    return IncidentDetailOut(
        id=inc.id,
        identity=inc.identity,
        host_id=inc.host_id,
        status=inc.status,
        first_seen_utc=inc.first_seen_utc,
        last_seen_utc=inc.last_seen_utc,
        risk_score=inc.risk_score,
        severity_band=inc.severity_band,
        confidence=inc.confidence,
        suppressed=inc.suppressed,
        synthetic=inc.synthetic,
        explanation=json.loads(inc.explanation_json),
        alternative_explanations=json.loads(inc.alternative_explanations_json),
        events=[EventOut.model_validate(e) for e in events],
        rule_hits=[
            RuleHitOut(
                id=h.id,
                event_id=h.event_id,
                rule_id=h.rule_id,
                rule_name=h.rule_name,
                severity=h.severity,
                details=json.loads(h.details_json),
                ts_utc=h.ts_utc,
            )
            for h in hits
        ],
        notes=[NoteOut.model_validate(n) for n in notes],
    )


@router.get("/{incident_id}", response_model=IncidentDetailOut)
async def get_incident(
    incident_id: str,
    _actor: ActorContext = Depends(require_roles("viewer", "analyst", "admin")),
    db: AsyncSession = Depends(get_db),
) -> IncidentDetailOut:
    inc = await db.get(Incident, incident_id)
    if inc is None:
        raise HTTPException(status_code=404, detail="Incident not found")
    return await _build_detail(db, inc)


@router.patch("/{incident_id}/status", response_model=IncidentOut)
async def update_incident_status(
    incident_id: str,
    payload: IncidentStatusUpdate,
    actor: ActorContext = Depends(require_roles("analyst", "admin")),
    db: AsyncSession = Depends(get_db),
) -> IncidentOut:
    inc = await db.get(Incident, incident_id)
    if inc is None:
        raise HTTPException(status_code=404, detail="Incident not found")
    inc.status = payload.status
    await append_audit_entry(
        db,
        actor=actor.actor,
        actor_role=actor.role,
        action="incident.status_update",
        resource_type="incident",
        resource_id=inc.id,
        details={"status": payload.status},
    )
    await db.commit()
    await db.refresh(inc)
    return IncidentOut.model_validate(inc)


@router.post("/{incident_id}/notes", response_model=NoteOut, status_code=status.HTTP_201_CREATED)
async def add_incident_note(
    incident_id: str,
    payload: NoteCreate,
    actor: ActorContext = Depends(require_roles("analyst", "admin")),
    db: AsyncSession = Depends(get_db),
) -> NoteOut:
    inc = await db.get(Incident, incident_id)
    if inc is None:
        raise HTTPException(status_code=404, detail="Incident not found")
    note = Note(
        id=str(uuid4()),
        incident_id=inc.id,
        author=actor.actor,
        body=payload.body,
        is_false_positive_tag=payload.is_false_positive_tag,
    )
    if payload.is_false_positive_tag:
        inc.status = "false_positive"
    db.add(note)
    await db.flush()
    await append_audit_entry(
        db,
        actor=actor.actor,
        actor_role=actor.role,
        action="incident.note_add",
        resource_type="incident",
        resource_id=inc.id,
        details={"note_id": note.id, "is_false_positive_tag": payload.is_false_positive_tag},
    )
    await db.commit()
    await db.refresh(note)
    return NoteOut.model_validate(note)


@router.get("/{incident_id}/export")
async def export_incident(
    incident_id: str,
    fmt: str = "json",
    _actor: ActorContext = Depends(require_roles("viewer", "analyst", "admin")),
    db: AsyncSession = Depends(get_db),
):
    inc = await db.get(Incident, incident_id)
    if inc is None:
        raise HTTPException(status_code=404, detail="Incident not found")
    detail = await _build_detail(db, inc)
    if fmt == "markdown":
        lines = [
            f"# Incident {detail.id}",
            f"- **Identity**: `{detail.identity}`",
            f"- **Host**: `{detail.host_id or 'N/A'}`",
            f"- **Status**: `{detail.status}`",
            f"- **Risk Score**: {detail.risk_score} ({detail.severity_band}, confidence={detail.confidence})",
            f"- **Synthetic**: `{detail.synthetic}`",
            "",
            "## Score Explanation",
        ]
        for f in detail.explanation:
            lines.append(f"- `{f['factor']}` ({f['value']}): +{f['contribution']}")
        lines.append("")
        lines.append("## Alternative Explanations")
        for alt in detail.alternative_explanations:
            lines.append(f"- {alt}")
        lines.append("")
        lines.append("## Timeline")
        for ev in detail.events:
            lines.append(
                f"- {ev.ts_utc.isoformat()} | token=`{ev.token_id}` | type=`{ev.event_type}` | source=`{ev.source}`"
            )
        return Response(content="\n".join(lines), media_type="text/markdown")

    return detail
