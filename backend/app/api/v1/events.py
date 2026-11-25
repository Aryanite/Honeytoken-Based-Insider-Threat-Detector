"""Events ingestion and listing API router."""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.db.models import Event
from app.db.session import get_db
from app.schemas import EventIngestIn, EventOut, IngestResultOut
from app.services.ingest_service import ingest_event

router = APIRouter(prefix="/events", tags=["events"])


@router.post("", response_model=IngestResultOut, status_code=status.HTTP_201_CREATED)
async def post_event(
    payload: EventIngestIn,
    db: AsyncSession = Depends(get_db),
) -> IngestResultOut:
    try:
        return await ingest_event(db, payload)
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc


@router.get("", response_model=list[EventOut])
async def list_events(
    limit: int = 100,
    db: AsyncSession = Depends(get_db),
) -> list[EventOut]:
    stmt = select(Event).order_by(Event.ts_utc.desc()).limit(min(limit, 500))
    rows = (await db.execute(stmt)).scalars().all()
    return [EventOut.model_validate(r) for r in rows]
