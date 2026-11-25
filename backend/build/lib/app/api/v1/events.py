"""Events ingestion, filtering, and SSE live-stream API router."""

from __future__ import annotations

import asyncio
import threading
import time

from fastapi import APIRouter, Depends, HTTPException, Request, status
from fastapi.responses import StreamingResponse
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.deps import ActorContext, require_ingest_auth, require_roles
from app.core.config import get_settings
from app.db.models import Event, Honeytoken
from app.db.session import get_db
from app.schemas import EventIngestIn, EventOut, IngestResultOut
from app.services.ingest_service import ingest_event
from app.services.sse_bus import broadcaster

router = APIRouter(prefix="/events", tags=["events"])


class _IngestRateLimiter:
    def __init__(self, max_per_minute: int = 600) -> None:
        self._max = max_per_minute
        self._lock = threading.Lock()
        self._hits: dict[str, list[float]] = {}

    def allow(self, key: str) -> bool:
        now = time.monotonic()
        cutoff = now - 60.0
        with self._lock:
            vals = [t for t in self._hits.get(key, []) if t >= cutoff]
            if len(vals) >= self._max:
                self._hits[key] = vals
                return False
            vals.append(now)
            self._hits[key] = vals
            return True


_ingest_limiter = _IngestRateLimiter()


@router.post("", response_model=IngestResultOut, status_code=status.HTTP_201_CREATED)
async def post_event(
    payload: EventIngestIn,
    request: Request,
    actor: ActorContext = Depends(require_ingest_auth),
    db: AsyncSession = Depends(get_db),
) -> IngestResultOut:
    settings = get_settings()
    raw_body = await request.body()
    if len(raw_body) > settings.max_event_bytes:
        raise HTTPException(
            status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
            detail=f"Event payload exceeds {settings.max_event_bytes} bytes",
        )
    if not _ingest_limiter.allow(actor.actor):
        raise HTTPException(status_code=status.HTTP_429_TOO_MANY_REQUESTS, detail="Ingestion rate limit exceeded")

    try:
        return await ingest_event(db, payload)
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc


@router.get("", response_model=list[EventOut])
async def list_events(
    limit: int = 100,
    identity: str | None = None,
    source: str | None = None,
    synthetic: bool | None = None,
    _actor: ActorContext = Depends(require_roles("viewer", "analyst", "admin")),
    db: AsyncSession = Depends(get_db),
) -> list[EventOut]:
    stmt = select(Event).order_by(Event.ts_utc.desc())
    if identity:
        stmt = stmt.where(Event.identity == identity)
    if source:
        stmt = stmt.where(Event.source == source)
    if synthetic is not None:
        stmt = stmt.where(Event.synthetic.is_(synthetic))
    rows = (await db.execute(stmt.limit(min(limit, 500)))).scalars().all()
    return [EventOut.model_validate(r) for r in rows]


@router.get("/enriched", response_model=list[dict])
async def list_enriched_events(
    limit: int = 100,
    _actor: ActorContext = Depends(require_roles("viewer", "analyst", "admin")),
    db: AsyncSession = Depends(get_db),
) -> list[dict]:
    stmt = (
        select(Event, Honeytoken.name, Honeytoken.category)
        .join(Honeytoken, Honeytoken.id == Event.token_id)
        .order_by(Event.ts_utc.desc())
        .limit(min(limit, 200))
    )
    rows = (await db.execute(stmt)).all()
    return [
        {
            "id": ev.id,
            "ts_utc": ev.ts_utc.isoformat(),
            "token_id": ev.token_id,
            "token_name": tname,
            "token_category": tcat,
            "event_type": ev.event_type,
            "identity": ev.identity,
            "host_id": ev.host_id,
            "source": ev.source,
            "synthetic": ev.synthetic,
            "suppressed": ev.suppressed,
        }
        for ev, tname, tcat in rows
    ]


@router.get("/stream")
async def stream_events(
    request: Request,
    _actor: ActorContext = Depends(require_roles("viewer", "analyst", "admin")),
):
    queue = broadcaster.subscribe()

    async def event_generator():
        try:
            yield "event: connected\ndata: {\"status\": \"ok\"}\n\n"
            while True:
                if await request.is_disconnected():
                    break
                try:
                    data = await asyncio.wait_for(queue.get(), timeout=15.0)
                    yield f"event: live_event\ndata: {data}\n\n"
                except TimeoutError:
                    yield ": keepalive\n\n"
        finally:
            broadcaster.unsubscribe(queue)

    return StreamingResponse(
        event_generator(),
        media_type="text/event-stream",
        headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"},
    )
