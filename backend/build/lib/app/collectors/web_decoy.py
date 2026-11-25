"""Local-only web decoy endpoint with rate limiting, size caps, and zero outbound calls/redirects."""

from __future__ import annotations

import threading
import time

from fastapi import APIRouter, Depends, HTTPException, Request, status
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.logging import sanitize_log_value
from app.db.models import Honeytoken
from app.db.session import get_db
from app.schemas import EventIngestIn
from app.services.ingest_service import ingest_event

router = APIRouter(tags=["web-decoy"])

_MAX_BODY_BYTES = 4096
_RATE_WINDOW_SECONDS = 60.0
_RATE_MAX_REQUESTS = 30


class _SimpleRateLimiter:
    def __init__(self, max_requests: int = _RATE_MAX_REQUESTS, window_sec: float = _RATE_WINDOW_SECONDS) -> None:
        self._max = max_requests
        self._window = window_sec
        self._lock = threading.Lock()
        self._hits: dict[str, list[float]] = {}

    def allow(self, key: str) -> bool:
        now = time.monotonic()
        cutoff = now - self._window
        with self._lock:
            entries = [t for t in self._hits.get(key, []) if t >= cutoff]
            if len(entries) >= self._max:
                self._hits[key] = entries
                return False
            entries.append(now)
            self._hits[key] = entries
            return True


_limiter = _SimpleRateLimiter()


@router.api_route("/decoy/{marker_id}", methods=["GET", "POST"])
async def web_decoy_endpoint(
    marker_id: str,
    request: Request,
    db: AsyncSession = Depends(get_db),
) -> dict[str, object]:
    """Serve a local synthetic decoy response without redirects or outbound requests."""
    client_ip = request.client.host if request.client else "127.0.0.1"
    if not _limiter.allow(client_ip):
        raise HTTPException(status_code=status.HTTP_429_TOO_MANY_REQUESTS, detail="Rate limit exceeded")

    body = await request.body()
    if len(body) > _MAX_BODY_BYTES:
        raise HTTPException(status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE, detail="Payload too large")

    stmt = select(Honeytoken).where(
        Honeytoken.marker_id == marker_id,
        Honeytoken.token_type == "web_decoy",
        Honeytoken.status == "active",
    )
    token = (await db.execute(stmt)).scalar_one_or_none()
    if token is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Not found")

    identity = sanitize_log_value(request.headers.get("x-decoy-identity") or f"web-client-{client_ip}")
    host_id = sanitize_log_value(request.headers.get("host") or "localhost")

    await ingest_event(
        db,
        EventIngestIn(
            token_id=token.id,
            event_type="http_request",
            identity=identity,
            host_id=host_id,
            source_ip=client_ip,
            source="web_decoy",
            synthetic=False,
            details={"method": request.method, "path": f"/decoy/{sanitize_log_value(marker_id)}"},
        ),
    )

    return {
        "status": "ok",
        "notice": "Synthetic internal service endpoint",
        "reference": marker_id,
    }
