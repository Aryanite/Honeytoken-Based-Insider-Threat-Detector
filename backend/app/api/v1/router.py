"""Root v1 router."""

from __future__ import annotations

from fastapi import APIRouter

from app.api.v1.alerts import router as alerts_router
from app.api.v1.events import router as events_router
from app.api.v1.honeytokens import router as honeytokens_router
from app.api.v1.incidents import router as incidents_router

api_router = APIRouter()
api_router.include_router(honeytokens_router)
api_router.include_router(events_router)
api_router.include_router(alerts_router)
api_router.include_router(incidents_router)


@api_router.get("/ping", tags=["system"])
async def ping() -> dict[str, str]:
    return {"pong": "ok"}
