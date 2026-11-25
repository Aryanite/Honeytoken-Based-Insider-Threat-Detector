"""FastAPI application entrypoint."""

from __future__ import annotations

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app.api.v1.router import api_router
from app.core.config import get_settings
from app.core.logging import configure_logging
from app.core.time import utc_now

configure_logging()
settings = get_settings()

app = FastAPI(
    title="Honeytoken Insider Threat Detector (HITD)",
    version="0.1.0",
    description="Lightweight, defensive, explainable honeytoken-based insider threat detection platform.",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.cors_origin_list,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


@app.get("/health", tags=["system"])
async def health() -> dict[str, str]:
    """Liveness check endpoint."""
    return {
        "status": "ok",
        "service": "hitd",
        "version": "0.1.0",
        "ts_utc": utc_now().isoformat(),
    }


app.include_router(api_router, prefix="/api/v1")
