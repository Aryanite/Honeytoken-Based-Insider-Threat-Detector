"""FastAPI application entrypoint with lifespan-managed DB, queue worker, and file watcher."""

from __future__ import annotations

import asyncio
import contextlib
import logging
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from sqlalchemy import select

from app.api.v1.router import api_router
from app.collectors.db_decoy_wrapper import DbDecoyRecord  # noqa: F401
from app.collectors.file_watcher import FileWatcherService, SandboxWatchRegistry
from app.collectors.web_decoy import router as web_decoy_router
from app.core.config import get_settings
from app.core.logging import configure_logging, sanitize_log_value
from app.core.security import hash_password
from app.core.time import utc_now
from app.db.models import Deployment, Honeytoken, User
from app.db.session import create_engine_and_sessionmaker, init_db
from app.schemas import EventIngestIn
from app.services.audit_service import append_audit_entry
from app.services.ingest_service import ingest_event

configure_logging()
logger = logging.getLogger("hitd.main")


async def _ingestion_worker(app: FastAPI) -> None:
    queue: asyncio.Queue[EventIngestIn] = app.state.ingest_queue
    session_maker = app.state.session_maker
    while True:
        item = await queue.get()
        try:
            async with session_maker() as session:
                await ingest_event(session, item)
        except Exception as exc:
            logger.error("Ingestion worker error: %s", sanitize_log_value(exc))
        finally:
            queue.task_done()


@asynccontextmanager
async def lifespan(app: FastAPI):
    settings = get_settings()
    engine, session_maker = create_engine_and_sessionmaker(settings.db_url)
    app.state.engine = engine
    app.state.session_maker = session_maker
    await init_db(engine)

    # Seed initial admin user if users table is empty
    async with session_maker() as session:
        existing = (await session.execute(select(User.id).limit(1))).scalar_one_or_none()
        if existing is None:
            admin = User(
                username=settings.default_admin_user,
                password_hash=hash_password(settings.default_admin_password),
                role="admin",
                is_active=True,
            )
            session.add(admin)
            await session.flush()
            await append_audit_entry(
                session,
                actor="system",
                actor_role="system",
                action="bootstrap.admin_created",
                resource_type="user",
                resource_id=admin.id,
                details={"username": admin.username},
            )
            await session.commit()

    loop = asyncio.get_running_loop()
    queue: asyncio.Queue[EventIngestIn] = asyncio.Queue()
    registry = SandboxWatchRegistry()

    # Re-register active filesystem deployments so watchdog watches them across restarts
    async with session_maker() as session:
        active_deps = (
            await session.execute(
                select(Deployment)
                .join(Honeytoken, Honeytoken.id == Deployment.token_id)
                .where(
                    Deployment.target_type == "filesystem",
                    Deployment.status == "active",
                    Honeytoken.status == "active",
                )
            )
        ).scalars().all()
        for dep in active_deps:
            p = Path(dep.target_path)
            if p.exists():
                st = p.stat()
                registry.register(
                    p,
                    dep.token_id,
                    dep.host_id,
                    dep.assigned_identity,
                    deploy_stat=(st.st_mtime_ns, st.st_size),
                )

    app.state.ingest_queue = queue
    app.state.watch_registry = registry

    worker_task = asyncio.create_task(_ingestion_worker(app))
    watcher = FileWatcherService(settings.sandbox_root_paths, registry, queue, loop)
    watcher.start()
    app.state.watcher = watcher

    try:
        yield
    finally:
        watcher.stop()
        worker_task.cancel()
        with contextlib.suppress(asyncio.CancelledError):
            await worker_task
        await engine.dispose()


def create_app() -> FastAPI:
    settings = get_settings()
    application = FastAPI(
        title="Honeytoken Insider Threat Detector (HITD)",
        version="0.1.0",
        description="Lightweight, defensive, explainable honeytoken-based insider threat detection platform.",
        lifespan=lifespan,
    )
    application.add_middleware(
        CORSMiddleware,
        allow_origins=settings.cors_origin_list,
        allow_credentials=True,
        allow_methods=["*"],
        allow_headers=["*"],
    )

    @application.get("/health", tags=["system"])
    async def health() -> dict[str, str]:
        return {
            "status": "ok",
            "service": "hitd",
            "version": "0.1.0",
            "ts_utc": utc_now().isoformat(),
        }

    application.include_router(api_router, prefix="/api/v1")
    application.include_router(web_decoy_router)
    return application


app = create_app()
