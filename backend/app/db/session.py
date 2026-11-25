"""Database engine and session management (SQLite WAL mode)."""

from __future__ import annotations

from collections.abc import AsyncGenerator

from fastapi import Request
from sqlalchemy import event
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine
from sqlalchemy.orm import DeclarativeBase
from sqlalchemy.pool import NullPool

from app.core.config import get_settings


class Base(DeclarativeBase):
    """Base class for all SQLAlchemy ORM models."""


def _configure_sqlite_pragmas(dbapi_conn, _connection_record) -> None:
    cursor = dbapi_conn.cursor()
    cursor.execute("PRAGMA journal_mode=WAL;")
    cursor.execute("PRAGMA foreign_keys=ON;")
    cursor.execute("PRAGMA synchronous=NORMAL;")
    cursor.execute("PRAGMA busy_timeout=5000;")
    cursor.execute("PRAGMA cache_size=-131072;")
    cursor.execute("PRAGMA temp_store=MEMORY;")
    cursor.execute("PRAGMA mmap_size=536870912;")
    cursor.close()


def create_engine_and_sessionmaker(db_url: str | None = None):
    url = db_url or get_settings().db_url
    kwargs = {"echo": False, "future": True}
    if url.startswith("sqlite"):
        kwargs["poolclass"] = NullPool
        # Ensure parent directory exists for file-backed SQLite URLs
        if ":///" in url:
            raw_db_path = url.split(":///", 1)[1].split("?", 1)[0]
            if raw_db_path and raw_db_path != ":memory:":
                from pathlib import Path
                Path(raw_db_path).parent.mkdir(parents=True, exist_ok=True)
    engine = create_async_engine(url, **kwargs)
    if url.startswith("sqlite"):
        event.listen(engine.sync_engine, "connect", _configure_sqlite_pragmas)
    session_maker = async_sessionmaker(engine, class_=AsyncSession, expire_on_commit=False)
    return engine, session_maker


engine, async_session_maker = create_engine_and_sessionmaker()


async def init_db(target_engine=None) -> None:
    """Create tables if they do not exist."""
    eng = target_engine or engine
    from app.db import models  # noqa: F401

    async with eng.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)


async def get_db(request: Request) -> AsyncGenerator[AsyncSession, None]:
    """FastAPI dependency yielding an async database session."""
    maker = getattr(request.app.state, "session_maker", async_session_maker)
    async with maker() as session:
        yield session
