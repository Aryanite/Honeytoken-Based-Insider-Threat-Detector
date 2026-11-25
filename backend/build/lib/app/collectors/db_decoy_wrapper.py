"""SQLite database decoy record model and query-wrapper collector."""

from __future__ import annotations

from datetime import datetime
from uuid import uuid4

from sqlalchemy import DateTime, ForeignKey, String, Text, select
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import Mapped, mapped_column

from app.core.time import utc_now
from app.db.session import Base
from app.schemas import EventIngestIn, IngestResultOut
from app.services.ingest_service import ingest_event


class DbDecoyRecord(Base):
    """Synthetic database decoy records stored locally and monitored via wrapper."""

    __tablename__ = "db_decoy_records"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid4()))
    token_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("honeytokens.id", ondelete="CASCADE"), nullable=False, index=True
    )
    marker_id: Mapped[str] = mapped_column(String(64), unique=True, nullable=False, index=True)
    record_key: Mapped[str] = mapped_column(String(128), unique=True, nullable=False, index=True)
    payload_json: Mapped[str] = mapped_column(Text, nullable=False)
    is_active: Mapped[bool] = mapped_column(default=True, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now)


async def provision_db_decoy(
    session: AsyncSession, token_id: str, marker_id: str, record_key: str, payload_json: str
) -> DbDecoyRecord:
    rec = DbDecoyRecord(
        token_id=token_id,
        marker_id=marker_id,
        record_key=record_key,
        payload_json=payload_json,
        is_active=True,
    )
    session.add(rec)
    await session.commit()
    await session.refresh(rec)
    return rec


async def deactivate_db_decoys(session: AsyncSession, token_id: str) -> None:
    rows = (await session.execute(select(DbDecoyRecord).where(DbDecoyRecord.token_id == token_id))).scalars().all()
    for row in rows:
        row.is_active = False
    await session.commit()


async def delete_db_decoys(session: AsyncSession, token_id: str) -> int:
    rows = (await session.execute(select(DbDecoyRecord).where(DbDecoyRecord.token_id == token_id))).scalars().all()
    count = len(rows)
    for row in rows:
        await session.delete(row)
    await session.commit()
    return count


async def query_db_decoy(
    session: AsyncSession,
    record_key: str,
    *,
    identity: str,
    host_id: str | None = None,
    source_ip: str | None = None,
    synthetic: bool = False,
) -> tuple[DbDecoyRecord | None, IngestResultOut | None]:
    """Query a DB decoy record and automatically emit a normalized query event if active."""
    stmt = select(DbDecoyRecord).where(DbDecoyRecord.record_key == record_key).limit(1)
    rec = (await session.execute(stmt)).scalar_one_or_none()
    if rec is None or not rec.is_active:
        return None, None

    ingest_res = await ingest_event(
        session,
        EventIngestIn(
            token_id=rec.token_id,
            event_type="query",
            identity=identity,
            host_id=host_id,
            source_ip=source_ip,
            source="db_wrapper",
            synthetic=synthetic,
            details={"record_key": record_key, "marker_id": rec.marker_id},
        ),
    )
    return rec, ingest_res
