"""Audit log listing and cryptographic chain verification router."""

from __future__ import annotations

import json
from datetime import datetime
from typing import Any

from fastapi import APIRouter, Depends
from pydantic import BaseModel
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.deps import ActorContext, require_roles
from app.db.models import AuditLog
from app.db.session import get_db
from app.services.audit_service import verify_audit_chain

router = APIRouter(prefix="/audit", tags=["audit"])


class AuditEntryOut(BaseModel):
    id: int
    ts_utc: datetime
    actor: str
    actor_role: str
    action: str
    resource_type: str
    resource_id: str
    details: dict[str, Any]
    prev_hash: str
    entry_hash: str


@router.get("", response_model=list[AuditEntryOut])
async def list_audit_entries(
    limit: int = 200,
    _admin: ActorContext = Depends(require_roles("admin")),
    db: AsyncSession = Depends(get_db),
) -> list[AuditEntryOut]:
    rows = (
        await db.execute(select(AuditLog).order_by(AuditLog.id.desc()).limit(min(limit, 1000)))
    ).scalars().all()
    return [
        AuditEntryOut(
            id=r.id,
            ts_utc=r.ts_utc,
            actor=r.actor,
            actor_role=r.actor_role,
            action=r.action,
            resource_type=r.resource_type,
            resource_id=r.resource_id,
            details=json.loads(r.details_json),
            prev_hash=r.prev_hash,
            entry_hash=r.entry_hash,
        )
        for r in rows
    ]


@router.post("/verify", response_model=dict)
async def verify_audit(
    _admin: ActorContext = Depends(require_roles("admin")),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    return await verify_audit_chain(db)
