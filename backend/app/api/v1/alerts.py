"""Alerts API router with RBAC and audit logging."""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.deps import ActorContext, require_roles
from app.core.time import utc_now
from app.db.models import Alert
from app.db.session import get_db
from app.schemas import AlertOut, AlertStatusUpdate
from app.services.audit_service import append_audit_entry

router = APIRouter(prefix="/alerts", tags=["alerts"])


@router.get("", response_model=list[AlertOut])
async def list_alerts(
    status_filter: str | None = None,
    _actor: ActorContext = Depends(require_roles("viewer", "analyst", "admin")),
    db: AsyncSession = Depends(get_db),
) -> list[AlertOut]:
    stmt = select(Alert).order_by(Alert.last_seen_utc.desc())
    if status_filter:
        stmt = stmt.where(Alert.status == status_filter)
    rows = (await db.execute(stmt)).scalars().all()
    return [AlertOut.model_validate(r) for r in rows]


@router.post("/{alert_id}/ack", response_model=AlertOut)
async def acknowledge_alert(
    alert_id: str,
    actor: ActorContext = Depends(require_roles("analyst", "admin")),
    db: AsyncSession = Depends(get_db),
) -> AlertOut:
    alert = await db.get(Alert, alert_id)
    if alert is None:
        raise HTTPException(status_code=404, detail="Alert not found")
    alert.status = "acknowledged"
    alert.acknowledged_by = actor.actor
    alert.acknowledged_at = utc_now()
    await append_audit_entry(
        db,
        actor=actor.actor,
        actor_role=actor.role,
        action="alert.acknowledge",
        resource_type="alert",
        resource_id=alert.id,
    )
    await db.commit()
    await db.refresh(alert)
    return AlertOut.model_validate(alert)


@router.patch("/{alert_id}/status", response_model=AlertOut)
async def update_alert_status(
    alert_id: str,
    payload: AlertStatusUpdate,
    actor: ActorContext = Depends(require_roles("analyst", "admin")),
    db: AsyncSession = Depends(get_db),
) -> AlertOut:
    alert = await db.get(Alert, alert_id)
    if alert is None:
        raise HTTPException(status_code=404, detail="Alert not found")
    alert.status = payload.status
    await append_audit_entry(
        db,
        actor=actor.actor,
        actor_role=actor.role,
        action="alert.status_update",
        resource_type="alert",
        resource_id=alert.id,
        details={"status": payload.status},
    )
    await db.commit()
    await db.refresh(alert)
    return AlertOut.model_validate(alert)
