"""Real database-backed analytics summary, trends, and rule stats router."""

from __future__ import annotations

from datetime import timedelta
from typing import Any

from fastapi import APIRouter, Depends
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.deps import ActorContext, require_roles
from app.core.time import ensure_utc, utc_now
from app.db.models import Alert, Event, Honeytoken, Incident, RuleHit
from app.db.session import get_db

router = APIRouter(prefix="/analytics", tags=["analytics"])


@router.get("/summary", response_model=dict)
async def analytics_summary(
    _actor: ActorContext = Depends(require_roles("viewer", "analyst", "admin")),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    now = utc_now()
    since_24h = now - timedelta(hours=24)

    total_tokens = (
        await db.execute(select(func.count(Honeytoken.id)).where(Honeytoken.status != "deleted"))
    ).scalar_one()
    active_tokens = (
        await db.execute(select(func.count(Honeytoken.id)).where(Honeytoken.status == "active"))
    ).scalar_one()
    events_24h = (
        await db.execute(select(func.count(Event.id)).where(Event.ts_utc >= since_24h))
    ).scalar_one()
    synthetic_events_24h = (
        await db.execute(
            select(func.count(Event.id)).where(Event.ts_utc >= since_24h, Event.synthetic.is_(True))
        )
    ).scalar_one()
    open_incidents = (
        await db.execute(
            select(func.count(Incident.id)).where(Incident.status.in_(["open", "investigating"]))
        )
    ).scalar_one()
    high_risk_alerts = (
        await db.execute(
            select(func.count(Alert.id)).where(Alert.status == "open", Alert.risk_score >= 60.0)
        )
    ).scalar_one()
    open_alerts = (
        await db.execute(select(func.count(Alert.id)).where(Alert.status == "open"))
    ).scalar_one()

    return {
        "total_tokens": int(total_tokens or 0),
        "active_tokens": int(active_tokens or 0),
        "events_24h": int(events_24h or 0),
        "synthetic_events_24h": int(synthetic_events_24h or 0),
        "has_synthetic_data": int(synthetic_events_24h or 0) > 0,
        "open_incidents": int(open_incidents or 0),
        "high_risk_alerts": int(high_risk_alerts or 0),
        "open_alerts": int(open_alerts or 0),
    }


@router.get("/trends", response_model=list[dict[str, Any]])
async def analytics_trends(
    _actor: ActorContext = Depends(require_roles("viewer", "analyst", "admin")),
    db: AsyncSession = Depends(get_db),
) -> list[dict[str, Any]]:
    rows = (await db.execute(select(Event.ts_utc, Event.synthetic).order_by(Event.ts_utc.asc()))).all()
    buckets: dict[str, dict[str, Any]] = {}
    for ts_val, is_syn in rows:
        dt = ensure_utc(ts_val)
        if dt is None:
            continue
        label = dt.strftime("%Y-%m-%d %H:00")
        b = buckets.setdefault(label, {"bucket": label, "total": 0, "synthetic": 0, "real": 0})
        b["total"] += 1
        if is_syn:
            b["synthetic"] += 1
        else:
            b["real"] += 1
    return list(buckets.values())[-48:]


@router.get("/rules", response_model=list[dict[str, Any]])
async def analytics_rule_stats(
    _actor: ActorContext = Depends(require_roles("viewer", "analyst", "admin")),
    db: AsyncSession = Depends(get_db),
) -> list[dict[str, Any]]:
    rows = (
        await db.execute(
            select(RuleHit.rule_id, RuleHit.rule_name, func.count(RuleHit.id))
            .group_by(RuleHit.rule_id, RuleHit.rule_name)
            .order_by(func.count(RuleHit.id).desc())
        )
    ).all()
    return [{"rule_id": rid, "rule_name": rname, "hits": int(cnt)} for rid, rname, cnt in rows]
