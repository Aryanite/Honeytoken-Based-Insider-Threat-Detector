"""Admin settings, rule/scoring view & update, and data retention router."""

from __future__ import annotations

from datetime import timedelta
from pathlib import Path
from typing import Any

import yaml
from fastapi import APIRouter, Depends
from pydantic import BaseModel
from sqlalchemy import delete, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.deps import ActorContext, require_roles
from app.core.config import get_settings, load_yaml_config
from app.core.time import utc_now
from app.db.models import AppSetting, Event
from app.db.session import get_db
from app.services.audit_service import append_audit_entry

router = APIRouter(prefix="/settings", tags=["settings"])


class RulesUpdateIn(BaseModel):
    rules_config: dict[str, Any]


class RetentionRunOut(BaseModel):
    deleted_events: int
    retention_days: int
    cutoff_utc: str


@router.get("", response_model=dict)
async def get_all_settings(
    _admin: ActorContext = Depends(require_roles("admin")),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    settings = get_settings()
    stored = (await db.execute(select(AppSetting))).scalars().all()
    return {
        "default": load_yaml_config("default.yaml"),
        "detection_rules": load_yaml_config("detection_rules.yaml"),
        "scoring": load_yaml_config("scoring.yaml"),
        "runtime": {
            "pseudonymize": settings.pseudonymize,
            "retention_days": settings.retention_days,
            "sandbox_roots": [str(p) for p in settings.sandbox_root_paths],
        },
        "overrides": {s.key: s.value_json for s in stored},
    }


@router.put("/rules", response_model=dict)
async def update_detection_rules(
    payload: RulesUpdateIn,
    admin: ActorContext = Depends(require_roles("admin")),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    settings = get_settings()
    cfg_path = Path(settings.config_dir) / "detection_rules.yaml"
    cfg_path.write_text(yaml.safe_dump(payload.rules_config, sort_keys=False), encoding="utf-8")
    await append_audit_entry(
        db,
        actor=admin.actor,
        actor_role=admin.role,
        action="settings.rules_update",
        resource_type="settings",
        resource_id="detection_rules.yaml",
        details={"keys": list(payload.rules_config.keys())},
    )
    await db.commit()
    return {"updated": True, "rules": payload.rules_config}


@router.post("/retention-run", response_model=RetentionRunOut)
async def run_retention_purge(
    retention_days: int | None = None,
    admin: ActorContext = Depends(require_roles("admin")),
    db: AsyncSession = Depends(get_db),
) -> RetentionRunOut:
    days = retention_days if retention_days is not None else get_settings().retention_days
    cutoff = utc_now() - timedelta(days=days)
    res = await db.execute(delete(Event).where(Event.ts_utc < cutoff))
    deleted_count = int(res.rowcount or 0)
    await append_audit_entry(
        db,
        actor=admin.actor,
        actor_role=admin.role,
        action="retention.purge",
        resource_type="events",
        resource_id="retention_job",
        details={"deleted_events": deleted_count, "retention_days": days, "cutoff_utc": cutoff.isoformat()},
    )
    await db.commit()
    return RetentionRunOut(deleted_events=deleted_count, retention_days=days, cutoff_utc=cutoff.isoformat())
