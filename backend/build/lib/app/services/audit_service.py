"""Append-only, hash-chained audit log service and tamper verifier."""

from __future__ import annotations

import hashlib
import json
from typing import Any

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.time import ensure_utc, utc_now
from app.db.models import AuditLog

GENESIS_HASH = "0" * 64


def compute_audit_hash(
    prev_hash: str,
    ts_iso: str,
    actor: str,
    actor_role: str,
    action: str,
    resource_type: str,
    resource_id: str,
    details_json: str,
) -> str:
    payload = "|".join(
        [prev_hash, ts_iso, actor, actor_role, action, resource_type, resource_id, details_json]
    )
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


async def append_audit_entry(
    session: AsyncSession,
    *,
    actor: str,
    actor_role: str,
    action: str,
    resource_type: str,
    resource_id: str,
    details: dict[str, Any] | None = None,
) -> AuditLog:
    """Append a hash-chained row to audit_log."""
    last_row = (
        await session.execute(select(AuditLog).order_by(AuditLog.id.desc()).limit(1))
    ).scalar_one_or_none()
    prev_hash = last_row.entry_hash if last_row is not None else GENESIS_HASH
    ts = utc_now().replace(microsecond=0)
    ts_iso = ts.isoformat()
    details_json = json.dumps(details or {}, sort_keys=True)
    entry_hash = compute_audit_hash(
        prev_hash, ts_iso, actor, actor_role, action, resource_type, resource_id, details_json
    )
    entry = AuditLog(
        ts_utc=ts,
        actor=actor,
        actor_role=actor_role,
        action=action,
        resource_type=resource_type,
        resource_id=resource_id,
        details_json=details_json,
        prev_hash=prev_hash,
        entry_hash=entry_hash,
    )
    session.add(entry)
    await session.flush()
    return entry


async def verify_audit_chain(session: AsyncSession) -> dict[str, Any]:
    """Verify integrity of the full audit_log hash chain."""
    rows = (await session.execute(select(AuditLog).order_by(AuditLog.id.asc()))).scalars().all()
    expected_prev = GENESIS_HASH

    for row in rows:
        if row.prev_hash != expected_prev:
            return {
                "valid": False,
                "total_entries": len(rows),
                "broken_at_id": row.id,
                "reason": "prev_hash mismatch",
            }
        ts = ensure_utc(row.ts_utc)
        if ts is None:
            raise RuntimeError("AuditLog row missing ts_utc")
        ts_iso = ts.replace(microsecond=0).isoformat()
        recomputed = compute_audit_hash(
            row.prev_hash,
            ts_iso,
            row.actor,
            row.actor_role,
            row.action,
            row.resource_type,
            row.resource_id,
            row.details_json,
        )
        if row.entry_hash != recomputed:
            return {
                "valid": False,
                "total_entries": len(rows),
                "broken_at_id": row.id,
                "reason": "entry_hash mismatch (row tampered)",
            }
        expected_prev = row.entry_hash

    return {
        "valid": True,
        "total_entries": len(rows),
        "broken_at_id": None,
        "reason": None,
    }
