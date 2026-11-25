"""Honeytokens API router with RBAC and audit logging."""

from __future__ import annotations

import json
from pathlib import Path
from uuid import uuid4

from fastapi import APIRouter, Depends, HTTPException, Request, status
from pydantic import BaseModel
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.deps import ActorContext, require_roles
from app.collectors.db_decoy_wrapper import (
    deactivate_db_decoys,
    delete_db_decoys,
    provision_db_decoy,
    query_db_decoy,
)
from app.core.config import get_settings
from app.core.time import ensure_utc, utc_now
from app.db.models import Deployment, Honeytoken
from app.db.session import get_db
from app.schemas import DeploymentOut, DeployRequest, HoneytokenCreate, HoneytokenOut
from app.services.audit_service import append_audit_entry
from app.tokens.deployer import deploy_file_artifact, secure_delete_artifact
from app.tokens.generators import generate_token_artifact
from app.tokens.safety import PathConfinementError, TokenSafetyError

router = APIRouter(prefix="/honeytokens", tags=["honeytokens"])

_CATEGORY_SENSITIVITY = {
    "credential_file": 5.0,
    "db_decoy": 4.0,
    "financial_file": 3.0,
    "file_decoy": 2.0,
    "web_decoy": 1.5,
}


class DbDecoyQueryIn(BaseModel):
    record_key: str
    identity: str = "db-client"
    host_id: str | None = "localhost"
    synthetic: bool = False


def _to_out(token: Honeytoken) -> HoneytokenOut:
    preview = token.artifact_content[:120].replace("\n", " ")
    return HoneytokenOut(
        id=token.id,
        name=token.name,
        token_type=token.token_type,
        category=token.category,
        status=token.status,
        sensitivity=token.sensitivity,
        marker_id=token.marker_id,
        artifact_preview=preview,
        expires_at=token.expires_at,
        created_by=token.created_by,
        created_at=token.created_at,
    )


async def _unregister_fs_deployments(db: AsyncSession, token_id: str, request: Request) -> None:
    registry = getattr(request.app.state, "watch_registry", None)
    deps = (
        await db.execute(select(Deployment).where(Deployment.token_id == token_id))
    ).scalars().all()
    for dep in deps:
        if dep.target_type == "filesystem" and registry is not None:
            registry.unregister(Path(dep.target_path))
        dep.status = "deactivated"
        dep.deactivated_at = utc_now()


@router.post("", response_model=HoneytokenOut, status_code=status.HTTP_201_CREATED)
async def create_honeytoken(
    payload: HoneytokenCreate,
    actor: ActorContext = Depends(require_roles("analyst", "admin")),
    db: AsyncSession = Depends(get_db),
) -> HoneytokenOut:
    category = payload.category or payload.token_type
    sensitivity = _CATEGORY_SENSITIVITY.get(category, 2.0)

    try:
        artifact = generate_token_artifact(
            payload.name,
            token_type=payload.token_type,
            category=category,
            metadata=payload.metadata,
        )
    except (TokenSafetyError, ValueError) as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    token = Honeytoken(
        id=str(uuid4()),
        name=payload.name,
        token_type=payload.token_type,
        category=category,
        status="draft",
        sensitivity=sensitivity,
        marker_id=artifact.marker_id,
        artifact_content=artifact.content,
        metadata_json=json.dumps(artifact.metadata),
        expires_at=ensure_utc(payload.expires_at),
        created_by=actor.actor,
    )
    db.add(token)
    await db.flush()
    await append_audit_entry(
        db,
        actor=actor.actor,
        actor_role=actor.role,
        action="honeytoken.create",
        resource_type="honeytoken",
        resource_id=token.id,
        details={"token_type": token.token_type, "category": token.category},
    )
    await db.commit()
    await db.refresh(token)
    return _to_out(token)


@router.get("", response_model=list[HoneytokenOut])
async def list_honeytokens(
    _actor: ActorContext = Depends(require_roles("viewer", "analyst", "admin")),
    db: AsyncSession = Depends(get_db),
) -> list[HoneytokenOut]:
    rows = (
        await db.execute(
            select(Honeytoken)
            .where(Honeytoken.status != "deleted")
            .order_by(Honeytoken.created_at.desc())
        )
    ).scalars().all()
    return [_to_out(r) for r in rows]


@router.post("/expire-sweep", response_model=dict)
async def sweep_expired_tokens(
    request: Request,
    actor: ActorContext = Depends(require_roles("analyst", "admin")),
    db: AsyncSession = Depends(get_db),
) -> dict[str, int]:
    now = utc_now()
    rows = (
        await db.execute(
            select(Honeytoken).where(
                Honeytoken.status == "active",
                Honeytoken.expires_at.is_not(None),
            )
        )
    ).scalars().all()
    expired_count = 0
    for tok in rows:
        exp = ensure_utc(tok.expires_at)
        if exp is not None and exp <= now:
            tok.status = "expired"
            await _unregister_fs_deployments(db, tok.id, request)
            if tok.token_type == "db_decoy":
                await deactivate_db_decoys(db, tok.id)
            expired_count += 1
    await append_audit_entry(
        db,
        actor=actor.actor,
        actor_role=actor.role,
        action="honeytoken.expire_sweep",
        resource_type="honeytoken",
        resource_id="sweep",
        details={"expired": expired_count},
    )
    await db.commit()
    return {"expired": expired_count}


@router.post("/{token_id}/deploy", response_model=DeploymentOut, status_code=status.HTTP_201_CREATED)
async def deploy_honeytoken(
    token_id: str,
    payload: DeployRequest,
    request: Request,
    actor: ActorContext = Depends(require_roles("analyst", "admin")),
    db: AsyncSession = Depends(get_db),
) -> DeploymentOut:
    token = await db.get(Honeytoken, token_id)
    if token is None or token.status == "deleted":
        raise HTTPException(status_code=404, detail="Honeytoken not found")

    exp = ensure_utc(token.expires_at)
    if exp is not None and exp <= utc_now():
        token.status = "expired"
        await db.commit()
        raise HTTPException(status_code=400, detail="Honeytoken is expired")

    settings = get_settings()
    identity = payload.assigned_identity or "local-fs-collector"

    if token.token_type in ("file_decoy", "credential_file"):
        try:
            dest = deploy_file_artifact(
                payload.target_path,
                token.artifact_content,
                sandbox_roots=settings.sandbox_root_paths,
            )
        except PathConfinementError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

        registry = getattr(request.app.state, "watch_registry", None)
        if registry is not None:
            st = dest.stat()
            registry.register(
                dest, token.id, payload.host_id, identity, deploy_stat=(st.st_mtime_ns, st.st_size)
            )
        target_type = "filesystem"
        target_path_str = str(dest)

    elif token.token_type == "db_decoy":
        meta = json.loads(token.metadata_json)
        record_key = meta["record_key"]
        await provision_db_decoy(db, token.id, token.marker_id, record_key, token.artifact_content)
        target_type = "database"
        target_path_str = f"db_decoy_records:{record_key}"

    elif token.token_type == "web_decoy":
        target_type = "web"
        target_path_str = f"/decoy/{token.marker_id}"

    else:
        raise HTTPException(status_code=400, detail=f"Unsupported token_type: {token.token_type}")

    token.status = "active"
    dep = Deployment(
        id=str(uuid4()),
        token_id=token.id,
        target_type=target_type,
        target_path=target_path_str,
        host_id=payload.host_id,
        assigned_identity=identity,
        status="active",
    )
    db.add(dep)
    await db.flush()
    await append_audit_entry(
        db,
        actor=actor.actor,
        actor_role=actor.role,
        action="honeytoken.deploy",
        resource_type="deployment",
        resource_id=dep.id,
        details={"token_id": token.id, "target_type": target_type, "target_path": target_path_str},
    )
    await db.commit()
    await db.refresh(dep)
    return DeploymentOut.model_validate(dep)


@router.post("/{token_id}/activate", response_model=HoneytokenOut)
async def activate_honeytoken(
    token_id: str,
    actor: ActorContext = Depends(require_roles("analyst", "admin")),
    db: AsyncSession = Depends(get_db),
) -> HoneytokenOut:
    token = await db.get(Honeytoken, token_id)
    if token is None or token.status == "deleted":
        raise HTTPException(status_code=404, detail="Honeytoken not found")
    token.status = "active"
    await append_audit_entry(
        db,
        actor=actor.actor,
        actor_role=actor.role,
        action="honeytoken.activate",
        resource_type="honeytoken",
        resource_id=token.id,
    )
    await db.commit()
    await db.refresh(token)
    return _to_out(token)


@router.post("/{token_id}/deactivate", response_model=HoneytokenOut)
async def deactivate_honeytoken(
    token_id: str,
    request: Request,
    actor: ActorContext = Depends(require_roles("analyst", "admin")),
    db: AsyncSession = Depends(get_db),
) -> HoneytokenOut:
    token = await db.get(Honeytoken, token_id)
    if token is None or token.status == "deleted":
        raise HTTPException(status_code=404, detail="Honeytoken not found")
    token.status = "inactive"
    await _unregister_fs_deployments(db, token.id, request)
    if token.token_type == "db_decoy":
        await deactivate_db_decoys(db, token.id)
    await append_audit_entry(
        db,
        actor=actor.actor,
        actor_role=actor.role,
        action="honeytoken.deactivate",
        resource_type="honeytoken",
        resource_id=token.id,
    )
    await db.commit()
    await db.refresh(token)
    return _to_out(token)


@router.delete("/{token_id}", response_model=dict)
async def delete_honeytoken(
    token_id: str,
    request: Request,
    actor: ActorContext = Depends(require_roles("analyst", "admin")),
    db: AsyncSession = Depends(get_db),
) -> dict[str, object]:
    token = await db.get(Honeytoken, token_id)
    if token is None or token.status == "deleted":
        raise HTTPException(status_code=404, detail="Honeytoken not found")

    settings = get_settings()
    deps = (
        await db.execute(select(Deployment).where(Deployment.token_id == token.id))
    ).scalars().all()
    files_wiped = 0
    registry = getattr(request.app.state, "watch_registry", None)
    for dep in deps:
        if dep.target_type == "filesystem":
            if registry is not None:
                registry.unregister(Path(dep.target_path))
            try:
                if secure_delete_artifact(dep.target_path, sandbox_roots=settings.sandbox_root_paths):
                    files_wiped += 1
            except PathConfinementError:
                pass
        dep.status = "deleted"
        dep.deactivated_at = utc_now()

    if token.token_type == "db_decoy":
        await delete_db_decoys(db, token.id)

    token.status = "deleted"
    token.artifact_content = ""
    await append_audit_entry(
        db,
        actor=actor.actor,
        actor_role=actor.role,
        action="honeytoken.delete",
        resource_type="honeytoken",
        resource_id=token.id,
        details={"files_wiped": files_wiped},
    )
    await db.commit()
    return {"deleted": token_id, "files_wiped": files_wiped}


@router.post("/db-decoy/query", response_model=dict)
async def trigger_db_decoy_query(
    payload: DbDecoyQueryIn,
    _actor: ActorContext = Depends(require_roles("analyst", "admin")),
    db: AsyncSession = Depends(get_db),
) -> dict[str, object]:
    rec, ingest_res = await query_db_decoy(
        db,
        payload.record_key,
        identity=payload.identity,
        host_id=payload.host_id,
        synthetic=payload.synthetic,
    )
    if rec is None or ingest_res is None:
        return {"found": False}
    return {"found": True, "record_key": rec.record_key, "ingest": ingest_res.model_dump()}
