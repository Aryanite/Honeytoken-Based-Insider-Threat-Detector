"""Honeytokens API router."""

from __future__ import annotations

import json
from uuid import uuid4

from fastapi import APIRouter, Depends, HTTPException, Request, status
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import get_settings
from app.db.models import Deployment, Honeytoken
from app.db.session import get_db
from app.schemas import DeploymentOut, DeployRequest, HoneytokenCreate, HoneytokenOut
from app.tokens.deployer import deploy_file_artifact
from app.tokens.generators import generate_file_decoy
from app.tokens.safety import PathConfinementError, TokenSafetyError

router = APIRouter(prefix="/honeytokens", tags=["honeytokens"])

_CATEGORY_SENSITIVITY = {
    "credential_file": 5.0,
    "db_decoy": 4.0,
    "financial_file": 3.0,
    "file_decoy": 2.0,
    "web_decoy": 1.5,
}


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


@router.post("", response_model=HoneytokenOut, status_code=status.HTTP_201_CREATED)
async def create_honeytoken(
    payload: HoneytokenCreate,
    db: AsyncSession = Depends(get_db),
) -> HoneytokenOut:
    category = payload.category or payload.token_type
    sensitivity = _CATEGORY_SENSITIVITY.get(category, 2.0)

    try:
        artifact = generate_file_decoy(payload.name, category=category, metadata=payload.metadata)
    except TokenSafetyError as exc:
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
        expires_at=payload.expires_at,
        created_by="system",
    )
    db.add(token)
    await db.commit()
    await db.refresh(token)
    return _to_out(token)


@router.get("", response_model=list[HoneytokenOut])
async def list_honeytokens(db: AsyncSession = Depends(get_db)) -> list[HoneytokenOut]:
    rows = (await db.execute(select(Honeytoken).order_by(Honeytoken.created_at.desc()))).scalars().all()
    return [_to_out(r) for r in rows]


@router.post("/{token_id}/deploy", response_model=DeploymentOut, status_code=status.HTTP_201_CREATED)
async def deploy_honeytoken(
    token_id: str,
    payload: DeployRequest,
    request: Request,
    db: AsyncSession = Depends(get_db),
) -> DeploymentOut:
    token = await db.get(Honeytoken, token_id)
    if token is None:
        raise HTTPException(status_code=404, detail="Honeytoken not found")

    settings = get_settings()
    try:
        dest = deploy_file_artifact(
            payload.target_path,
            token.artifact_content,
            sandbox_roots=settings.sandbox_root_paths,
        )
    except PathConfinementError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    # Register BEFORE activating so initial file creation isn't misattributed if watched,
    # wait: write happens above, so register immediately and keep active.
    # Actually register before or after write? Registering after write prevents creation write from triggering a false alert!
    registry = getattr(request.app.state, "watch_registry", None)
    identity = payload.assigned_identity or "local-fs-collector"
    if registry is not None:
        st = dest.stat()
        registry.register(dest, token.id, payload.host_id, identity, deploy_stat=(st.st_mtime_ns, st.st_size))

    token.status = "active"
    dep = Deployment(
        id=str(uuid4()),
        token_id=token.id,
        target_type="filesystem",
        target_path=str(dest),
        host_id=payload.host_id,
        assigned_identity=identity,
        status="active",
    )
    db.add(dep)
    await db.commit()
    await db.refresh(dep)
    return DeploymentOut.model_validate(dep)
