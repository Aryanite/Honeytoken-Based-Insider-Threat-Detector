"""Authentication, user management, and collector API key rotation router."""

from __future__ import annotations

from typing import Literal
from uuid import uuid4

from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.deps import ActorContext, get_current_user, require_roles
from app.core.security import (
    create_access_token,
    generate_collector_secret,
    hash_password,
    verify_password,
)
from app.core.time import utc_now
from app.db.models import CollectorKey, User
from app.db.session import get_db
from app.services.audit_service import append_audit_entry

router = APIRouter(prefix="/auth", tags=["auth"])

UserRole = Literal["admin", "analyst", "viewer"]


class LoginRequest(BaseModel):
    username: str = Field(..., min_length=1, max_length=64)
    password: str = Field(..., min_length=1, max_length=128)


class TokenResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"
    username: str
    role: str


class UserCreate(BaseModel):
    username: str = Field(..., min_length=2, max_length=64)
    password: str = Field(..., min_length=8, max_length=128)
    role: UserRole = "viewer"


class UserRolePatch(BaseModel):
    role: UserRole | None = None
    is_active: bool | None = None


class UserOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    username: str
    role: str
    is_active: bool


class CollectorKeyCreate(BaseModel):
    name: str = Field(..., min_length=2, max_length=64)


class CollectorKeyOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    name: str
    key_id: str
    is_active: bool


class CollectorKeyCreatedOut(CollectorKeyOut):
    secret_hmac: str


@router.post("/login", response_model=TokenResponse)
async def login(payload: LoginRequest, db: AsyncSession = Depends(get_db)) -> TokenResponse:
    user = (await db.execute(select(User).where(User.username == payload.username))).scalar_one_or_none()
    if user is None or not user.is_active or not verify_password(payload.password, user.password_hash):
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid credentials")

    token = create_access_token(user.id, user.username, user.role)
    await append_audit_entry(
        db,
        actor=user.username,
        actor_role=user.role,
        action="auth.login",
        resource_type="user",
        resource_id=user.id,
    )
    await db.commit()
    return TokenResponse(access_token=token, username=user.username, role=user.role)


@router.get("/me", response_model=dict)
async def me(actor: ActorContext = Depends(get_current_user)) -> dict[str, str | None]:
    return {"username": actor.actor, "role": actor.role, "user_id": actor.user_id}


@router.get("/users", response_model=list[UserOut])
async def list_users(
    _admin: ActorContext = Depends(require_roles("admin")),
    db: AsyncSession = Depends(get_db),
) -> list[UserOut]:
    rows = (await db.execute(select(User).order_by(User.created_at.asc()))).scalars().all()
    return [UserOut.model_validate(r) for r in rows]


@router.post("/users", response_model=UserOut, status_code=status.HTTP_201_CREATED)
async def create_user(
    payload: UserCreate,
    admin: ActorContext = Depends(require_roles("admin")),
    db: AsyncSession = Depends(get_db),
) -> UserOut:
    existing = (await db.execute(select(User).where(User.username == payload.username))).scalar_one_or_none()
    if existing is not None:
        raise HTTPException(status_code=409, detail="Username already exists")

    user = User(
        id=str(uuid4()),
        username=payload.username,
        password_hash=hash_password(payload.password),
        role=payload.role,
        is_active=True,
    )
    db.add(user)
    await db.flush()
    await append_audit_entry(
        db,
        actor=admin.actor,
        actor_role=admin.role,
        action="user.create",
        resource_type="user",
        resource_id=user.id,
        details={"username": user.username, "role": user.role},
    )
    await db.commit()
    await db.refresh(user)
    return UserOut.model_validate(user)


@router.patch("/users/{user_id}", response_model=UserOut)
async def update_user(
    user_id: str,
    payload: UserRolePatch,
    admin: ActorContext = Depends(require_roles("admin")),
    db: AsyncSession = Depends(get_db),
) -> UserOut:
    user = await db.get(User, user_id)
    if user is None:
        raise HTTPException(status_code=404, detail="User not found")
    if payload.role is not None:
        user.role = payload.role
    if payload.is_active is not None:
        user.is_active = payload.is_active

    await append_audit_entry(
        db,
        actor=admin.actor,
        actor_role=admin.role,
        action="user.update",
        resource_type="user",
        resource_id=user.id,
        details={"role": user.role, "is_active": user.is_active},
    )
    await db.commit()
    await db.refresh(user)
    return UserOut.model_validate(user)


@router.get("/collector-keys", response_model=list[CollectorKeyOut])
async def list_collector_keys(
    _admin: ActorContext = Depends(require_roles("admin")),
    db: AsyncSession = Depends(get_db),
) -> list[CollectorKeyOut]:
    rows = (await db.execute(select(CollectorKey).order_by(CollectorKey.created_at.desc()))).scalars().all()
    return [CollectorKeyOut.model_validate(r) for r in rows]


@router.post("/collector-keys", response_model=CollectorKeyCreatedOut, status_code=status.HTTP_201_CREATED)
async def create_collector_key(
    payload: CollectorKeyCreate,
    admin: ActorContext = Depends(require_roles("admin")),
    db: AsyncSession = Depends(get_db),
) -> CollectorKeyCreatedOut:
    secret = generate_collector_secret()
    ck = CollectorKey(
        id=str(uuid4()),
        name=payload.name,
        key_id=f"ck_{uuid4().hex[:16]}",
        secret_hmac=secret,
        is_active=True,
    )
    db.add(ck)
    await db.flush()
    await append_audit_entry(
        db,
        actor=admin.actor,
        actor_role=admin.role,
        action="collector_key.create",
        resource_type="collector_key",
        resource_id=ck.id,
        details={"name": ck.name, "key_id": ck.key_id},
    )
    await db.commit()
    return CollectorKeyCreatedOut(
        id=ck.id, name=ck.name, key_id=ck.key_id, is_active=ck.is_active, secret_hmac=secret
    )


@router.post("/collector-keys/{key_row_id}/rotate", response_model=CollectorKeyCreatedOut)
async def rotate_collector_key(
    key_row_id: str,
    admin: ActorContext = Depends(require_roles("admin")),
    db: AsyncSession = Depends(get_db),
) -> CollectorKeyCreatedOut:
    ck = await db.get(CollectorKey, key_row_id)
    if ck is None:
        raise HTTPException(status_code=404, detail="Collector key not found")
    new_secret = generate_collector_secret()
    ck.secret_hmac = new_secret
    ck.rotated_at = utc_now()
    await append_audit_entry(
        db,
        actor=admin.actor,
        actor_role=admin.role,
        action="collector_key.rotate",
        resource_type="collector_key",
        resource_id=ck.id,
        details={"key_id": ck.key_id},
    )
    await db.commit()
    return CollectorKeyCreatedOut(
        id=ck.id, name=ck.name, key_id=ck.key_id, is_active=ck.is_active, secret_hmac=new_secret
    )
