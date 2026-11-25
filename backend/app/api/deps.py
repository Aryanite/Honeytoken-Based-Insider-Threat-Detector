"""FastAPI authentication and RBAC dependencies."""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass

import jwt
from fastapi import Depends, HTTPException, Query, Request, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.security import decode_access_token, verify_collector_signature
from app.db.models import CollectorKey, User
from app.db.session import get_db

_bearer = HTTPBearer(auto_error=False)


@dataclass(frozen=True)
class ActorContext:
    actor: str
    role: str
    user_id: str | None = None
    is_collector: bool = False


async def get_current_user(
    credentials: HTTPAuthorizationCredentials | None = Depends(_bearer),
    token: str | None = Query(default=None, include_in_schema=False),
    db: AsyncSession = Depends(get_db),
) -> ActorContext:
    raw_token = credentials.credentials if credentials else token
    if not raw_token:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Authentication required")

    try:
        payload = decode_access_token(raw_token)
    except jwt.ExpiredSignatureError as exc:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Token expired") from exc
    except jwt.InvalidTokenError as exc:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid token") from exc

    user_id = payload.get("sub")
    user = await db.get(User, user_id) if user_id else None
    if user is None or not user.is_active:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="User inactive or not found")

    return ActorContext(actor=user.username, role=user.role, user_id=user.id)


def require_roles(*allowed_roles: str) -> Callable:
    async def _guard(actor: ActorContext = Depends(get_current_user)) -> ActorContext:
        if actor.role not in allowed_roles:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Role '{actor.role}' lacks required permission ({', '.join(allowed_roles)})",
            )
        return actor

    return _guard


async def require_ingest_auth(
    request: Request,
    credentials: HTTPAuthorizationCredentials | None = Depends(_bearer),
    db: AsyncSession = Depends(get_db),
) -> ActorContext:
    """Allow either analyst/admin JWT OR HMAC-signed collector API key."""
    if credentials is not None:
        actor = await get_current_user(credentials=credentials, token=None, db=db)
        if actor.role not in ("analyst", "admin"):
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Insufficient role for ingestion")
        return actor

    key_id = request.headers.get("x-collector-key")
    ts_str = request.headers.get("x-collector-timestamp")
    sig = request.headers.get("x-collector-signature")
    if not key_id or not ts_str or not sig:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="JWT or collector HMAC auth required")

    key_row = (
        await db.execute(
            select(CollectorKey).where(CollectorKey.key_id == key_id, CollectorKey.is_active.is_(True))
        )
    ).scalar_one_or_none()
    if key_row is None:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid collector key")

    raw_body = await request.body()
    if not verify_collector_signature(key_row.secret_hmac, ts_str, raw_body, sig):
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid collector HMAC signature")

    return ActorContext(actor=f"collector:{key_row.name}", role="collector", is_collector=True)
