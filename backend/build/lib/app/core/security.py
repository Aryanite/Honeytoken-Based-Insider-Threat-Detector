"""Password hashing, JWT creation/verification, collector HMAC verification, and pseudonymization."""

from __future__ import annotations

import hashlib
import hmac
import secrets
import time
from datetime import timedelta
from typing import Any

import jwt
from argon2 import PasswordHasher
from argon2.exceptions import VerifyMismatchError

from app.core.config import get_settings
from app.core.time import utc_now

_ph = PasswordHasher()


def hash_password(password: str) -> str:
    return _ph.hash(password)


def verify_password(password: str, password_hash: str) -> bool:
    try:
        return _ph.verify(password_hash, password)
    except VerifyMismatchError:
        return False


def create_access_token(user_id: str, username: str, role: str, expires_minutes: int | None = None) -> str:
    settings = get_settings()
    exp_mins = expires_minutes if expires_minutes is not None else settings.jwt_expire_minutes
    now = utc_now()
    payload: dict[str, Any] = {
        "sub": user_id,
        "username": username,
        "role": role,
        "iat": int(now.timestamp()),
        "exp": int((now + timedelta(minutes=exp_mins)).timestamp()),
    }
    return jwt.encode(payload, settings.jwt_secret, algorithm=settings.jwt_algorithm)


def decode_access_token(token: str) -> dict[str, Any]:
    settings = get_settings()
    return jwt.decode(token, settings.jwt_secret, algorithms=[settings.jwt_algorithm])


def sign_collector_payload(secret_hmac: str, timestamp_str: str, raw_body: bytes) -> str:
    msg = timestamp_str.encode("utf-8") + b"." + raw_body
    return hmac.new(secret_hmac.encode("utf-8"), msg, hashlib.sha256).hexdigest()


def verify_collector_signature(
    secret_hmac: str,
    timestamp_str: str,
    raw_body: bytes,
    provided_signature: str,
    max_skew_seconds: int = 300,
) -> bool:
    try:
        ts_val = int(timestamp_str)
    except (TypeError, ValueError):
        return False
    if abs(int(time.time()) - ts_val) > max_skew_seconds:
        return False
    expected = sign_collector_payload(secret_hmac, timestamp_str, raw_body)
    return hmac.compare_digest(expected, provided_signature.strip().lower())


def pseudonymize_identity(identity: str) -> str:
    settings = get_settings()
    if not settings.pseudonymize:
        return identity
    digest = hmac.new(
        settings.pseudonymize_key.encode("utf-8"),
        identity.encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()[:16]
    return f"pseudo-{digest}"


def generate_collector_secret() -> str:
    return secrets.token_hex(32)
