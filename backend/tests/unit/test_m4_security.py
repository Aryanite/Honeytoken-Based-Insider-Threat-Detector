"""Unit tests for password hashing, JWT tampering/expiry, collector HMAC, and pseudonymization."""

from __future__ import annotations

import time

import jwt
import pytest

from app.core.config import get_settings
from app.core.security import (
    create_access_token,
    decode_access_token,
    hash_password,
    pseudonymize_identity,
    sign_collector_payload,
    verify_collector_signature,
    verify_password,
)


def test_argon2_password_hashing() -> None:
    pw = "SuperStrongPass!2026"
    hashed = hash_password(pw)
    assert hashed != pw
    assert verify_password(pw, hashed) is True
    assert verify_password("WrongPass!", hashed) is False


def test_jwt_valid_tampered_and_expired() -> None:
    token = create_access_token("uid-1", "alice", "analyst", expires_minutes=15)
    claims = decode_access_token(token)
    assert claims["sub"] == "uid-1"
    assert claims["role"] == "analyst"

    # Tampered signature fails
    parts = token.split(".")
    tampered = f"{parts[0]}.{parts[1]}.tampered_signature"
    with pytest.raises(jwt.InvalidTokenError):
        decode_access_token(tampered)

    # Expired token fails
    expired = create_access_token("uid-1", "alice", "analyst", expires_minutes=-1)
    with pytest.raises(jwt.ExpiredSignatureError):
        decode_access_token(expired)


def test_collector_hmac_signature_and_replay_window() -> None:
    secret = "collector_secret_abc123"
    ts_now = str(int(time.time()))
    body = b'{"token_id":"t1","event_type":"read"}'
    sig = sign_collector_payload(secret, ts_now, body)

    assert verify_collector_signature(secret, ts_now, body, sig) is True
    assert verify_collector_signature(secret, ts_now, body + b" ", sig) is False
    assert verify_collector_signature(secret, str(int(time.time()) - 999), body, sig) is False


def test_pseudonymize_identity_toggle(monkeypatch) -> None:
    monkeypatch.setenv("HITD_PSEUDONYMIZE", "false")
    get_settings.cache_clear()
    assert pseudonymize_identity("alice") == "alice"

    monkeypatch.setenv("HITD_PSEUDONYMIZE", "true")
    get_settings.cache_clear()
    p1 = pseudonymize_identity("alice")
    p2 = pseudonymize_identity("alice")
    assert p1.startswith("pseudo-")
    assert p1 == p2
    assert p1 != "alice"
    get_settings.cache_clear()
