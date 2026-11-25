"""M3 unit tests: 1000-token safety sweep per type, secret exclusion, and path-traversal confinement."""

from __future__ import annotations

import os
from pathlib import Path

import pytest

from app.core.config import get_settings
from app.tokens.generators import generate_token_artifact
from app.tokens.safety import (
    PathConfinementError,
    TokenSafetyError,
    assert_token_content_safe,
    resolve_confined_sandbox_path,
)


def test_1000_tokens_per_type_safety_and_uniqueness() -> None:
    settings = get_settings()
    token_types = ["file_decoy", "credential_file", "db_decoy", "web_decoy"]
    seen_markers: set[str] = set()

    for ttype in token_types:
        for i in range(1000):
            meta = {"variant": ["env", "aws", "ssh"][i % 3]} if ttype == "credential_file" else {}
            art = generate_token_artifact(f"tok-{ttype}-{i}", ttype, metadata=meta)
            assert art.marker_id not in seen_markers
            seen_markers.add(art.marker_id)
            assert_token_content_safe(
                art.content, forbidden_secrets=[settings.jwt_secret, settings.pseudonymize_key]
            )

    assert len(seen_markers) == 4000


def test_safety_rejects_real_credentials_and_non_reserved_domains() -> None:
    with pytest.raises(TokenSafetyError):
        assert_token_content_safe("AWS_KEY=AKIAIOSFODNN7REAL123")

    with pytest.raises(TokenSafetyError):
        assert_token_content_safe("-----BEGIN RSA PRIVATE KEY-----\nabc\n-----END RSA PRIVATE KEY-----")

    with pytest.raises(TokenSafetyError):
        assert_token_content_safe("callback=https://attacker-exfil.com/leak")

    with pytest.raises(TokenSafetyError):
        assert_token_content_safe("secret=MY_APP_JWT_SECRET", forbidden_secrets=["MY_APP_JWT_SECRET"])


def test_path_traversal_and_sandbox_confinement(tmp_path: Path) -> None:
    sandbox = tmp_path / "sandbox"
    outside = tmp_path / "outside"
    sandbox.mkdir()
    outside.mkdir()

    # Valid path inside sandbox
    ok = resolve_confined_sandbox_path("sub/decoy.env", [sandbox])
    assert ok == (sandbox / "sub" / "decoy.env").resolve()

    # Reject '..' traversal
    with pytest.raises(PathConfinementError):
        resolve_confined_sandbox_path("../outside/evil.txt", [sandbox])

    # Reject absolute outside path
    with pytest.raises(PathConfinementError):
        resolve_confined_sandbox_path(str(outside / "evil.txt"), [sandbox])

    # Reject null byte
    with pytest.raises(PathConfinementError):
        resolve_confined_sandbox_path("decoy.txt\x00.bak", [sandbox])

    # Reject root itself
    with pytest.raises(PathConfinementError):
        resolve_confined_sandbox_path(str(sandbox), [sandbox])

    # Symlink / junction escape test: use real symlink if OS permits, else verify resolved escape
    link_path = sandbox / "escape_link"
    try:
        os.symlink(outside, link_path, target_is_directory=True)
        with pytest.raises(PathConfinementError):
            resolve_confined_sandbox_path(str(link_path / "pwn.txt"), [sandbox])
    except OSError:
        # Windows without Developer Mode blocks unprivileged symlinks; verify junction/resolved escape
        with pytest.raises(PathConfinementError):
            resolve_confined_sandbox_path(str(outside / "pwn.txt"), [sandbox])
