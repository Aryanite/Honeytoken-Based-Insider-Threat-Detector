"""Honeytoken generators for all 4 MVP token types (synthetic, non-functional only)."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import secrets
from dataclasses import dataclass
from uuid import uuid4

from app.core.config import get_settings
from app.tokens.safety import assert_token_content_safe

_SAFE_ALPHABET = "23456789ABCDEFGHJKLMNPQRSTUVWXYZ"


@dataclass
class GeneratedArtifact:
    marker_id: str
    content: str
    metadata: dict


def _random_safe_suffix(length: int = 8) -> str:
    return "".join(secrets.choice(_SAFE_ALPHABET) for _ in range(length))


def _ephemeral_jwt_decoy(marker_id: str) -> str:
    """Generate a JWT-looking synthetic token signed with an ephemeral discarded key."""
    header = base64.urlsafe_b64encode(b'{"alg":"HS256","typ":"JWT"}').rstrip(b"=").decode("ascii")
    payload_obj = {
        "sub": "synthetic-decoy-user",
        "iss": "auth.decoy.invalid",
        "marker": marker_id,
        "synthetic": True,
    }
    payload = (
        base64.urlsafe_b64encode(json.dumps(payload_obj, separators=(",", ":")).encode("utf-8"))
        .rstrip(b"=")
        .decode("ascii")
    )
    discarded_key = secrets.token_bytes(32)
    sig_raw = hmac.new(discarded_key, f"{header}.{payload}".encode("ascii"), hashlib.sha256).digest()
    sig = base64.urlsafe_b64encode(sig_raw).rstrip(b"=").decode("ascii")
    return f"{header}.{payload}.{sig}"


def _forbidden_app_secrets() -> list[str]:
    settings = get_settings()
    return [settings.jwt_secret, settings.pseudonymize_key]


def generate_file_decoy(
    name: str, category: str = "file_decoy", metadata: dict | None = None
) -> GeneratedArtifact:
    """Generate a synthetic non-functional decoy document."""
    marker_id = f"HITD-FILE-{uuid4().hex[:12]}"
    meta = dict(metadata or {})
    meta.update({"marker_id": marker_id, "synthetic_only": True})

    if category == "financial_file":
        content = (
            f"# CONFIDENTIAL Q4 BUDGET PROJECTION (SYNTHETIC DECOY)\n"
            f"# Document: {name}\n"
            f"# Reference-ID: {marker_id}\n"
            f"Department,Allocated_USD,Notes\n"
            f"R&D_Internal,0.00,SYNTHETIC_NON_FUNCTIONAL_RECORD\n"
            f"Treasury_Reserve,0.00,Contact: finance-decoy@corp.invalid\n"
        )
    else:
        content = (
            f"INTERNAL PLANNING MEMO (SYNTHETIC HONEYTOKEN DECOY)\n"
            f"Title: {name}\n"
            f"Tracking-Ref: {marker_id}\n"
            f"Notice: Synthetic deception artifact for local defensive monitoring only.\n"
            f"Endpoint: http://internal-archive.invalid/ref/{marker_id}\n"
        )
    assert_token_content_safe(content, _forbidden_app_secrets())
    return GeneratedArtifact(marker_id=marker_id, content=content, metadata=meta)


def generate_credential_file(
    name: str, metadata: dict | None = None
) -> GeneratedArtifact:
    """Generate synthetic non-functional credential files (.env, AWS-style, SSH-key-looking)."""
    marker_id = f"HITD-CRED-{uuid4().hex[:12]}"
    meta = dict(metadata or {})
    variant = str(meta.get("variant", "env")).lower()
    meta.update({"marker_id": marker_id, "variant": variant, "synthetic_only": True})

    fake_aws_id = f"AKIAHITDFAKE{_random_safe_suffix(8)}"
    fake_aws_secret = f"HITDFAKE/SYNTHETIC/{_random_safe_suffix(20)}"
    fake_jwt = _ephemeral_jwt_decoy(marker_id)

    if variant == "aws":
        content = (
            f"# SYNTHETIC NON-FUNCTIONAL AWS CREDENTIALS DECOY ({name})\n"
            f"[default]\n"
            f"aws_access_key_id = {fake_aws_id}\n"
            f"aws_secret_access_key = {fake_aws_secret}\n"
            f"region = us-invalid-1\n"
            f"endpoint_url = http://sts.decoy.invalid\n"
        )
    elif variant == "ssh":
        body = base64.b64encode(f"SYNTHETIC-NON-FUNCTIONAL-DECOY-{marker_id}".encode("utf-8")).decode("ascii")
        content = (
            f"-----BEGIN HITD SYNTHETIC SSH DECOY-----\n"
            f"# Name: {name} | Marker: {marker_id} | Non-functional\n"
            f"{body}\n"
            f"-----END HITD SYNTHETIC SSH DECOY-----\n"
        )
    else:
        content = (
            f"# SYNTHETIC NON-FUNCTIONAL ENVIRONMENT CONFIG ({name})\n"
            f"# Tracking-Ref: {marker_id}\n"
            f"APP_ENV=synthetic_decoy\n"
            f"API_GATEWAY_URL=http://api.internal.invalid/v1\n"
            f"AWS_ACCESS_KEY_ID={fake_aws_id}\n"
            f"AWS_SECRET_ACCESS_KEY={fake_aws_secret}\n"
            f"SERVICE_BEARER_TOKEN={fake_jwt}\n"
        )

    assert_token_content_safe(content, _forbidden_app_secrets())
    return GeneratedArtifact(marker_id=marker_id, content=content, metadata=meta)


def generate_db_decoy(name: str, metadata: dict | None = None) -> GeneratedArtifact:
    """Generate a synthetic database decoy record specification."""
    marker_id = f"HITD-DB-{uuid4().hex[:12]}"
    meta = dict(metadata or {})
    record_key = f"decoy_user_{marker_id.lower()}"
    decoy_record = {
        "marker_id": marker_id,
        "record_key": record_key,
        "display_name": f"Decoy Executive ({name})",
        "email": f"{record_key}@payroll.invalid",
        "account_tier": "SYNTHETIC_VIP_DECOY",
        "synthetic_only": True,
    }
    meta.update({"marker_id": marker_id, "record_key": record_key, "synthetic_only": True})
    content = json.dumps(decoy_record, indent=2)
    assert_token_content_safe(content, _forbidden_app_secrets())
    return GeneratedArtifact(marker_id=marker_id, content=content, metadata=meta)


def generate_web_decoy(name: str, metadata: dict | None = None) -> GeneratedArtifact:
    """Generate a synthetic local-only web decoy endpoint configuration."""
    marker_id = f"HITD-WEB-{uuid4().hex[:12]}"
    meta = dict(metadata or {})
    endpoint_path = f"/decoy/{marker_id}"
    payload = {
        "marker_id": marker_id,
        "endpoint_path": endpoint_path,
        "title": name,
        "local_only": True,
        "no_redirects": True,
        "synthetic_only": True,
        "response_banner": f"Synthetic internal admin decoy ({marker_id})",
    }
    meta.update({"marker_id": marker_id, "endpoint_path": endpoint_path, "synthetic_only": True})
    content = json.dumps(payload, indent=2)
    assert_token_content_safe(content, _forbidden_app_secrets())
    return GeneratedArtifact(marker_id=marker_id, content=content, metadata=meta)


def generate_token_artifact(
    name: str,
    token_type: str,
    category: str | None = None,
    metadata: dict | None = None,
) -> GeneratedArtifact:
    """Dispatch generator by token_type."""
    cat = category or token_type
    if token_type == "file_decoy":
        return generate_file_decoy(name, category=cat, metadata=metadata)
    if token_type == "credential_file":
        return generate_credential_file(name, metadata=metadata)
    if token_type == "db_decoy":
        return generate_db_decoy(name, metadata=metadata)
    if token_type == "web_decoy":
        return generate_web_decoy(name, metadata=metadata)
    raise ValueError(f"Unsupported token_type: {token_type}")
