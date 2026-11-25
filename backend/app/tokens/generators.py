"""Honeytoken generators (M1 starts with file_decoy; M3 extends all 4 types)."""

from __future__ import annotations

import json
from dataclasses import dataclass
from uuid import uuid4

from app.tokens.safety import assert_token_content_safe


@dataclass
class GeneratedArtifact:
    marker_id: str
    content: str
    metadata: dict


def generate_file_decoy(name: str, category: str = "file_decoy", metadata: dict | None = None) -> GeneratedArtifact:
    """Generate a synthetic non-functional decoy document."""
    marker_id = f"HITD-MKR-{uuid4().hex[:12]}"
    meta = dict(metadata or {})
    meta["marker_id"] = marker_id
    meta["synthetic_only"] = True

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
    assert_token_content_safe(content)
    return GeneratedArtifact(marker_id=marker_id, content=content, metadata=meta)
