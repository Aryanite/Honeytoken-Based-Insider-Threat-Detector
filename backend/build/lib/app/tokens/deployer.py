"""Sandboxed deployment and lifecycle helpers."""

from __future__ import annotations

import os
from pathlib import Path

from app.core.config import get_settings
from app.tokens.safety import resolve_confined_sandbox_path


def deploy_file_artifact(target_path: str, content: str, sandbox_roots: list[Path] | None = None) -> Path:
    """Write a token artifact strictly inside a configured sandbox root."""
    roots = sandbox_roots or get_settings().sandbox_root_paths
    dest = resolve_confined_sandbox_path(target_path, roots)
    dest.parent.mkdir(parents=True, exist_ok=True)
    dest.write_text(content, encoding="utf-8")
    return dest


def secure_delete_artifact(target_path: str, sandbox_roots: list[Path] | None = None) -> bool:
    """Overwrite and unlink a deployed file artifact inside sandbox roots."""
    roots = sandbox_roots or get_settings().sandbox_root_paths
    dest = resolve_confined_sandbox_path(target_path, roots)
    if not dest.exists():
        return False
    size = dest.stat().st_size
    if size > 0:
        with dest.open("r+b") as fh:
            fh.write(b"\x00" * size)
            fh.flush()
            os.fsync(fh.fileno())
    dest.unlink()
    return True
