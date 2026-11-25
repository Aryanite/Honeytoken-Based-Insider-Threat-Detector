"""Structured logging with newline/control-character sanitization."""

from __future__ import annotations

import logging
import re

_CTRL_RE = re.compile(r"[\r\n\x00-\x1f\x7f]")


def sanitize_log_value(value: object, max_len: int = 256) -> str:
    """Strip control chars and newlines to prevent log injection."""
    text = "" if value is None else str(value)
    cleaned = _CTRL_RE.sub(" ", text)
    if len(cleaned) > max_len:
        return cleaned[: max_len - 3] + "..."
    return cleaned


def configure_logging(level: int = logging.INFO) -> None:
    logging.basicConfig(
        level=level,
        format="%(asctime)s %(levelname)s %(name)s %(message)s",
    )
