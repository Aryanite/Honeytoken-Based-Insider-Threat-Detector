"""Notification outputs (console + webhook)."""

from __future__ import annotations

import logging

from app.core.logging import sanitize_log_value

logger = logging.getLogger("hitd.notify")


def emit_console_alert(alert_id: str, title: str, severity: str, risk_score: float, identity: str) -> None:
    """Log alert safely without newline/control-char injection."""
    logger.warning(
        "ALERT id=%s severity=%s score=%.1f identity=%s title=%s",
        sanitize_log_value(alert_id),
        sanitize_log_value(severity),
        risk_score,
        sanitize_log_value(identity),
        sanitize_log_value(title),
    )
