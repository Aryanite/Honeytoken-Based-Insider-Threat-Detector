"""Optional webhook notification sender (best-effort, non-blocking)."""

from __future__ import annotations

import logging

import httpx

from app.core.config import get_settings
from app.core.logging import sanitize_log_value

logger = logging.getLogger("hitd.notify.webhook")


async def send_webhook_alert(payload: dict) -> bool:
    """Send alert JSON to configured HITD_WEBHOOK_URL if set."""
    url = get_settings().webhook_url.strip()
    if not url:
        return False
    try:
        async with httpx.AsyncClient(timeout=3.0) as client:
            resp = await client.post(url, json=payload)
            return 200 <= resp.status_code < 300
    except Exception as exc:
        logger.warning("Webhook delivery failed: %s", sanitize_log_value(exc))
        return False
