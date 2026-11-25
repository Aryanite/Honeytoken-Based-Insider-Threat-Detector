"""CLI tool to verify HITD audit_log cryptographic hash chain offline."""

from __future__ import annotations

import asyncio
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "backend"))

from app.core.config import get_settings  # noqa: E402
from app.db.session import create_engine_and_sessionmaker  # noqa: E402
from app.services.audit_service import verify_audit_chain  # noqa: E402


async def _main() -> int:
    settings = get_settings()
    engine, maker = create_engine_and_sessionmaker(settings.db_url)
    try:
        async with maker() as session:
            result = await verify_audit_chain(session)
        print(json.dumps(result, indent=2))
        return 0 if result["valid"] else 1
    finally:
        await engine.dispose()


if __name__ == "__main__":
    raise SystemExit(asyncio.run(_main()))
