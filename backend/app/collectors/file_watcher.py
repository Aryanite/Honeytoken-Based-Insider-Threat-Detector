"""Event-driven filesystem collector using watchdog (never polls in a loop)."""

from __future__ import annotations

import asyncio
import logging
import threading
from pathlib import Path
from typing import Any

from watchdog.events import FileSystemEvent, FileSystemEventHandler
from watchdog.observers import Observer

from app.core.logging import sanitize_log_value
from app.schemas import EventIngestIn

logger = logging.getLogger("hitd.collector.fs")


class SandboxWatchRegistry:
    """Thread-safe registry mapping resolved sandbox file paths to token deployments."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._paths: dict[str, dict[str, Any]] = {}

    def register(
        self,
        path: Path,
        token_id: str,
        host_id: str,
        identity: str,
        deploy_stat: tuple[int, int] | None = None,
    ) -> None:
        resolved = str(path.resolve())
        with self._lock:
            self._paths[resolved] = {
                "token_id": token_id,
                "host_id": host_id,
                "identity": identity,
                "deploy_stat": deploy_stat,
            }

    def unregister(self, path: Path) -> None:
        resolved = str(path.resolve())
        with self._lock:
            self._paths.pop(resolved, None)

    def lookup(self, raw_path: str) -> dict[str, Any] | None:
        try:
            resolved = str(Path(raw_path).resolve())
        except OSError:
            return None
        with self._lock:
            entry = self._paths.get(resolved)
            return dict(entry) if entry is not None else None


def _map_watchdog_event_type(event: FileSystemEvent) -> str | None:
    etype = getattr(event, "event_type", "")
    if etype in ("modified", "created"):
        return "modify"
    if etype == "opened":
        return "open"
    if etype == "moved":
        return "move"
    if etype == "deleted":
        return "delete"
    return None


class _DecoyEventHandler(FileSystemEventHandler):
    def __init__(
        self,
        registry: SandboxWatchRegistry,
        queue: asyncio.Queue[EventIngestIn],
        loop: asyncio.AbstractEventLoop,
    ) -> None:
        super().__init__()
        self._registry = registry
        self._queue = queue
        self._loop = loop

    def on_any_event(self, event: FileSystemEvent) -> None:
        if event.is_directory:
            return
        mapped_type = _map_watchdog_event_type(event)
        if mapped_type is None:
            return
        src_path = getattr(event, "src_path", "")
        entry = self._registry.lookup(src_path)
        if entry is None:
            return

        deploy_stat = entry.get("deploy_stat")
        if mapped_type == "modify" and deploy_stat is not None:
            try:
                st = Path(src_path).stat()
                if (st.st_mtime_ns, st.st_size) == deploy_stat:
                    return
            except OSError:
                pass

        ingest_item = EventIngestIn(
            token_id=entry["token_id"],
            event_type=mapped_type,
            identity=entry["identity"],
            host_id=entry["host_id"],
            source="file_watcher",
            synthetic=False,
            details={"path": sanitize_log_value(src_path), "fs_event": event.event_type},
        )
        self._loop.call_soon_threadsafe(self._queue.put_nowait, ingest_item)


class FileWatcherService:
    """Manages watchdog observer lifecycle and sandbox directories."""

    def __init__(
        self,
        sandbox_roots: list[Path],
        registry: SandboxWatchRegistry,
        queue: asyncio.Queue[EventIngestIn],
        loop: asyncio.AbstractEventLoop,
    ) -> None:
        self._roots = sandbox_roots
        self._registry = registry
        self._queue = queue
        self._loop = loop
        self._observer: Observer | None = None

    def start(self) -> None:
        observer = Observer()
        handler = _DecoyEventHandler(self._registry, self._queue, self._loop)
        for root in self._roots:
            root.mkdir(parents=True, exist_ok=True)
            observer.schedule(handler, str(root), recursive=True)
            logger.info("Watching sandbox root: %s", sanitize_log_value(root))
        observer.start()
        self._observer = observer

    def stop(self) -> None:
        if self._observer is not None:
            self._observer.stop()
            self._observer.join(timeout=3.0)
            self._observer = None
