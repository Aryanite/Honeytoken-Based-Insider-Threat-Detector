"""Pure-function sliding-window incident correlation."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta

from app.pipeline.detect import NormalizedEvent


@dataclass(frozen=True)
class CorrelationKey:
    identity: str
    host_id: str | None


def build_correlation_key(identity: str, host_id: str | None, group_by_host: bool = False) -> CorrelationKey:
    """Return correlation key; host is optional depending on group_by_host."""
    return CorrelationKey(identity=identity, host_id=host_id if group_by_host else None)


def events_correlate(
    last_seen_utc: datetime,
    current_ts_utc: datetime,
    incident_window_minutes: int = 60,
) -> bool:
    """True when gap between events is within incident_window_minutes."""
    return (current_ts_utc - last_seen_utc) <= timedelta(minutes=incident_window_minutes)


def cluster_events_into_incidents(
    events: list[NormalizedEvent],
    incident_window_minutes: int = 60,
    group_by_host: bool = False,
) -> list[list[NormalizedEvent]]:
    """Pure in-memory incident clustering used by evaluation & unit tests."""
    ordered = sorted(events, key=lambda e: e.ts_utc)
    active_by_key: dict[CorrelationKey, list[NormalizedEvent]] = {}
    clusters: list[list[NormalizedEvent]] = []

    for ev in ordered:
        key = build_correlation_key(ev.identity, ev.host_id, group_by_host=group_by_host)
        existing = active_by_key.get(key)
        if existing is not None and events_correlate(
            existing[-1].ts_utc, ev.ts_utc, incident_window_minutes=incident_window_minutes
        ):
            existing.append(ev)
        else:
            new_cluster = [ev]
            active_by_key[key] = new_cluster
            clusters.append(new_cluster)

    return clusters
