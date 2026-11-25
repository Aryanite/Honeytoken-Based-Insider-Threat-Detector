"""Pure-function detection rule engine (R1..R6) and suppression evaluation."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Any

from app.core.time import ensure_utc


@dataclass(frozen=True)
class NormalizedEvent:
    event_id: str
    ts_utc: datetime
    token_id: str
    token_category: str
    token_status: str
    event_type: str
    identity: str
    host_id: str | None
    source: str
    synthetic: bool
    suppressed: bool = False
    suppression_reason: str | None = None


@dataclass(frozen=True)
class RuleMatch:
    rule_id: str
    rule_name: str
    severity: str
    details: dict[str, Any]


@dataclass(frozen=True)
class SuppressionResult:
    suppressed: bool
    reason: str | None


def _parse_utc(value: str | datetime) -> datetime:
    if isinstance(value, datetime):
        return ensure_utc(value)  # type: ignore[return-value]
    dt = datetime.fromisoformat(value.replace("Z", "+00:00"))
    return ensure_utc(dt)  # type: ignore[return-value]


def evaluate_suppression(
    identity: str,
    host_id: str | None,
    ts_utc: datetime,
    rules_cfg: dict[str, Any],
) -> SuppressionResult:
    """Label authorized/allowlisted activity without dropping events."""
    supp = rules_cfg.get("suppression", {})
    allow_ids = set(supp.get("allowlisted_identities", []))
    allow_hosts = set(supp.get("allowlisted_hosts", []))

    if identity in allow_ids:
        return SuppressionResult(True, f"allowlisted_identity:{identity}")
    if host_id and host_id in allow_hosts:
        return SuppressionResult(True, f"allowlisted_host:{host_id}")

    ts = ensure_utc(ts_utc)
    for win in supp.get("authorized_windows", []) or []:
        try:
            start = _parse_utc(win["start_utc"])
            end = _parse_utc(win["end_utc"])
        except (KeyError, ValueError, TypeError):
            continue
        if not (start <= ts <= end):
            continue
        win_ids = win.get("identities")
        win_hosts = win.get("hosts")
        id_ok = (not win_ids) or (identity in win_ids)
        host_ok = (not win_hosts) or (host_id in win_hosts)
        if id_ok and host_ok:
            return SuppressionResult(True, f"authorized_window:{win.get('name', 'unnamed')}")

    return SuppressionResult(False, None)


def is_off_hours(ts_utc: datetime, working_cfg: dict[str, Any]) -> bool:
    """Return True if ts_utc falls outside configured working hours/days."""
    ts = ensure_utc(ts_utc)
    if ts is None:
        raise ValueError("ts_utc must not be None")
    workdays = set(working_cfg.get("workdays", [0, 1, 2, 3, 4]))
    start_hour = int(working_cfg.get("start_hour", 8))
    end_hour = int(working_cfg.get("end_hour", 18))
    if ts.weekday() not in workdays:
        return True
    return not (start_hour <= ts.hour < end_hour)


def is_unusual_host(identity: str, host_id: str | None, r5_cfg: dict[str, Any]) -> bool:
    """Return True if host_id is present and not in identity's known-host list."""
    if not host_id:
        return False
    known_map = r5_cfg.get("known_hosts_by_identity", {}) or {}
    if identity not in known_map:
        return False
    known_hosts = known_map.get(identity) or []
    return host_id not in known_hosts


def evaluate_r1(event: NormalizedEvent, rules_cfg: dict[str, Any] | None = None) -> RuleMatch | None:
    """R1: Direct touch of an active honeytoken emits a low-severity base hit."""
    cfg = (rules_cfg or {}).get("rules", {}).get("R1_direct_touch", {})
    if cfg.get("enabled", True) is False:
        return None
    if event.token_status != "active":
        return None
    return RuleMatch(
        rule_id="R1_direct_touch",
        rule_name=cfg.get("name", "Direct Touch of Active Token"),
        severity=cfg.get("severity", "low"),
        details={
            "token_id": event.token_id,
            "category": event.token_category,
            "event_type": event.event_type,
        },
    )


def evaluate_r2(
    event: NormalizedEvent,
    history: list[NormalizedEvent],
    rules_cfg: dict[str, Any],
) -> RuleMatch | None:
    """R2: Repeated touch of the same token by the same identity within window_minutes."""
    cfg = rules_cfg.get("rules", {}).get("R2_repeated_touch", {})
    if not cfg.get("enabled", True) or event.token_status != "active":
        return None

    min_count = int(cfg.get("min_count", 3))
    window = timedelta(minutes=int(cfg.get("window_minutes", 10)))
    cutoff = event.ts_utc - window

    count = sum(
        1
        for e in history
        if e.token_id == event.token_id
        and e.identity == event.identity
        and cutoff <= e.ts_utc <= event.ts_utc
    )
    if count >= min_count:
        return RuleMatch(
            rule_id="R2_repeated_touch",
            rule_name=cfg.get("name", "Repeated Touch of Same Token"),
            severity=cfg.get("severity", "medium"),
            details={"token_id": event.token_id, "count": count, "window_minutes": int(cfg.get("window_minutes", 10))},
        )
    return None


def evaluate_r3(
    event: NormalizedEvent,
    history: list[NormalizedEvent],
    rules_cfg: dict[str, Any],
) -> RuleMatch | None:
    """R3: Multi-token touch by the same identity within window_minutes."""
    cfg = rules_cfg.get("rules", {}).get("R3_multi_token", {})
    if not cfg.get("enabled", True) or event.token_status != "active":
        return None

    min_distinct = int(cfg.get("min_distinct_tokens", 2))
    window = timedelta(minutes=int(cfg.get("window_minutes", 30)))
    cutoff = event.ts_utc - window

    distinct_tokens = {
        e.token_id
        for e in history
        if e.identity == event.identity and cutoff <= e.ts_utc <= event.ts_utc
    }
    if len(distinct_tokens) >= min_distinct:
        return RuleMatch(
            rule_id="R3_multi_token",
            rule_name=cfg.get("name", "Multi-Token Touch by Same Identity"),
            severity=cfg.get("severity", "high"),
            details={"distinct_tokens": len(distinct_tokens), "window_minutes": int(cfg.get("window_minutes", 30))},
        )
    return None


def _is_subsequence(cats: list[str], pattern: list[str]) -> bool:
    idx = 0
    for cat in cats:
        if cat == pattern[idx]:
            idx += 1
            if idx == len(pattern):
                return True
    return False


def evaluate_r4(
    event: NormalizedEvent,
    history: list[NormalizedEvent],
    rules_cfg: dict[str, Any],
) -> RuleMatch | None:
    """R4: Suspicious ordered sequence of token categories within window_minutes."""
    cfg = rules_cfg.get("rules", {}).get("R4_suspicious_sequence", {})
    if not cfg.get("enabled", True) or event.token_status != "active":
        return None

    sequences = cfg.get("sequences", []) or []
    window = timedelta(minutes=int(cfg.get("window_minutes", 60)))
    cutoff = event.ts_utc - window

    relevant = sorted(
        (e for e in history if e.identity == event.identity and cutoff <= e.ts_utc <= event.ts_utc),
        key=lambda e: e.ts_utc,
    )
    cats = [e.token_category for e in relevant]

    for seq in sequences:
        if not seq or event.token_category != seq[-1]:
            continue
        if _is_subsequence(cats, seq):
            return RuleMatch(
                rule_id="R4_suspicious_sequence",
                rule_name=cfg.get("name", "Suspicious Multi-Stage Sequence"),
                severity=cfg.get("severity", "critical"),
                details={"matched_sequence": seq},
            )
    return None


def evaluate_r5(
    event: NormalizedEvent,
    rules_cfg: dict[str, Any],
    default_cfg: dict[str, Any],
) -> RuleMatch | None:
    """R5: Off-hours or unusual-host context."""
    cfg = rules_cfg.get("rules", {}).get("R5_off_hours_or_unusual_host", {})
    if not cfg.get("enabled", True) or event.token_status != "active":
        return None

    off_hours_flag = bool(cfg.get("check_off_hours", True)) and is_off_hours(
        event.ts_utc, default_cfg.get("working_hours", {})
    )
    unusual_host_flag = bool(cfg.get("check_unusual_host", True)) and is_unusual_host(
        event.identity, event.host_id, cfg
    )

    if off_hours_flag or unusual_host_flag:
        return RuleMatch(
            rule_id="R5_off_hours_or_unusual_host",
            rule_name=cfg.get("name", "Off-Hours or Unusual Host Context"),
            severity=cfg.get("severity", "medium"),
            details={"off_hours": off_hours_flag, "unusual_host": unusual_host_flag},
        )
    return None


def evaluate_r6(
    event: NormalizedEvent,
    history: list[NormalizedEvent],
    rules_cfg: dict[str, Any],
) -> RuleMatch | None:
    """R6: Enumeration (>= N distinct tokens in a short burst window)."""
    cfg = rules_cfg.get("rules", {}).get("R6_enumeration", {})
    if not cfg.get("enabled", True) or event.token_status != "active":
        return None

    min_distinct = int(cfg.get("min_distinct_tokens", 5))
    window = timedelta(seconds=int(cfg.get("window_seconds", 60)))
    cutoff = event.ts_utc - window

    distinct_tokens = {
        e.token_id
        for e in history
        if e.identity == event.identity and cutoff <= e.ts_utc <= event.ts_utc
    }
    if len(distinct_tokens) >= min_distinct:
        return RuleMatch(
            rule_id="R6_enumeration",
            rule_name=cfg.get("name", "Rapid Token Enumeration"),
            severity=cfg.get("severity", "high"),
            details={
                "distinct_tokens": len(distinct_tokens),
                "window_seconds": int(cfg.get("window_seconds", 60)),
            },
        )
    return None


def evaluate_all_rules(
    event: NormalizedEvent,
    history_including_current: list[NormalizedEvent],
    rules_cfg: dict[str, Any],
    default_cfg: dict[str, Any],
    enabled_rules: set[str] | None = None,
) -> list[RuleMatch]:
    """Evaluate configured detection rules cleanly as pure functions."""
    candidates: list[RuleMatch | None] = []
    allow = enabled_rules

    if allow is None or "R1_direct_touch" in allow:
        candidates.append(evaluate_r1(event, rules_cfg))
    if allow is None or "R2_repeated_touch" in allow:
        candidates.append(evaluate_r2(event, history_including_current, rules_cfg))
    if allow is None or "R3_multi_token" in allow:
        candidates.append(evaluate_r3(event, history_including_current, rules_cfg))
    if allow is None or "R4_suspicious_sequence" in allow:
        candidates.append(evaluate_r4(event, history_including_current, rules_cfg))
    if allow is None or "R5_off_hours_or_unusual_host" in allow:
        candidates.append(evaluate_r5(event, rules_cfg, default_cfg))
    if allow is None or "R6_enumeration" in allow:
        candidates.append(evaluate_r6(event, history_including_current, rules_cfg))

    return [m for m in candidates if m is not None]
