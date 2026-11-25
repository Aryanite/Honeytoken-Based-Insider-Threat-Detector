"""Pure-function bounded, explainable context-aware risk scoring."""

from __future__ import annotations

import math
from dataclasses import dataclass
from typing import Any

from app.pipeline.detect import NormalizedEvent, RuleMatch, is_off_hours, is_unusual_host


@dataclass(frozen=True)
class ScoreResult:
    raw_score: float
    normalized_score: float
    band: str
    confidence: str
    explanation: list[dict[str, Any]]
    alternative_explanations: list[str]


def _band_for_score(score: float, bands: list[dict[str, Any]]) -> str:
    for b in bands:
        if float(b["min_score"]) <= score <= float(b["max_score"]):
            return str(b["name"])
    if score >= 80.0:
        return "Critical"
    return "Info"


def _compute_confidence(
    events: list[NormalizedEvent],
    distinct_rule_ids: set[str],
    all_suppressed: bool,
) -> str:
    """Coarse heuristic confidence label (not a calibrated probability)."""
    if all_suppressed:
        return "low"
    distinct_tokens = len({e.token_id for e in events})
    distinct_sources = len({e.source for e in events})
    has_seq = "R4_suspicious_sequence" in distinct_rule_ids
    has_enum = "R6_enumeration" in distinct_rule_ids

    if (distinct_tokens >= 3 and (has_seq or distinct_sources >= 2)) or has_seq:
        return "high"
    if distinct_tokens >= 2 or len(events) >= 3 or has_enum:
        return "medium"
    return "low"


def _build_alternatives(
    events: list[NormalizedEvent],
    distinct_rule_ids: set[str],
    all_suppressed: bool,
) -> list[str]:
    alternatives: list[str] = []
    if all_suppressed:
        reasons = sorted({e.suppression_reason or "allowlisted" for e in events})
        alternatives.append(f"Activity matches suppression policy ({', '.join(reasons)}).")
    if len({e.token_id for e in events}) == 1 and len(events) == 1:
        alternatives.append("Single touch on a single token: could represent accidental browsing or indexing.")
    if len({e.token_id for e in events}) == 1 and len(events) > 1:
        alternatives.append(
            "Repeated touches on one token: could reflect file-sync client, editor autosave, or backup retry."
        )
    if "R5_off_hours_or_unusual_host" in distinct_rule_ids:
        alternatives.append(
            "Off-hours/unusual-host activity: could result from overtime work, travel, or VPN reassignment."
        )
    if not alternatives:
        alternatives.append(
            "Honeytoken interaction is evidence, not proof; verify user intent and host process context."
        )
    return alternatives


def compute_incident_score(
    events: list[NormalizedEvent],
    rule_hits: list[RuleMatch],
    scoring_cfg: dict[str, Any],
    rules_cfg: dict[str, Any],
    default_cfg: dict[str, Any],
    has_prior_incident: bool = False,
) -> ScoreResult:
    """Compute bounded 0-100 risk score with per-factor explanation."""
    sc = scoring_cfg.get("scoring", {})
    k_val = float(sc.get("K", 25.0))
    max_mult = float(sc.get("max_context_multiplier", 2.0))
    repeat_step = float(sc.get("repeat_step", 0.25))
    repeat_cap = int(sc.get("repeat_cap_count", 4))

    token_weights = sc.get("token_weights", {})
    ctx_mults = sc.get("context_multipliers", {})
    rule_bonuses = sc.get("rule_bonuses", {})
    bands = sc.get("bands", [])
    working_cfg = default_cfg.get("working_hours", {})
    r5_cfg = rules_cfg.get("rules", {}).get("R5_off_hours_or_unusual_host", {})

    seen_per_token: dict[str, int] = {}
    explanation: list[dict[str, Any]] = []
    event_raw_sum = 0.0

    ordered = sorted(events, key=lambda e: e.ts_utc)
    for ev in ordered:
        w = float(token_weights.get(ev.token_category, 2.0))
        prior_count = seen_per_token.get(ev.token_id, 0)
        seen_per_token[ev.token_id] = prior_count + 1
        f_repeat = 1.0 + repeat_step * min(prior_count, repeat_cap)

        mult = 1.0
        ctx_notes: list[str] = []
        if is_off_hours(ev.ts_utc, working_cfg):
            mult *= float(ctx_mults.get("off_hours", 1.3))
            ctx_notes.append("off_hours")
        if is_unusual_host(ev.identity, ev.host_id, r5_cfg):
            mult *= float(ctx_mults.get("unusual_host", 1.3))
            ctx_notes.append("unusual_host")
        if has_prior_incident:
            mult *= float(ctx_mults.get("prior_incident", 1.2))
            ctx_notes.append("prior_incident")
        if ev.suppressed:
            mult *= float(ctx_mults.get("suppressed", 0.2))
            ctx_notes.append("suppressed")

        mult = min(mult, max_mult)
        contrib = w * mult * f_repeat
        event_raw_sum += contrib
        explanation.append(
            {
                "factor": f"event:{ev.token_category}",
                "value": f"w={w:.2f}, m_ctx={mult:.2f} ({','.join(ctx_notes) or 'normal'}), f_repeat={f_repeat:.2f}",
                "contribution": round(contrib, 4),
            }
        )

    all_suppressed = bool(ordered) and all(e.suppressed for e in ordered)
    supp_factor = float(ctx_mults.get("suppressed", 0.2)) if all_suppressed else 1.0

    distinct_rules = sorted({m.rule_id for m in rule_hits})
    bonus_sum = 0.0
    for rid in distinct_rules:
        if rid == "R1_direct_touch":
            continue
        b = float(rule_bonuses.get(rid, 0.0)) * supp_factor
        if b > 0.0:
            bonus_sum += b
            explanation.append(
                {
                    "factor": f"rule_bonus:{rid}",
                    "value": "distinct_hit" + (" (suppressed_weighted)" if all_suppressed else ""),
                    "contribution": round(b, 4),
                }
            )

    raw_score = event_raw_sum + bonus_sum
    normalized = 100.0 * (1.0 - math.exp(-raw_score / max(k_val, 1e-6)))
    normalized = max(0.0, min(100.0, round(normalized, 2)))
    band = _band_for_score(normalized, bands)
    confidence = _compute_confidence(ordered, set(distinct_rules), all_suppressed)
    alternatives = _build_alternatives(ordered, set(distinct_rules), all_suppressed)

    return ScoreResult(
        raw_score=round(raw_score, 4),
        normalized_score=normalized,
        band=band,
        confidence=confidence,
        explanation=explanation,
        alternative_explanations=alternatives,
    )
