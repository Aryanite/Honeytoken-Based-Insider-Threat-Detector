"""Reproducible HITD evaluation suite: easy + hard families, tuning/held-out split, 7 baselines, stats.

Usage:
  python experiments/run_all.py --family all --tune --heldout
  python experiments/run_all.py --seeds 10   # quick compatibility run on easy family
"""

from __future__ import annotations

import argparse
import asyncio
import copy
import csv
import json
import logging
import os
import platform
import shutil
import sys
import tempfile
import time
import tracemalloc
from collections import defaultdict
from pathlib import Path
from typing import Any

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
import psutil
import yaml

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "backend"))
sys.path.insert(0, str(ROOT / "experiments"))

from app.core.config import load_yaml_config  # noqa: E402
from app.db.models import Honeytoken  # noqa: E402
from app.db.session import Base, _configure_sqlite_pragmas  # noqa: E402
from app.pipeline.correlate import cluster_events_into_incidents  # noqa: E402
from app.pipeline.detect import (  # noqa: E402
    NormalizedEvent,
    RuleMatch,
    evaluate_all_rules,
    evaluate_suppression,
)
from app.pipeline.score import compute_incident_score  # noqa: E402
from app.schemas import EventIngestIn  # noqa: E402
from app.services.ingest_service import ingest_event  # noqa: E402
from generator import GroundTruthIncident, compute_dataset_hash, generate_seed_dataset  # noqa: E402
from metrics import (  # noqa: E402
    apply_holm_correction,
    bootstrap_ci_95,
    compute_confusion,
    compute_pr_curve_and_auc,
    compute_roc_auc,
    paired_comparison,
)

ALL_BASELINES = (
    "B0",
    "B1",
    "B1b",
    "B2",
    "B3-no-suppression",
    "B3-no-context",
    "B3",
)


def _build_configs(
    runtime_overrides: dict[str, Any],
    *,
    k_value: float = 25.0,
    alert_threshold: float = 25.0,
    incident_window_minutes: int = 60,
    b1b_distinct_n: int = 2,
) -> tuple[dict, dict, dict]:
    default_cfg = copy.deepcopy(load_yaml_config("default.yaml"))
    rules_cfg = copy.deepcopy(load_yaml_config("detection_rules.yaml"))
    scoring_cfg = copy.deepcopy(load_yaml_config("scoring.yaml"))

    default_cfg["correlation"]["alert_threshold_score"] = float(alert_threshold)
    default_cfg["correlation"]["incident_window_minutes"] = int(incident_window_minutes)
    default_cfg["b1b_distinct_n"] = int(b1b_distinct_n)
    scoring_cfg["scoring"]["K"] = float(k_value)

    rules_cfg["rules"]["R5_off_hours_or_unusual_host"]["known_hosts_by_identity"] = copy.deepcopy(
        runtime_overrides["known_hosts_by_identity"]
    )
    rules_cfg["suppression"]["authorized_windows"] = copy.deepcopy(
        runtime_overrides["authorized_windows"]
    )
    return default_cfg, rules_cfg, scoring_cfg


def _evaluate_incident_for_baseline(
    inc: GroundTruthIncident,
    baseline: str,
    default_cfg: dict[str, Any],
    rules_cfg: dict[str, Any],
    scoring_cfg: dict[str, Any],
) -> dict[str, Any]:
    threshold = float(default_cfg.get("correlation", {}).get("alert_threshold_score", 25.0))
    window_min = int(default_cfg.get("correlation", {}).get("incident_window_minutes", 60))
    b1b_n = int(default_cfg.get("b1b_distinct_n", 2))
    events = sorted(inc.events, key=lambda e: e.ts_utc)

    if baseline == "B0":
        return {
            "score": 100.0 if events else 0.0,
            "pred": 1 if events else 0,
            "event_preds": [1 for _ in events],
            "alerts_emitted": len(events),
            "ttd_events": 1 if events else 0,
        }

    if baseline == "B1":
        neutral_default = copy.deepcopy(default_cfg)
        neutral_default["working_hours"] = {"workdays": [0, 1, 2, 3, 4, 5, 6], "start_hour": 0, "end_hour": 24}
        neutral_rules = copy.deepcopy(rules_cfg)
        neutral_rules["rules"]["R5_off_hours_or_unusual_host"]["known_hosts_by_identity"] = {}

        by_tok: dict[str, list[tuple[int, NormalizedEvent]]] = defaultdict(list)
        for idx, ev in enumerate(events):
            by_tok[ev.token_id].append((idx, ev))

        max_score = 0.0
        alerts_emitted = 0
        ttd = 0
        ev_preds = [0] * len(events)
        for tok_items in by_tok.values():
            hist: list[NormalizedEvent] = []
            hits: list[RuleMatch] = []
            tok_alerted = False
            for pos, (orig_idx, ev) in enumerate(tok_items, start=1):
                hist.append(ev)
                hits.extend(
                    evaluate_all_rules(
                        ev, hist, neutral_rules, neutral_default,
                        enabled_rules={"R1_direct_touch", "R2_repeated_touch"},
                    )
                )
                sc = compute_incident_score(hist, hits, scoring_cfg, neutral_rules, neutral_default)
                max_score = max(max_score, sc.normalized_score)
                if sc.normalized_score >= threshold:
                    ev_preds[orig_idx] = 1
                    if not tok_alerted:
                        tok_alerted = True
                        alerts_emitted += 1
                        if ttd == 0:
                            ttd = pos
        return {
            "score": max_score,
            "pred": 1 if max_score >= threshold else 0,
            "event_preds": ev_preds,
            "alerts_emitted": alerts_emitted,
            "ttd_events": ttd,
        }

    if baseline == "B1b":
        # Simple count/threshold baseline: alert when >= N distinct tokens touched by identity within window
        clusters = cluster_events_into_incidents(events, incident_window_minutes=window_min, group_by_host=False)
        max_distinct = 0
        alerted = False
        alerts_emitted = 0
        ttd = 0
        ev_preds = [0] * len(events)
        ev_to_idx = {id(ev): idx for idx, ev in enumerate(events)}
        seq_pos = 0
        for cluster in clusters:
            seen_toks: set[str] = set()
            cluster_alerted = False
            for ev in cluster:
                seq_pos += 1
                seen_toks.add(ev.token_id)
                max_distinct = max(max_distinct, len(seen_toks))
                if len(seen_toks) >= b1b_n:
                    alerted = True
                    ev_preds[ev_to_idx[id(ev)]] = 1
                    if not cluster_alerted:
                        cluster_alerted = True
                        alerts_emitted += 1
                        if ttd == 0:
                            ttd = seq_pos
        return {
            "score": float(max_distinct),
            "pred": 1 if alerted else 0,
            "event_preds": ev_preds,
            "alerts_emitted": alerts_emitted,
            "ttd_events": ttd,
        }

    use_suppression = baseline in ("B3", "B3-no-context")
    use_context = baseline in ("B3", "B3-no-suppression")

    eff_default = copy.deepcopy(default_cfg)
    eff_rules = copy.deepcopy(rules_cfg)
    if not use_context:
        eff_default["working_hours"] = {"workdays": [0, 1, 2, 3, 4, 5, 6], "start_hour": 0, "end_hour": 24}
        eff_rules["rules"]["R5_off_hours_or_unusual_host"]["known_hosts_by_identity"] = {}
        enabled_rules = {
            "R1_direct_touch",
            "R2_repeated_touch",
            "R3_multi_token",
            "R4_suspicious_sequence",
            "R6_enumeration",
        }
    else:
        enabled_rules = None

    labelled_events: list[NormalizedEvent] = []
    for ev in events:
        if use_suppression:
            supp = evaluate_suppression(ev.identity, ev.host_id, ev.ts_utc, eff_rules)
            sup_flag, sup_reason = supp.suppressed, supp.reason
        else:
            sup_flag, sup_reason = False, None
        labelled_events.append(
            NormalizedEvent(
                event_id=ev.event_id,
                ts_utc=ev.ts_utc,
                token_id=ev.token_id,
                token_category=ev.token_category,
                token_status=ev.token_status,
                event_type=ev.event_type,
                identity=ev.identity,
                host_id=ev.host_id,
                source=ev.source,
                synthetic=ev.synthetic,
                suppressed=sup_flag,
                suppression_reason=sup_reason,
            )
        )

    clusters = cluster_events_into_incidents(labelled_events, incident_window_minutes=window_min, group_by_host=False)
    max_score = 0.0
    alerted_tokens: set[str] = set()
    ttd = 0
    ev_preds = [0] * len(labelled_events)
    ev_to_idx = {id(ev): idx for idx, ev in enumerate(labelled_events)}
    ev_pos = 0
    for cluster in clusters:
        hist: list[NormalizedEvent] = []
        hits: list[RuleMatch] = []
        for ev in cluster:
            ev_pos += 1
            hist.append(ev)
            hits.extend(evaluate_all_rules(ev, hist, eff_rules, eff_default, enabled_rules=enabled_rules))
            sc = compute_incident_score(hist, hits, scoring_cfg, eff_rules, eff_default)
            max_score = max(max_score, sc.normalized_score)
            if sc.normalized_score >= threshold:
                alerted_tokens.add(ev.token_id)
                ev_preds[ev_to_idx[id(ev)]] = 1
                if ttd == 0:
                    ttd = ev_pos

    return {
        "score": max_score,
        "pred": 1 if max_score >= threshold else 0,
        "event_preds": ev_preds,
        "alerts_emitted": len(alerted_tokens),
        "ttd_events": ttd,
    }


def evaluate_seed(
    seed: int,
    *,
    family: str,
    label_noise: float,
    params: dict[str, Any],
    baselines: tuple[str, ...] = ALL_BASELINES,
) -> dict[str, Any]:
    incidents, overrides = generate_seed_dataset(seed, family=family, label_noise=label_noise)
    default_cfg, rules_cfg, scoring_cfg = _build_configs(
        overrides,
        k_value=float(params["K"]),
        alert_threshold=float(params["alert_threshold_score"]),
        incident_window_minutes=int(params["incident_window_minutes"]),
        b1b_distinct_n=int(params["b1b_distinct_n"]),
    )

    total_events = sum(len(inc.events) for inc in incidents)
    ds_hash = compute_dataset_hash(incidents)
    out: dict[str, Any] = {
        "seed": seed,
        "family": family,
        "label_noise": label_noise,
        "total_incidents": len(incidents),
        "total_events": total_events,
        "dataset_hash": ds_hash,
        "baselines": {},
    }

    for b in baselines:
        y_true_inc: list[int] = []
        y_pred_inc: list[int] = []
        y_score_inc: list[float] = []
        y_true_ev: list[int] = []
        y_pred_ev: list[int] = []
        alerts_total = 0
        false_alerts = 0
        ttd_vals: list[int] = []
        scen_correct: dict[str, list[int]] = defaultdict(list)

        for inc in incidents:
            res = _evaluate_incident_for_baseline(inc, b, default_cfg, rules_cfg, scoring_cfg)
            y_true_inc.append(inc.label)
            y_pred_inc.append(res["pred"])
            y_score_inc.append(res["score"])
            y_true_ev.extend([inc.label] * len(inc.events))
            y_pred_ev.extend(res["event_preds"])
            alerts_total += res["alerts_emitted"]
            if inc.label == 0:
                false_alerts += res["alerts_emitted"]
            if inc.label == 1 and res["ttd_events"] > 0:
                ttd_vals.append(res["ttd_events"])
            scen_correct[inc.scenario].append(1 if res["pred"] == inc.label else 0)

        cm_inc = compute_confusion(y_true_inc, y_pred_inc)
        cm_ev = compute_confusion(y_true_ev, y_pred_ev)
        _, _, pr_auc = compute_pr_curve_and_auc(y_true_inc, y_score_inc)
        roc_auc = compute_roc_auc(y_true_inc, y_score_inc)
        alerts_per_1k = (alerts_total / total_events) * 1000.0 if total_events > 0 else 0.0
        dedupe_ratio = (total_events / alerts_total) if alerts_total > 0 else float(total_events)

        out["baselines"][b] = {
            "incident": {
                "tp": cm_inc.tp,
                "fp": cm_inc.fp,
                "tn": cm_inc.tn,
                "fn": cm_inc.fn,
                "precision": cm_inc.precision,
                "recall": cm_inc.recall,
                "f1": cm_inc.f1,
                "specificity": cm_inc.specificity,
                "balanced_accuracy": cm_inc.balanced_accuracy,
                "pr_auc": pr_auc,
                "roc_auc": roc_auc,
            },
            "event": {
                "tp": cm_ev.tp,
                "fp": cm_ev.fp,
                "tn": cm_ev.tn,
                "fn": cm_ev.fn,
                "precision": cm_ev.precision,
                "recall": cm_ev.recall,
                "f1": cm_ev.f1,
                "balanced_accuracy": cm_ev.balanced_accuracy,
            },
            "alerts_total": alerts_total,
            "alerts_per_1k_events": alerts_per_1k,
            "dedupe_ratio": dedupe_ratio,
            "false_alerts": false_alerts,
            "mean_ttd_events": float(np.mean(ttd_vals)) if ttd_vals else 0.0,
            "scenario_accuracy": {s: float(np.mean(vals)) for s, vals in sorted(scen_correct.items())},
            "y_true": y_true_inc,
            "y_scores": y_score_inc,
        }
    return out


def run_tuning(tuning_seeds: list[int], tuning_dir: Path) -> dict[str, Any]:
    """Grid search on tuning seeds 1..10 ONLY and freeze optimal parameters."""
    tuning_dir.mkdir(parents=True, exist_ok=True)
    grid_rows: list[dict[str, Any]] = []
    best_score = -1.0
    best_params: dict[str, Any] = {}

    for thresh in (15.0, 20.0, 25.0, 30.0, 35.0):
        for k_val in (18.75, 25.0, 31.25):
            for win_min in (45, 60, 90):
                params = {
                    "alert_threshold_score": thresh,
                    "K": k_val,
                    "incident_window_minutes": win_min,
                    "b1b_distinct_n": 2,
                }
                f1s = []
                bal_accs = []
                fas = []
                for s in tuning_seeds:
                    res = evaluate_seed(s, family="all", label_noise=0.0, params=params, baselines=("B3",))["baselines"]["B3"]
                    f1s.append(res["incident"]["f1"])
                    bal_accs.append(res["incident"]["balanced_accuracy"])
                    fas.append(res["false_alerts"])
                mean_f1 = float(np.mean(f1s))
                mean_bal = float(np.mean(bal_accs))
                mean_fa = float(np.mean(fas))
                grid_rows.append(
                    {
                        "alert_threshold_score": thresh,
                        "K": k_val,
                        "incident_window_minutes": win_min,
                        "mean_f1": round(mean_f1, 4),
                        "mean_balanced_accuracy": round(mean_bal, 4),
                        "mean_false_alerts": round(mean_fa, 2),
                    }
                )
                # Break ties by higher balanced accuracy, then lower false alerts, then nominal K=25, thresh=25, win=60
                score_tuple = (round(mean_f1, 6), round(mean_bal, 6), -mean_fa)
                best_tuple = (
                    round(best_params.get("mean_f1", -1.0), 6),
                    round(best_params.get("mean_bal", -1.0), 6),
                    -best_params.get("mean_fa", 1e9),
                )
                if score_tuple > best_tuple:
                    best_score = mean_f1
                    best_params = {
                        "alert_threshold_score": thresh,
                        "K": k_val,
                        "incident_window_minutes": win_min,
                        "mean_f1": mean_f1,
                        "mean_bal": mean_bal,
                        "mean_fa": mean_fa,
                    }

    # Separately tune B1b count threshold N on the same tuning seeds 1..10
    b1b_rows: list[dict[str, Any]] = []
    best_b1b_n = 2
    best_b1b_f1 = -1.0
    for n_toks in (1, 2, 3, 4, 5):
        params = {
            "alert_threshold_score": best_params["alert_threshold_score"],
            "K": best_params["K"],
            "incident_window_minutes": best_params["incident_window_minutes"],
            "b1b_distinct_n": n_toks,
        }
        f1s = [
            evaluate_seed(s, family="all", label_noise=0.0, params=params, baselines=("B1b",))["baselines"]["B1b"]["incident"]["f1"]
            for s in tuning_seeds
        ]
        m_f1 = float(np.mean(f1s))
        b1b_rows.append({"b1b_distinct_n": n_toks, "mean_f1": round(m_f1, 4)})
        if m_f1 > best_b1b_f1:
            best_b1b_f1 = m_f1
            best_b1b_n = n_toks

    frozen = {
        "tuning_seeds": tuning_seeds,
        "heldout_seeds": list(range(101, 131)),
        "alert_threshold_score": best_params["alert_threshold_score"],
        "K": best_params["K"],
        "incident_window_minutes": best_params["incident_window_minutes"],
        "b1b_distinct_n": best_b1b_n,
        "tuning_b3_mean_f1": round(best_score, 4),
        "tuning_b1b_mean_f1": round(best_b1b_f1, 4),
    }

    save_csv(tuning_dir / "tuning_grid.csv", grid_rows)
    save_csv(tuning_dir / "tuning_b1b.csv", b1b_rows)
    (tuning_dir / "tuning_summary.json").write_text(json.dumps(frozen, indent=2), encoding="utf-8")

    frozen_path = ROOT / "configs" / "frozen_params.yaml"
    frozen_path.write_text(yaml.safe_dump(frozen, sort_keys=False), encoding="utf-8")
    return frozen


def load_frozen_params() -> dict[str, Any]:
    path = ROOT / "configs" / "frozen_params.yaml"
    if path.exists():
        with path.open("r", encoding="utf-8") as fh:
            data = yaml.safe_load(fh)
        if isinstance(data, dict):
            return data
    return {
        "alert_threshold_score": 25.0,
        "K": 25.0,
        "incident_window_minutes": 60,
        "b1b_distinct_n": 2,
    }


def save_csv(path: Path, rows: list[dict[str, Any]]) -> None:
    if not rows:
        return
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8", newline="") as fh:
        writer = csv.DictWriter(fh, fieldnames=list(rows[0].keys()))
        writer.writeheader()
        writer.writerows(rows)


def aggregate_family_results(
    seed_outputs: list[dict[str, Any]],
    family_name: str,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]], list[dict[str, Any]]]:
    inc_rows: list[dict[str, Any]] = []
    ev_rows: list[dict[str, Any]] = []

    for b in ALL_BASELINES:
        def _stats(vals: list[float]) -> tuple[float, float, float, float]:
            m = float(np.mean(vals))
            sd = float(np.std(vals, ddof=1)) if len(vals) > 1 else 0.0
            lo, hi = bootstrap_ci_95(vals)
            return round(m, 4), round(sd, 4), round(lo, 4), round(hi, 4)

        row_i: dict[str, Any] = {"family": family_name, "baseline": b}
        for mk in ("precision", "recall", "f1", "specificity", "balanced_accuracy", "pr_auc", "roc_auc"):
            m, sd, lo, hi = _stats([so["baselines"][b]["incident"][mk] for so in seed_outputs])
            row_i[f"{mk}_mean"] = m
            row_i[f"{mk}_std"] = sd
            row_i[f"{mk}_ci95_low"] = lo
            row_i[f"{mk}_ci95_high"] = hi
        for opk in ("alerts_per_1k_events", "dedupe_ratio", "false_alerts", "mean_ttd_events"):
            m, sd, lo, hi = _stats([so["baselines"][b][opk] for so in seed_outputs])
            row_i[f"{opk}_mean"] = m
            row_i[f"{opk}_std"] = sd
            row_i[f"{opk}_ci95_low"] = lo
            row_i[f"{opk}_ci95_high"] = hi
        inc_rows.append(row_i)

        row_e: dict[str, Any] = {"family": family_name, "baseline": b}
        for mk in ("precision", "recall", "f1", "balanced_accuracy"):
            m, sd, lo, hi = _stats([so["baselines"][b]["event"][mk] for so in seed_outputs])
            row_e[f"{mk}_mean"] = m
            row_e[f"{mk}_std"] = sd
            row_e[f"{mk}_ci95_low"] = lo
            row_e[f"{mk}_ci95_high"] = hi
        ev_rows.append(row_e)

    # Paired comparisons: B3 vs every comparator, Holm-corrected within each metric
    stat_rows: list[dict[str, Any]] = []
    comparators = [b for b in ALL_BASELINES if b != "B3"]
    for mk, higher_better in (
        ("f1", True),
        ("precision", True),
        ("balanced_accuracy", True),
        ("false_alerts", False),
    ):
        metric_group: list[dict[str, Any]] = []
        for comp in comparators:
            if mk == "false_alerts":
                a = [float(so["baselines"]["B3"]["false_alerts"]) for so in seed_outputs]
                bvals = [float(so["baselines"][comp]["false_alerts"]) for so in seed_outputs]
            else:
                a = [float(so["baselines"]["B3"]["incident"][mk]) for so in seed_outputs]
                bvals = [float(so["baselines"][comp]["incident"][mk]) for so in seed_outputs]
            pc = paired_comparison(a, bvals, higher_is_better=higher_better)
            metric_group.append(
                {
                    "family": family_name,
                    "metric": mk,
                    "comparator": comp,
                    "b3_mean": round(float(np.mean(a)), 4),
                    "comp_mean": round(float(np.mean(bvals)), 4),
                    **pc,
                }
            )
        apply_holm_correction(metric_group, p_col="p_value")
        stat_rows.extend(metric_group)

    return inc_rows, ev_rows, stat_rows


def _sqlite_sync_benchmark(batch_sizes: tuple[int, ...], commit_every: int = 200) -> list[dict[str, Any]]:
    """Measure end-to-end SQLite WAL persisted ingestion + exact DB size at 1k..100k events (sync ORM)."""
    from sqlalchemy import create_engine, event as sa_event, text
    from sqlalchemy.orm import sessionmaker

    from app.services.ingest_service import ingest_event_sync

    logging.disable(logging.CRITICAL)
    proc = psutil.Process(os.getpid())
    rows: list[dict[str, Any]] = []

    try:
        for n_events in batch_sizes:
            tmp = tempfile.mkdtemp(prefix=f"hitd_sqlite_sync_{n_events}_")
            try:
                db_path = Path(tmp) / "bench.db"
                eng = create_engine(f"sqlite:///{db_path.as_posix()}", echo=False)
                sa_event.listen(eng, "connect", _configure_sqlite_pragmas)
                Base.metadata.create_all(eng)
                maker = sessionmaker(eng, expire_on_commit=False)

                with maker() as sess:
                    sess.add(
                        Honeytoken(
                            id="bench-tok-1",
                            name="Bench Doc",
                            token_type="file_decoy",
                            category="file_decoy",
                            status="active",
                            sensitivity=2.0,
                            marker_id="HITD-BENCH-001",
                            artifact_content="synthetic",
                            metadata_json="{}",
                        )
                    )
                    sess.commit()

                latencies_ms: list[float] = []
                cfgs = (
                    load_yaml_config("default.yaml"),
                    load_yaml_config("detection_rules.yaml"),
                    load_yaml_config("scoring.yaml"),
                )
                t_start = time.perf_counter()
                with maker() as sess:
                    for i in range(n_events):
                        t0 = time.perf_counter()
                        do_commit = ((i + 1) % commit_every == 0) or (i + 1 == n_events)
                        ingest_event_sync(
                            sess,
                            EventIngestIn(
                                token_id="bench-tok-1",
                                event_type="read",
                                identity=f"bench-u-{i // 4}",
                                host_id="ws-bench-01",
                                source="simulator",
                                synthetic=True,
                            ),
                            commit=do_commit,
                            notify=False,
                            configs=cfgs,
                        )
                        latencies_ms.append((time.perf_counter() - t0) * 1000.0)
                with eng.connect() as conn:
                    conn.execute(text("PRAGMA wal_checkpoint(TRUNCATE);"))
                elapsed = time.perf_counter() - t_start
                eng.dispose()

                arr = np.asarray(latencies_ms, dtype=float)
                rss_mb = proc.memory_info().rss / (1024 * 1024)
                db_bytes = db_path.stat().st_size
                rows.append(
                    {
                        "mode": f"sqlite_wal_sync_batch_{commit_every}",
                        "num_events": n_events,
                        "elapsed_sec": round(elapsed, 3),
                        "throughput_eps": round(n_events / max(elapsed, 1e-9), 2),
                        "p50_ms": round(float(np.percentile(arr, 50)), 4),
                        "p95_ms": round(float(np.percentile(arr, 95)), 4),
                        "p99_ms": round(float(np.percentile(arr, 99)), 4),
                        "rss_mb": round(rss_mb, 2),
                        "db_size_bytes": db_bytes,
                        "db_size_mb": round(db_bytes / (1024 * 1024), 2),
                    }
                )
                print(
                    f"[perf] sqlite_wal_sync n={n_events}: {elapsed:.2f}s ({n_events / max(elapsed, 1e-9):.1f} eps), db={db_bytes / 1048576:.2f} MB",
                    file=sys.stderr,
                    flush=True,
                )
            finally:
                shutil.rmtree(tmp, ignore_errors=True)
    finally:
        logging.disable(logging.NOTSET)
    return rows


async def _sqlite_ingest_benchmark(batch_sizes: tuple[int, ...] = (1000,), commit_every: int = 200) -> list[dict[str, Any]]:
    """Measure async FastAPI/aiosqlite SQLite WAL ingestion path (documents async thread-hop overhead)."""
    from sqlalchemy import event as sa_event, text
    from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

    logging.disable(logging.CRITICAL)
    proc = psutil.Process(os.getpid())
    rows: list[dict[str, Any]] = []

    try:
        for n_events in batch_sizes:
            tmp = tempfile.mkdtemp(prefix=f"hitd_sqlite_async_{n_events}_")
            try:
                db_path = Path(tmp) / "bench.db"
                eng = create_async_engine(f"sqlite+aiosqlite:///{db_path.as_posix()}", echo=False)
                sa_event.listen(eng.sync_engine, "connect", _configure_sqlite_pragmas)
                async with eng.begin() as conn:
                    await conn.run_sync(Base.metadata.create_all)
                maker = async_sessionmaker(eng, class_=AsyncSession, expire_on_commit=False)

                async with maker() as sess:
                    sess.add(
                        Honeytoken(
                            id="bench-tok-1",
                            name="Bench Doc",
                            token_type="file_decoy",
                            category="file_decoy",
                            status="active",
                            sensitivity=2.0,
                            marker_id="HITD-BENCH-001",
                            artifact_content="synthetic",
                            metadata_json="{}",
                        )
                    )
                    await sess.commit()

                latencies_ms: list[float] = []
                t_start = time.perf_counter()
                async with maker() as sess:
                    for i in range(n_events):
                        t0 = time.perf_counter()
                        do_commit = ((i + 1) % commit_every == 0) or (i + 1 == n_events)
                        await ingest_event(
                            sess,
                            EventIngestIn(
                                token_id="bench-tok-1",
                                event_type="read",
                                identity=f"bench-u-{i // 4}",
                                host_id="ws-bench-01",
                                source="simulator",
                                synthetic=True,
                            ),
                            commit=do_commit,
                        )
                        if do_commit:
                            sess.expunge_all()
                        latencies_ms.append((time.perf_counter() - t0) * 1000.0)
                async with eng.connect() as conn:
                    await conn.execute(text("PRAGMA wal_checkpoint(TRUNCATE);"))
                elapsed = time.perf_counter() - t_start
                await eng.dispose()

                arr = np.asarray(latencies_ms, dtype=float)
                rss_mb = proc.memory_info().rss / (1024 * 1024)
                db_bytes = db_path.stat().st_size
                rows.append(
                    {
                        "mode": f"sqlite_wal_async_api_batch_{commit_every}",
                        "num_events": n_events,
                        "elapsed_sec": round(elapsed, 3),
                        "throughput_eps": round(n_events / max(elapsed, 1e-9), 2),
                        "p50_ms": round(float(np.percentile(arr, 50)), 4),
                        "p95_ms": round(float(np.percentile(arr, 95)), 4),
                        "p99_ms": round(float(np.percentile(arr, 99)), 4),
                        "rss_mb": round(rss_mb, 2),
                        "db_size_bytes": db_bytes,
                        "db_size_mb": round(db_bytes / (1024 * 1024), 2),
                    }
                )
            finally:
                shutil.rmtree(tmp, ignore_errors=True)
    finally:
        logging.disable(logging.NOTSET)
    return rows


def run_in_memory_pipeline_benchmark(batch_sizes: tuple[int, ...] = (1000, 10000, 50000, 100000)) -> list[dict[str, Any]]:
    """Measure pure in-memory pipeline (explicitly labelled) across 1k..100k events with RSS."""
    incidents, overrides = generate_seed_dataset(101, family="all")
    default_cfg, rules_cfg, scoring_cfg = _build_configs(overrides)
    base_events = [ev for inc in incidents for ev in inc.events]
    proc = psutil.Process(os.getpid())
    rows: list[dict[str, Any]] = []

    for target_n in batch_sizes:
        stream = [base_events[i % len(base_events)] for i in range(target_n)]
        latencies_ms: list[float] = []
        hist_by_id: dict[str, list[NormalizedEvent]] = defaultdict(list)

        tracemalloc.start()
        t_start = time.perf_counter()
        for ev in stream:
            t0 = time.perf_counter()
            supp = evaluate_suppression(ev.identity, ev.host_id, ev.ts_utc, rules_cfg)
            nev = NormalizedEvent(
                event_id=ev.event_id,
                ts_utc=ev.ts_utc,
                token_id=ev.token_id,
                token_category=ev.token_category,
                token_status=ev.token_status,
                event_type=ev.event_type,
                identity=ev.identity,
                host_id=ev.host_id,
                source=ev.source,
                synthetic=ev.synthetic,
                suppressed=supp.suppressed,
                suppression_reason=supp.reason,
            )
            h = hist_by_id[nev.identity]
            h.append(nev)
            if len(h) > 12:
                del h[:-12]
            hits = evaluate_all_rules(nev, h, rules_cfg, default_cfg)
            _ = compute_incident_score(h, hits, scoring_cfg, rules_cfg, default_cfg)
            latencies_ms.append((time.perf_counter() - t0) * 1000.0)
        elapsed = time.perf_counter() - t_start
        _, peak_tm = tracemalloc.get_traced_memory()
        tracemalloc.stop()

        arr = np.asarray(latencies_ms, dtype=float)
        rows.append(
            {
                "mode": "pure_in_memory_pipeline",
                "num_events": target_n,
                "elapsed_sec": round(elapsed, 4),
                "throughput_eps": round(target_n / max(elapsed, 1e-9), 2),
                "p50_ms": round(float(np.percentile(arr, 50)), 4),
                "p95_ms": round(float(np.percentile(arr, 95)), 4),
                "p99_ms": round(float(np.percentile(arr, 99)), 4),
                "rss_mb": round(proc.memory_info().rss / (1024 * 1024), 2),
                "tracemalloc_peak_mb": round(peak_tm / (1024 * 1024), 3),
            }
        )
    return rows


def generate_figures(
    inc_rows: list[dict[str, Any]],
    heldout_all_outputs: list[dict[str, Any]],
    noise_rows: list[dict[str, Any]],
    perf_sqlite_rows: list[dict[str, Any]],
    perf_mem_rows: list[dict[str, Any]],
    figures_dir: Path,
) -> None:
    figures_dir.mkdir(parents=True, exist_ok=True)
    plt.rcParams.update({"font.size": 9.5, "figure.dpi": 150})

    # 1. Easy vs Hard vs Combined F1 & Balanced Accuracy across all 7 baselines
    fig, ax = plt.subplots(figsize=(9.5, 4.4))
    x = np.arange(len(ALL_BASELINES))
    w = 0.25
    for idx, (fam, label, color) in enumerate(
        [("easy", "Easy (S1-S7)", "#0284c7"), ("hard", "Hard (H1-H7)", "#ea580c"), ("all", "Combined", "#16a34a")]
    ):
        means = [next(r["f1_mean"] for r in inc_rows if r["family"] == fam and r["baseline"] == b) for b in ALL_BASELINES]
        stds = [next(r["f1_std"] for r in inc_rows if r["family"] == fam and r["baseline"] == b) for b in ALL_BASELINES]
        ax.bar(x + (idx - 1) * w, means, w, yerr=stds, capsize=3, label=label, color=color, alpha=0.9)
    ax.set_xticks(x)
    ax.set_xticklabels(["B0", "B1", "B1b", "B2", "B3-noSupp", "B3-noCtx", "B3 (Full)"])
    ax.set_ylim(0, 1.18)
    ax.set_ylabel("F1 Score (Mean ± SD)")
    ax.set_title("Held-Out F1 Score Across Easy, Hard, and Combined Families (30 Seeds)")
    ax.legend(loc="upper center", ncol=3, frameon=True)
    ax.grid(axis="y", linestyle="--", alpha=0.35)
    fig.tight_layout()
    fig.savefig(figures_dir / "ablation_comparison.png", dpi=300)
    plt.close(fig)

    # 2. Pooled PR Curves on combined held-out seeds
    fig, ax = plt.subplots(figsize=(6.8, 4.3))
    pr_styles = [
        ("B1", "#f59e0b", "--"),
        ("B1b", "#8b5cf6", "-."),
        ("B2", "#0284c7", ":"),
        ("B3-no-suppression", "#ef4444", "--"),
        ("B3", "#16a34a", "-"),
    ]
    for b, col, ls in pr_styles:
        y_all: list[int] = []
        s_all: list[float] = []
        for so in heldout_all_outputs:
            y_all.extend(so["baselines"][b]["y_true"])
            s_all.extend(so["baselines"][b]["y_scores"])
        recs, precs, auc_v = compute_pr_curve_and_auc(y_all, s_all)
        ax.plot(recs, precs, label=f"{b} (PR-AUC={auc_v:.3f})", color=col, linestyle=ls, linewidth=1.8)
    ax.set_xlabel("Recall")
    ax.set_ylabel("Precision")
    ax.set_title("Held-Out Pooled Precision-Recall Curves (Combined Easy + Hard, 30 Seeds)")
    ax.set_xlim(0, 1.02)
    ax.set_ylim(0, 1.05)
    ax.grid(True, linestyle="--", alpha=0.35)
    ax.legend(loc="lower left", fontsize=8.5, frameon=True)
    fig.tight_layout()
    fig.savefig(figures_dir / "pr_curves.png", dpi=300)
    plt.close(fig)

    # 3. Alert volume & False Alerts (Combined held-out)
    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(9.5, 4.0))
    a1k = [next(r["alerts_per_1k_events_mean"] for r in inc_rows if r["family"] == "all" and r["baseline"] == b) for b in ALL_BASELINES]
    fa = [next(r["false_alerts_mean"] for r in inc_rows if r["family"] == "all" and r["baseline"] == b) for b in ALL_BASELINES]
    short_labels = ["B0", "B1", "B1b", "B2", "noSup", "noCtx", "B3"]
    ax1.bar(short_labels, a1k, color="#0284c7")
    ax1.set_title("Alerts per 1,000 Events (Combined)")
    ax1.set_ylabel("Alerts / 1k")
    ax1.grid(axis="y", linestyle="--", alpha=0.35)
    ax2.bar(short_labels, fa, color="#ef4444")
    ax2.set_title("False Alerts per Run (Combined)")
    ax2.set_ylabel("False Alerts")
    ax2.grid(axis="y", linestyle="--", alpha=0.35)
    fig.tight_layout()
    fig.savefig(figures_dir / "alert_volume_comparison.png", dpi=300)
    plt.close(fig)

    # 4. End-to-End SQLite vs Pure In-Memory Throughput & Latency
    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(9.2, 4.0))
    lbls = [f"{r['num_events'] // 1000}k" for r in perf_sqlite_rows]
    ax1.plot(lbls, [r["throughput_eps"] for r in perf_mem_rows], marker="o", label="Pure In-Memory", color="#0284c7")
    ax1.plot(lbls, [r["throughput_eps"] for r in perf_sqlite_rows], marker="s", label="SQLite WAL Persisted", color="#16a34a")
    ax1.set_yscale("log")
    ax1.set_title("Throughput: Pure vs SQLite WAL")
    ax1.set_xlabel("Batch Size")
    ax1.set_ylabel("Events / sec (log scale)")
    ax1.legend()
    ax1.grid(True, linestyle="--", alpha=0.35)

    ax2.plot(lbls, [r["p50_ms"] for r in perf_sqlite_rows], marker="o", label="SQLite p50 (ms)", color="#0284c7")
    ax2.plot(lbls, [r["p95_ms"] for r in perf_sqlite_rows], marker="^", label="SQLite p95 (ms)", color="#f59e0b")
    ax2.plot(lbls, [r["p99_ms"] for r in perf_sqlite_rows], marker="d", label="SQLite p99 (ms)", color="#ef4444")
    ax2.set_title("End-to-End SQLite WAL Latency")
    ax2.set_xlabel("Batch Size")
    ax2.set_ylabel("Latency (ms)")
    ax2.legend()
    ax2.grid(True, linestyle="--", alpha=0.35)
    fig.tight_layout()
    fig.savefig(figures_dir / "latency_throughput.png", dpi=300)
    plt.close(fig)

    # 5. Label noise robustness curve (Hard vs Combined F1 at 0%, 5%, 10% label noise)
    fig, ax = plt.subplots(figsize=(6.8, 4.0))
    for b, col in [("B1b", "#8b5cf6"), ("B2", "#0284c7"), ("B3-no-suppression", "#f59e0b"), ("B3", "#16a34a")]:
        sub = [r for r in noise_rows if r["family"] == "hard" and r["baseline"] == b]
        sub.sort(key=lambda r: r["label_noise"])
        ax.plot([r["label_noise"] * 100 for r in sub], [r["f1_mean"] for r in sub], marker="o", label=b, color=col, linewidth=2.0)
    ax.set_xlabel("Flipped Label Noise (%)")
    ax.set_ylabel("Hard-Family F1 Score")
    ax.set_title("Robustness Under Label Noise (Hard Family, 30 Held-Out Seeds)")
    ax.set_ylim(0.3, 1.0)
    ax.grid(True, linestyle="--", alpha=0.35)
    ax.legend(loc="lower left", frameon=True)
    fig.tight_layout()
    fig.savefig(figures_dir / "label_noise_robustness.png", dpi=300)
    plt.close(fig)

    # 6. Per-scenario accuracy on Easy + Hard for B1b, B2, B3
    scens = sorted(heldout_all_outputs[0]["baselines"]["B3"]["scenario_accuracy"].keys())
    fig, ax = plt.subplots(figsize=(11.0, 4.2))
    x = np.arange(len(scens))
    w = 0.25
    for idx, (b, col) in enumerate([("B1b", "#8b5cf6"), ("B2", "#0284c7"), ("B3", "#16a34a")]):
        vals = [float(np.mean([so["baselines"][b]["scenario_accuracy"][s] for so in heldout_all_outputs])) for s in scens]
        ax.bar(x + (idx - 1) * w, vals, w, label=b, color=col)
    ax.set_xticks(x)
    ax.set_xticklabels(scens)
    ax.set_ylim(0, 1.18)
    ax.set_ylabel("Scenario Accuracy")
    ax.set_title("Per-Scenario Accuracy on Held-Out Seeds 101-130 (Easy S1-S7 & Hard H1-H7)")
    ax.legend(loc="upper center", ncol=3, frameon=True)
    ax.grid(axis="y", linestyle="--", alpha=0.35)
    fig.tight_layout()
    fig.savefig(figures_dir / "scenario_coverage.png", dpi=300)
    plt.close(fig)


def main() -> None:
    parser = argparse.ArgumentParser(description="HITD reproducible evaluation suite.")
    parser.add_argument("--family", choices=["easy", "hard", "all"], default="all")
    parser.add_argument("--tune", action="store_true", help="Run grid tuning on seeds 1..10 and freeze params.")
    parser.add_argument("--heldout", action="store_true", help="Run frozen evaluation on seeds 101..130.")
    parser.add_argument("--seeds", type=int, default=0, help="Legacy shorthand: run N quick seeds.")
    parser.add_argument("--skip-perf", action="store_true", help="Skip 1k..100k performance benchmarks.")
    args = parser.parse_args()

    results_dir = ROOT / "results"
    logs_dir = results_dir / "logs"
    tables_dir = results_dir / "tables"
    figures_dir = results_dir / "figures"
    logs_dir.mkdir(parents=True, exist_ok=True)
    tables_dir.mkdir(parents=True, exist_ok=True)
    figures_dir.mkdir(parents=True, exist_ok=True)

    if args.seeds > 0 and not args.tune and not args.heldout:
        args.heldout = True

    if args.tune:
        frozen = run_tuning(list(range(1, 11)), logs_dir / "tuning")
    else:
        frozen = load_frozen_params()

    if not args.heldout:
        print(json.dumps({"frozen_params": frozen}, indent=2))
        return

    heldout_seeds = list(range(101, 131)) if args.seeds == 0 else list(range(101, 101 + args.seeds))
    families_to_run = ["easy", "hard", "all"] if args.family == "all" else [args.family]

    all_inc_rows: list[dict[str, Any]] = []
    all_ev_rows: list[dict[str, Any]] = []
    all_stat_rows: list[dict[str, Any]] = []
    seed_hash_rows: list[dict[str, Any]] = []
    heldout_combined_outputs: list[dict[str, Any]] = []
    scen_table_rows: list[dict[str, Any]] = []

    for fam in families_to_run:
        fam_outputs: list[dict[str, Any]] = []
        for s in heldout_seeds:
            so = evaluate_seed(s, family=fam, label_noise=0.0, params=frozen)
            fam_outputs.append(so)
            seed_hash_rows.append(
                {
                    "family": fam,
                    "seed": s,
                    "total_incidents": so["total_incidents"],
                    "total_events": so["total_events"],
                    "dataset_hash": so["dataset_hash"],
                }
            )
            compact = copy.deepcopy(so)
            for b in ALL_BASELINES:
                compact["baselines"][b].pop("y_true", None)
                compact["baselines"][b].pop("y_scores", None)
            (logs_dir / f"heldout_{fam}_seed_{s}.json").write_text(json.dumps(compact, indent=2), encoding="utf-8")

        if fam == "all":
            heldout_combined_outputs = fam_outputs
            scens = sorted(fam_outputs[0]["baselines"]["B3"]["scenario_accuracy"].keys())
            for scen in scens:
                srow: dict[str, Any] = {"scenario": scen}
                for b in ALL_BASELINES:
                    vals = [o["baselines"][b]["scenario_accuracy"][scen] for o in fam_outputs]
                    srow[f"{b}_mean"] = round(float(np.mean(vals)), 4)
                    srow[f"{b}_std"] = round(float(np.std(vals, ddof=1)), 4) if len(vals) > 1 else 0.0
                scen_table_rows.append(srow)

        inc_r, ev_r, st_r = aggregate_family_results(fam_outputs, fam)
        all_inc_rows.extend(inc_r)
        all_ev_rows.extend(ev_r)
        all_stat_rows.extend(st_r)

    # Label noise sweep on hard & combined (0%, 5%, 10%)
    noise_rows: list[dict[str, Any]] = []
    for nl in (0.0, 0.05, 0.10):
        for fam in ("hard", "all"):
            outs = [evaluate_seed(s, family=fam, label_noise=nl, params=frozen) for s in heldout_seeds]
            for b in ALL_BASELINES:
                f1s = [o["baselines"][b]["incident"]["f1"] for o in outs]
                bals = [o["baselines"][b]["incident"]["balanced_accuracy"] for o in outs]
                noise_rows.append(
                    {
                        "family": fam,
                        "label_noise": nl,
                        "baseline": b,
                        "f1_mean": round(float(np.mean(f1s)), 4),
                        "f1_std": round(float(np.std(f1s, ddof=1)), 4) if len(f1s) > 1 else 0.0,
                        "balanced_accuracy_mean": round(float(np.mean(bals)), 4),
                    }
                )

    save_csv(tables_dir / "heldout_incident_metrics.csv", all_inc_rows)
    save_csv(tables_dir / "heldout_event_metrics.csv", all_ev_rows)
    save_csv(tables_dir / "heldout_statistical_tests.csv", all_stat_rows)
    save_csv(tables_dir / "scenario_coverage.csv", scen_table_rows)
    save_csv(tables_dir / "label_noise_robustness.csv", noise_rows)
    save_csv(logs_dir / "seed_hashes.csv", seed_hash_rows)

    perf_sqlite_rows: list[dict[str, Any]] = []
    perf_mem_rows: list[dict[str, Any]] = []
    if not args.skip_perf:
        perf_mem_rows = run_in_memory_pipeline_benchmark((1000, 10000, 50000, 100000))
        perf_sqlite_sync = _sqlite_sync_benchmark((1000, 10000, 50000, 100000), commit_every=500)
        perf_sqlite_async = asyncio.run(_sqlite_ingest_benchmark((1000,), commit_every=500))
        perf_sqlite_rows = perf_sqlite_sync + perf_sqlite_async
        hw_info = {
            "os": platform.platform(),
            "python": platform.python_version(),
            "cpu": platform.processor(),
            "cores": os.cpu_count(),
            "ram_gb": round(psutil.virtual_memory().total / (1024**3), 2),
        }
        for r in perf_mem_rows + perf_sqlite_rows:
            r.update(hw_info)
        save_csv(tables_dir / "perf_in_memory.csv", perf_mem_rows)
        save_csv(tables_dir / "perf_sqlite_end_to_end.csv", perf_sqlite_rows)

        if heldout_combined_outputs:
            generate_figures(all_inc_rows, heldout_combined_outputs, noise_rows, perf_sqlite_sync, perf_mem_rows, figures_dir)

    print(
        json.dumps(
            {
                "frozen_params": frozen,
                "unique_hashes": len({r["dataset_hash"] for r in seed_hash_rows}),
                "total_hash_rows": len(seed_hash_rows),
                "perf_sqlite": perf_sqlite_rows,
                "perf_in_memory": perf_mem_rows,
            },
            indent=2,
        )
    )


if __name__ == "__main__":
    main()
