"""Reproducible evaluation suite for HITD: 7 scenarios, B0-B3 ablation, 10 seeds, sensitivity, load bench.

Run: python experiments/run_all.py --seeds 10
"""

from __future__ import annotations

import argparse
import asyncio
import copy
import csv
import json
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

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "backend"))
sys.path.insert(0, str(ROOT / "experiments"))

from app.core.config import load_yaml_config  # noqa: E402
from app.db.models import Honeytoken  # noqa: E402
from app.db.session import create_engine_and_sessionmaker, init_db  # noqa: E402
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
from generator import GroundTruthIncident, generate_seed_dataset  # noqa: E402
from metrics import (  # noqa: E402
    compute_confusion,
    compute_pr_curve_and_auc,
    compute_roc_auc,
    paired_wilcoxon,
)

BASELINES = ("B0", "B1", "B2", "B3")


def _build_configs(runtime_overrides: dict[str, Any]) -> tuple[dict, dict, dict]:
    default_cfg = copy.deepcopy(load_yaml_config("default.yaml"))
    rules_cfg = copy.deepcopy(load_yaml_config("detection_rules.yaml"))
    scoring_cfg = copy.deepcopy(load_yaml_config("scoring.yaml"))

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
    events = sorted(inc.events, key=lambda e: e.ts_utc)

    if baseline == "B0":
        # Alert on every token touch: no correlation, no suppression, no threshold filtering.
        alerts_emitted = len(events)
        return {
            "score": 100.0 if events else 0.0,
            "pred": 1 if events else 0,
            "alerts_emitted": alerts_emitted,
            "ttd_events": 1 if events else 0,
        }

    if baseline == "B1":
        # Rules R1-R2 only, per token without cross-token correlation or context/suppression
        neutral_default = copy.deepcopy(default_cfg)
        neutral_default["working_hours"] = {"workdays": [0, 1, 2, 3, 4, 5, 6], "start_hour": 0, "end_hour": 24}
        neutral_rules = copy.deepcopy(rules_cfg)
        neutral_rules["rules"]["R5_off_hours_or_unusual_host"]["known_hosts_by_identity"] = {}

        by_tok: dict[str, list[NormalizedEvent]] = defaultdict(list)
        for ev in events:
            by_tok[ev.token_id].append(ev)

        max_score = 0.0
        alerts_emitted = 0
        ttd = 0
        for tok_evs in by_tok.values():
            hist: list[NormalizedEvent] = []
            hits: list[RuleMatch] = []
            tok_alerted = False
            for idx, ev in enumerate(tok_evs, start=1):
                hist.append(ev)
                ms = evaluate_all_rules(
                    ev,
                    hist,
                    neutral_rules,
                    neutral_default,
                    enabled_rules={"R1_direct_touch", "R2_repeated_touch"},
                )
                hits.extend(ms)
                sc = compute_incident_score(hist, hits, scoring_cfg, neutral_rules, neutral_default)
                if sc.normalized_score > max_score:
                    max_score = sc.normalized_score
                if not tok_alerted and sc.normalized_score >= threshold:
                    tok_alerted = True
                    alerts_emitted += 1
                    if ttd == 0:
                        ttd = idx
        return {
            "score": max_score,
            "pred": 1 if max_score >= threshold else 0,
            "alerts_emitted": alerts_emitted,
            "ttd_events": ttd,
        }

    if baseline == "B2":
        # + Incident correlation (R1-R4, R6) without R5 context or suppression
        neutral_default = copy.deepcopy(default_cfg)
        neutral_default["working_hours"] = {"workdays": [0, 1, 2, 3, 4, 5, 6], "start_hour": 0, "end_hour": 24}
        neutral_rules = copy.deepcopy(rules_cfg)
        neutral_rules["rules"]["R5_off_hours_or_unusual_host"]["known_hosts_by_identity"] = {}
        enabled = {
            "R1_direct_touch",
            "R2_repeated_touch",
            "R3_multi_token",
            "R4_suspicious_sequence",
            "R6_enumeration",
        }
        clusters = cluster_events_into_incidents(events, incident_window_minutes=60, group_by_host=False)
        max_score = 0.0
        alerted_tokens: set[str] = set()
        ttd = 0
        ev_idx = 0
        for cluster in clusters:
            hist: list[NormalizedEvent] = []
            hits: list[RuleMatch] = []
            for ev in cluster:
                ev_idx += 1
                hist.append(ev)
                hits.extend(evaluate_all_rules(ev, hist, neutral_rules, neutral_default, enabled_rules=enabled))
                sc = compute_incident_score(hist, hits, scoring_cfg, neutral_rules, neutral_default)
                max_score = max(max_score, sc.normalized_score)
                if sc.normalized_score >= threshold:
                    alerted_tokens.add(ev.token_id)
                    if ttd == 0:
                        ttd = ev_idx
        return {
            "score": max_score,
            "pred": 1 if max_score >= threshold else 0,
            "alerts_emitted": len(alerted_tokens),
            "ttd_events": ttd,
        }

    # B3: Full HITD system (suppression + R1-R6 + correlation + context scoring)
    labelled_events: list[NormalizedEvent] = []
    for ev in events:
        supp = evaluate_suppression(ev.identity, ev.host_id, ev.ts_utc, rules_cfg)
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
                suppressed=supp.suppressed,
                suppression_reason=supp.reason,
            )
        )

    clusters = cluster_events_into_incidents(labelled_events, incident_window_minutes=60, group_by_host=False)
    max_score = 0.0
    alerted_tokens = set()
    ttd = 0
    ev_idx = 0
    for cluster in clusters:
        hist = []
        hits = []
        for ev in cluster:
            ev_idx += 1
            hist.append(ev)
            hits.extend(evaluate_all_rules(ev, hist, rules_cfg, default_cfg))
            sc = compute_incident_score(hist, hits, scoring_cfg, rules_cfg, default_cfg)
            max_score = max(max_score, sc.normalized_score)
            if sc.normalized_score >= threshold:
                alerted_tokens.add(ev.token_id)
                if ttd == 0:
                    ttd = ev_idx

    return {
        "score": max_score,
        "pred": 1 if max_score >= threshold else 0,
        "alerts_emitted": len(alerted_tokens),
        "ttd_events": ttd,
    }


def run_ablation_for_seed(
    seed: int,
    default_cfg_override: dict | None = None,
    rules_cfg_override: dict | None = None,
    scoring_cfg_override: dict | None = None,
) -> dict[str, Any]:
    incidents, overrides = generate_seed_dataset(seed)
    default_cfg, rules_cfg, scoring_cfg = _build_configs(overrides)
    if default_cfg_override is not None:
        default_cfg = default_cfg_override
    if rules_cfg_override is not None:
        rules_cfg = rules_cfg_override
        rules_cfg["rules"]["R5_off_hours_or_unusual_host"]["known_hosts_by_identity"] = overrides[
            "known_hosts_by_identity"
        ]
        rules_cfg["suppression"]["authorized_windows"] = overrides["authorized_windows"]
    if scoring_cfg_override is not None:
        scoring_cfg = scoring_cfg_override

    total_events = sum(len(inc.events) for inc in incidents)
    seed_out: dict[str, Any] = {"seed": seed, "total_events": total_events, "total_incidents": len(incidents), "baselines": {}}

    for b in BASELINES:
        y_true: list[int] = []
        y_pred: list[int] = []
        y_scores: list[float] = []
        alerts_total = 0
        false_alerts = 0
        ttd_vals: list[int] = []
        scen_correct: dict[str, list[int]] = defaultdict(list)

        for inc in incidents:
            res = _evaluate_incident_for_baseline(inc, b, default_cfg, rules_cfg, scoring_cfg)
            y_true.append(inc.label)
            y_pred.append(res["pred"])
            y_scores.append(res["score"])
            alerts_total += res["alerts_emitted"]
            if inc.label == 0:
                false_alerts += res["alerts_emitted"]
            if inc.label == 1 and res["ttd_events"] > 0:
                ttd_vals.append(res["ttd_events"])
            scen_correct[inc.scenario].append(1 if res["pred"] == inc.label else 0)

        cm = compute_confusion(y_true, y_pred)
        rec_curve, prec_curve, pr_auc = compute_pr_curve_and_auc(y_true, y_scores)
        roc_auc = compute_roc_auc(y_true, y_scores)
        alerts_per_1k = (alerts_total / total_events) * 1000.0 if total_events > 0 else 0.0
        dedupe_ratio = (total_events / alerts_total) if alerts_total > 0 else float(total_events)

        seed_out["baselines"][b] = {
            "tp": cm.tp,
            "fp": cm.fp,
            "tn": cm.tn,
            "fn": cm.fn,
            "precision": cm.precision,
            "recall": cm.recall,
            "f1": cm.f1,
            "specificity": cm.specificity,
            "balanced_accuracy": cm.balanced_accuracy,
            "pr_auc": pr_auc,
            "roc_auc": roc_auc,
            "alerts_total": alerts_total,
            "alerts_per_1k_events": alerts_per_1k,
            "dedupe_ratio": dedupe_ratio,
            "false_alerts": false_alerts,
            "mean_ttd_events": float(np.mean(ttd_vals)) if ttd_vals else 0.0,
            "scenario_accuracy": {s: float(np.mean(vals)) for s, vals in sorted(scen_correct.items())},
            "y_true": y_true,
            "y_scores": y_scores,
            "pr_recalls": rec_curve,
            "pr_precisions": prec_curve,
        }
    return seed_out


async def _measure_db_size(n_events: int) -> tuple[int, float]:
    """Measure real SQLite WAL DB file size for n_events and extrapolate per 100k events."""
    import shutil
    tmp = tempfile.mkdtemp(prefix="hitd_db_bench_")
    try:
        db_path = Path(tmp) / "bench.db"
        engine, maker = create_engine_and_sessionmaker(f"sqlite+aiosqlite:///{db_path.as_posix()}")
        await init_db(engine)
        async with maker() as sess:
            tok = Honeytoken(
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
            sess.add(tok)
            await sess.commit()
            for i in range(n_events):
                await ingest_event(
                    sess,
                    EventIngestIn(
                        token_id="bench-tok-1",
                        event_type="read",
                        identity=f"bench-user-{i % 20}",
                        host_id="ws-bench-01",
                        source="simulator",
                        synthetic=True,
                    ),
                )
        await engine.dispose()
        size_bytes = db_path.stat().st_size
        size_per_100k_mb = (size_bytes / max(n_events, 1)) * 100_000 / (1024 * 1024)
        return size_bytes, round(size_per_100k_mb, 2)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def run_load_benchmarks() -> list[dict[str, Any]]:
    """Measure pure pipeline throughput, p50/p95 latency, peak memory at 1k, 10k, 50k events."""
    incidents, overrides = generate_seed_dataset(42)
    default_cfg, rules_cfg, scoring_cfg = _build_configs(overrides)
    base_events = [ev for inc in incidents for ev in inc.events]

    results: list[dict[str, Any]] = []
    for target_n in (1000, 10000, 50000):
        stream: list[NormalizedEvent] = [base_events[i % len(base_events)] for i in range(target_n)]
        latencies_ms: list[float] = []
        hist_by_id: dict[str, list[NormalizedEvent]] = defaultdict(list)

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

        # Measure peak traced memory cleanly for this batch size (capped at 10k sample for speed)
        tracemalloc.start()
        mem_hist: dict[str, list[NormalizedEvent]] = defaultdict(list)
        for ev in stream[: min(target_n, 10000)]:
            h2 = mem_hist[ev.identity]
            h2.append(ev)
            if len(h2) > 12:
                del h2[:-12]
            hits2 = evaluate_all_rules(ev, h2, rules_cfg, default_cfg)
            _ = compute_incident_score(h2, hits2, scoring_cfg, rules_cfg, default_cfg)
        _, peak_bytes = tracemalloc.get_traced_memory()
        tracemalloc.stop()

        arr = np.array(latencies_ms, dtype=float)
        results.append(
            {
                "num_events": target_n,
                "elapsed_sec": round(elapsed, 4),
                "throughput_eps": round(target_n / max(elapsed, 1e-9), 2),
                "p50_ms": round(float(np.percentile(arr, 50)), 4),
                "p95_ms": round(float(np.percentile(arr, 95)), 4),
                "peak_memory_mb": round(peak_bytes / (1024 * 1024), 3),
            }
        )

    db_bytes_500, mb_per_100k = asyncio.run(_measure_db_size(500))
    for row in results:
        row["sqlite_500_ev_bytes"] = db_bytes_500
        row["sqlite_est_mb_per_100k"] = mb_per_100k
    return results


def run_sensitivity(seeds: list[int]) -> list[dict[str, Any]]:
    base_scoring = load_yaml_config("scoring.yaml")
    rows: list[dict[str, Any]] = []
    for k_factor in (0.75, 1.0, 1.25):
        for w_factor in (0.75, 1.0, 1.25):
            sc = copy.deepcopy(base_scoring)
            sc["scoring"]["K"] = float(base_scoring["scoring"]["K"]) * k_factor
            for key, val in base_scoring["scoring"]["token_weights"].items():
                sc["scoring"]["token_weights"][key] = float(val) * w_factor
            f1s, precs, recs, bal_accs = [], [], [], []
            for s in seeds:
                out = run_ablation_for_seed(s, scoring_cfg_override=sc)["baselines"]["B3"]
                f1s.append(out["f1"])
                precs.append(out["precision"])
                recs.append(out["recall"])
                bal_accs.append(out["balanced_accuracy"])
            rows.append(
                {
                    "k_factor": k_factor,
                    "K_value": sc["scoring"]["K"],
                    "weight_factor": w_factor,
                    "precision_mean": round(float(np.mean(precs)), 4),
                    "recall_mean": round(float(np.mean(recs)), 4),
                    "f1_mean": round(float(np.mean(f1s)), 4),
                    "f1_std": round(float(np.std(f1s, ddof=1)), 4) if len(f1s) > 1 else 0.0,
                    "balanced_accuracy_mean": round(float(np.mean(bal_accs)), 4),
                }
            )
    return rows


def save_csv(path: Path, rows: list[dict[str, Any]]) -> None:
    if not rows:
        return
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8", newline="") as fh:
        writer = csv.DictWriter(fh, fieldnames=list(rows[0].keys()))
        writer.writeheader()
        writer.writerows(rows)


def generate_figures(
    seed_outputs: list[dict[str, Any]],
    summary_rows: list[dict[str, Any]],
    scen_rows: list[dict[str, Any]],
    load_rows: list[dict[str, Any]],
    figures_dir: Path,
) -> None:
    figures_dir.mkdir(parents=True, exist_ok=True)
    plt.rcParams.update({"font.size": 10, "figure.dpi": 150})

    # 1. Ablation comparison bar chart
    fig, ax = plt.subplots(figsize=(7.5, 4.2))
    x = np.arange(len(BASELINES))
    width = 0.2
    metrics_to_plot = [
        ("precision", "Precision", "#0284c7"),
        ("recall", "Recall", "#16a34a"),
        ("f1", "F1 Score", "#7c3aed"),
        ("balanced_accuracy", "Balanced Acc.", "#ea580c"),
    ]
    for idx, (mkey, label, color) in enumerate(metrics_to_plot):
        means = [next(r[f"{mkey}_mean"] for r in summary_rows if r["baseline"] == b) for b in BASELINES]
        stds = [next(r[f"{mkey}_std"] for r in summary_rows if r["baseline"] == b) for b in BASELINES]
        ax.bar(x + (idx - 1.5) * width, means, width, yerr=stds, capsize=3, label=label, color=color, alpha=0.9)
    ax.set_xticks(x)
    ax.set_xticklabels(["B0\n(Touch)", "B1\n(R1-R2)", "B2\n(+Corr.)", "B3\n(Full HITD)"])
    ax.set_ylim(0, 1.22)
    ax.set_ylabel("Score (0.0 - 1.0)")
    ax.set_title("Ablation Study Across 10 Synthetic Seeds (Mean ± SD)")
    ax.legend(loc="upper center", ncol=4, frameon=True, fontsize=8.5)
    ax.grid(axis="y", linestyle="--", alpha=0.35)
    fig.tight_layout()
    fig.savefig(figures_dir / "ablation_comparison.png", dpi=300)
    plt.close(fig)

    # 2. PR curves (pooled across all 10 seeds for B1, B2, B3)
    fig, ax = plt.subplots(figsize=(6.5, 4.2))
    colors = {"B1": "#f59e0b", "B2": "#0284c7", "B3": "#16a34a"}
    for b in ("B1", "B2", "B3"):
        all_y: list[int] = []
        all_s: list[float] = []
        for so in seed_outputs:
            all_y.extend(so["baselines"][b]["y_true"])
            all_s.extend(so["baselines"][b]["y_scores"])
        recs, precs, auc_val = compute_pr_curve_and_auc(all_y, all_s)
        ax.plot(recs, precs, label=f"{b} (PR-AUC={auc_val:.3f})", color=colors[b], linewidth=2.0)
    ax.set_xlabel("Recall")
    ax.set_ylabel("Precision")
    ax.set_title("Pooled Precision-Recall Curves Across Thresholds (10 Seeds)")
    ax.set_xlim(0, 1.02)
    ax.set_ylim(0, 1.05)
    ax.grid(True, linestyle="--", alpha=0.35)
    ax.legend(loc="lower left", frameon=True)
    fig.tight_layout()
    fig.savefig(figures_dir / "pr_curves.png", dpi=300)
    plt.close(fig)

    # 3. Alert volume & false alerts comparison
    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(8.2, 3.8))
    a1k_means = [next(r["alerts_per_1k_mean"] for r in summary_rows if r["baseline"] == b) for b in BASELINES]
    a1k_stds = [next(r["alerts_per_1k_std"] for r in summary_rows if r["baseline"] == b) for b in BASELINES]
    fa_means = [next(r["false_alerts_mean"] for r in summary_rows if r["baseline"] == b) for b in BASELINES]
    fa_stds = [next(r["false_alerts_std"] for r in summary_rows if r["baseline"] == b) for b in BASELINES]
    bar_colors = ["#ef4444", "#f59e0b", "#0284c7", "#16a34a"]

    ax1.bar(BASELINES, a1k_means, yerr=a1k_stds, capsize=3, color=bar_colors)
    ax1.set_title("Alerts per 1,000 Events")
    ax1.set_ylabel("Alerts / 1k Events")
    ax1.grid(axis="y", linestyle="--", alpha=0.35)

    ax2.bar(BASELINES, fa_means, yerr=fa_stds, capsize=3, color=bar_colors)
    ax2.set_title("False Alerts per Run (Mean ± SD)")
    ax2.set_ylabel("False Alerts")
    ax2.grid(axis="y", linestyle="--", alpha=0.35)

    fig.tight_layout()
    fig.savefig(figures_dir / "alert_volume_comparison.png", dpi=300)
    plt.close(fig)

    # 4. Latency & throughput
    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(8.2, 3.8))
    labels = [f"{r['num_events'] // 1000}k" for r in load_rows]
    eps_vals = [r["throughput_eps"] for r in load_rows]
    p50_vals = [r["p50_ms"] for r in load_rows]
    p95_vals = [r["p95_ms"] for r in load_rows]

    ax1.bar(labels, eps_vals, color="#0284c7")
    ax1.set_title("Pipeline Throughput")
    ax1.set_xlabel("Event Batch Size")
    ax1.set_ylabel("Events / sec")
    ax1.grid(axis="y", linestyle="--", alpha=0.35)

    x_pos = np.arange(len(labels))
    ax2.bar(x_pos - 0.18, p50_vals, 0.35, label="p50 (ms)", color="#16a34a")
    ax2.bar(x_pos + 0.18, p95_vals, 0.35, label="p95 (ms)", color="#f59e0b")
    ax2.set_xticks(x_pos)
    ax2.set_xticklabels(labels)
    ax2.set_title("Per-Event Processing Latency")
    ax2.set_xlabel("Event Batch Size")
    ax2.set_ylabel("Latency (ms)")
    ax2.legend()
    ax2.grid(axis="y", linestyle="--", alpha=0.35)

    fig.tight_layout()
    fig.savefig(figures_dir / "latency_throughput.png", dpi=300)
    plt.close(fig)

    # 5. Per-scenario accuracy heatmap/bars
    scenarios = ["S1", "S2", "S3", "S4", "S5", "S6", "S7"]
    fig, ax = plt.subplots(figsize=(8.0, 4.2))
    x = np.arange(len(scenarios))
    w = 0.2
    b_colors = {"B0": "#ef4444", "B1": "#f59e0b", "B2": "#0284c7", "B3": "#16a34a"}
    for idx, b in enumerate(BASELINES):
        vals = [next(r[f"{b}_acc_mean"] for r in scen_rows if r["scenario"] == s) for s in scenarios]
        ax.bar(x + (idx - 1.5) * w, vals, w, label=b, color=b_colors[b])
    ax.set_xticks(x)
    ax.set_xticklabels(
        [
            "S1\n(Backup)",
            "S2\n(Accid.)",
            "S3\n(Susp.1)",
            "S4\n(Repeat)",
            "S5\n(Multi)",
            "S6\n(Seq.)",
            "S7\n(RedTeam)",
        ]
    )
    ax.set_ylim(0, 1.22)
    ax.set_ylabel("Scenario Accuracy")
    ax.set_title("Per-Scenario Accuracy Across Ablation Baselines (10 Seeds)")
    ax.legend(ncol=4, loc="upper center", frameon=True, fontsize=9)
    ax.grid(axis="y", linestyle="--", alpha=0.35)
    fig.tight_layout()
    fig.savefig(figures_dir / "scenario_coverage.png", dpi=300)
    plt.close(fig)


def main() -> None:
    parser = argparse.ArgumentParser(description="Run HITD synthetic evaluation suite.")
    parser.add_argument("--seeds", type=int, default=10, help="Number of random seeds (default: 10)")
    args = parser.parse_args()

    seeds = list(range(1, args.seeds + 1))
    results_dir = ROOT / "results"
    logs_dir = results_dir / "logs"
    tables_dir = results_dir / "tables"
    figures_dir = results_dir / "figures"
    logs_dir.mkdir(parents=True, exist_ok=True)
    tables_dir.mkdir(parents=True, exist_ok=True)
    figures_dir.mkdir(parents=True, exist_ok=True)

    seed_outputs: list[dict[str, Any]] = []
    for s in seeds:
        out = run_ablation_for_seed(s)
        seed_outputs.append(out)
        # Save compact raw per-seed JSON log
        compact = copy.deepcopy(out)
        for b in BASELINES:
            compact["baselines"][b].pop("y_true", None)
            compact["baselines"][b].pop("y_scores", None)
            compact["baselines"][b].pop("pr_recalls", None)
            compact["baselines"][b].pop("pr_precisions", None)
        (logs_dir / f"seed_{s:02d}.json").write_text(json.dumps(compact, indent=2), encoding="utf-8")

    # Summary ablation table
    summary_rows: list[dict[str, Any]] = []
    metric_keys = [
        "precision",
        "recall",
        "f1",
        "specificity",
        "balanced_accuracy",
        "pr_auc",
        "roc_auc",
        "alerts_per_1k_events",
        "dedupe_ratio",
        "false_alerts",
        "mean_ttd_events",
    ]
    for b in BASELINES:
        row: dict[str, Any] = {"baseline": b}
        for mk in metric_keys:
            vals = [so["baselines"][b][mk] for so in seed_outputs]
            short = mk.replace("_events", "")
            row[f"{short}_mean"] = round(float(np.mean(vals)), 4)
            row[f"{short}_std"] = round(float(np.std(vals, ddof=1)), 4) if len(vals) > 1 else 0.0
        summary_rows.append(row)
    save_csv(tables_dir / "ablation_summary.csv", summary_rows)

    # Per-scenario table
    scen_rows: list[dict[str, Any]] = []
    for scen in ["S1", "S2", "S3", "S4", "S5", "S6", "S7"]:
        srow: dict[str, Any] = {"scenario": scen}
        for b in BASELINES:
            vals = [so["baselines"][b]["scenario_accuracy"][scen] for so in seed_outputs]
            srow[f"{b}_acc_mean"] = round(float(np.mean(vals)), 4)
            srow[f"{b}_acc_std"] = round(float(np.std(vals, ddof=1)), 4) if len(vals) > 1 else 0.0
        scen_rows.append(srow)
    save_csv(tables_dir / "scenario_coverage.csv", scen_rows)

    # Wilcoxon B2 vs B3
    wil_rows: list[dict[str, Any]] = []
    for mk in ("f1", "precision", "balanced_accuracy", "false_alerts", "alerts_per_1k_events"):
        a = [so["baselines"]["B2"][mk] for so in seed_outputs]
        b = [so["baselines"]["B3"][mk] for so in seed_outputs]
        wres = paired_wilcoxon(a, b)
        wil_rows.append(
            {
                "metric": mk,
                "b2_mean": round(float(np.mean(a)), 4),
                "b3_mean": round(float(np.mean(b)), 4),
                "wilcoxon_stat": round(wres["statistic"], 4),
                "p_value": round(wres["p_value"], 6),
                "effect_size_dz": round(wres["effect_size_dz"], 4),
            }
        )
    save_csv(tables_dir / "wilcoxon_b2_vs_b3.csv", wil_rows)

    # Sensitivity & Load
    sens_rows = run_sensitivity(seeds)
    save_csv(tables_dir / "sensitivity_analysis.csv", sens_rows)

    load_rows = run_load_benchmarks()
    save_csv(tables_dir / "load_benchmark.csv", load_rows)

    generate_figures(seed_outputs, summary_rows, scen_rows, load_rows, figures_dir)
    print(json.dumps({"ablation_summary": summary_rows, "wilcoxon": wil_rows, "load": load_rows}, indent=2))


if __name__ == "__main__":
    main()
