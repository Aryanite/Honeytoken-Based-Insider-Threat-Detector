"""Detection, ROC/PR-AUC, bootstrap CI, Holm-corrected Wilcoxon, and win/tie/loss metrics."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

import numpy as np
from scipy.stats import wilcoxon


@dataclass
class ConfusionMetrics:
    tp: int
    fp: int
    tn: int
    fn: int
    precision: float
    recall: float
    f1: float
    specificity: float
    balanced_accuracy: float


def compute_confusion(y_true: list[int], y_pred: list[int]) -> ConfusionMetrics:
    tp = sum(1 for yt, yp in zip(y_true, y_pred, strict=True) if yt == 1 and yp == 1)
    fp = sum(1 for yt, yp in zip(y_true, y_pred, strict=True) if yt == 0 and yp == 1)
    tn = sum(1 for yt, yp in zip(y_true, y_pred, strict=True) if yt == 0 and yp == 0)
    fn = sum(1 for yt, yp in zip(y_true, y_pred, strict=True) if yt == 1 and yp == 0)

    precision = tp / (tp + fp) if (tp + fp) > 0 else 0.0
    recall = tp / (tp + fn) if (tp + fn) > 0 else 0.0
    f1 = (2 * precision * recall / (precision + recall)) if (precision + recall) > 0 else 0.0
    specificity = tn / (tn + fp) if (tn + fp) > 0 else 0.0
    bal_acc = 0.5 * (recall + specificity)
    return ConfusionMetrics(
        tp=tp,
        fp=fp,
        tn=tn,
        fn=fn,
        precision=precision,
        recall=recall,
        f1=f1,
        specificity=specificity,
        balanced_accuracy=bal_acc,
    )


def compute_pr_curve_and_auc(y_true: list[int], y_scores: list[float]) -> tuple[list[float], list[float], float]:
    pairs = sorted(zip(y_scores, y_true, strict=True), key=lambda x: x[0], reverse=True)
    total_pos = sum(y_true)
    if total_pos == 0:
        return [0.0, 1.0], [1.0, 0.0], 0.0

    recalls = [0.0]
    precisions = [1.0]
    tp = 0
    fp = 0
    for _score, label in pairs:
        if label == 1:
            tp += 1
        else:
            fp += 1
        recalls.append(tp / total_pos)
        precisions.append(tp / (tp + fp))

    auc = 0.0
    for i in range(1, len(recalls)):
        auc += (recalls[i] - recalls[i - 1]) * precisions[i]
    return recalls, precisions, float(auc)


def compute_roc_auc(y_true: list[int], y_scores: list[float]) -> float:
    pos = [s for s, y in zip(y_scores, y_true, strict=True) if y == 1]
    neg = [s for s, y in zip(y_scores, y_true, strict=True) if y == 0]
    if not pos or not neg:
        return 0.0
    wins = 0.0
    for p in pos:
        for n in neg:
            if p > n:
                wins += 1.0
            elif p == n:
                wins += 0.5
    return wins / (len(pos) * len(neg))


def bootstrap_ci_95(values: list[float], n_boot: int = 2000, seed: int = 2026) -> tuple[float, float]:
    """Non-parametric percentile 95% bootstrap confidence interval."""
    arr = np.asarray(values, dtype=float)
    if len(arr) == 0:
        return 0.0, 0.0
    if np.allclose(arr, arr[0]):
        v = float(arr[0])
        return v, v
    rng = np.random.default_rng(seed)
    idx = rng.integers(0, len(arr), size=(n_boot, len(arr)))
    means = np.mean(arr[idx], axis=1)
    lo, hi = np.percentile(means, [2.5, 97.5])
    return float(lo), float(hi)


def paired_comparison(
    vals_b3: list[float],
    vals_comp: list[float],
    *,
    higher_is_better: bool = True,
) -> dict[str, Any]:
    """Paired differences (B3 - comp), 95% bootstrap CI, Wilcoxon test, and win/tie/loss."""
    a = np.asarray(vals_b3, dtype=float)
    b = np.asarray(vals_comp, dtype=float)
    diffs = a - b

    wins = int(np.sum(a > b)) if higher_is_better else int(np.sum(a < b))
    ties = int(np.sum(np.isclose(a, b)))
    losses = len(a) - wins - ties

    diff_mean = float(np.mean(diffs))
    diff_std = float(np.std(diffs, ddof=1)) if len(diffs) > 1 else 0.0
    ci_lo, ci_hi = bootstrap_ci_95(diffs.tolist())

    if np.allclose(diffs, 0.0):
        return {
            "diff_mean": 0.0,
            "diff_std": 0.0,
            "diff_ci_low": 0.0,
            "diff_ci_high": 0.0,
            "wilcoxon_stat": 0.0,
            "p_value": 1.0,
            "wins": wins,
            "ties": ties,
            "losses": losses,
            "note": "identical values",
        }

    stat, p_val = wilcoxon(a, b, zero_method="wilcox")
    return {
        "diff_mean": round(diff_mean, 4),
        "diff_std": round(diff_std, 4),
        "diff_ci_low": round(ci_lo, 4),
        "diff_ci_high": round(ci_hi, 4),
        "wilcoxon_stat": float(stat),
        "p_value": float(p_val),
        "wins": wins,
        "ties": ties,
        "losses": losses,
        "note": "ok" if diff_std > 1e-9 else "near-zero variance",
    }


def apply_holm_correction(rows: list[dict[str, Any]], p_col: str = "p_value") -> list[dict[str, Any]]:
    """Apply Holm-Bonferroni step-down p-value adjustment across a family of tests."""
    m = len(rows)
    if m == 0:
        return rows
    indexed = sorted(enumerate(rows), key=lambda pair: float(pair[1][p_col]))
    running_max = 0.0
    adjusted = [0.0] * m
    for rank, (orig_idx, row) in enumerate(indexed):
        adj = min(1.0, float(row[p_col]) * (m - rank))
        running_max = max(running_max, adj)
        adjusted[orig_idx] = round(running_max, 6)
    for idx, row in enumerate(rows):
        row["p_value_holm"] = adjusted[idx]
    return rows
