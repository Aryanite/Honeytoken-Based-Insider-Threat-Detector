"""Detection, ROC/PR-AUC, operational, and statistical metrics for HITD evaluation."""

from __future__ import annotations

import math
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
    """Compute step-wise Precision-Recall curve and trapezoidal PR-AUC."""
    pairs = sorted(zip(y_scores, y_true, strict=True), key=lambda x: x[0], reverse=True)
    total_pos = sum(y_true)
    if total_pos == 0:
        return [0.0, 1.0], [1.0, 0.0], 0.0

    recalls = [0.0]
    precisions = [1.0]
    tp = 0
    fp = 0
    for score, label in pairs:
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


def paired_wilcoxon(vals_a: list[float], vals_b: list[float]) -> dict[str, Any]:
    """Paired non-parametric Wilcoxon signed-rank test + Cohen's d_z effect size."""
    diffs = np.array(vals_b, dtype=float) - np.array(vals_a, dtype=float)
    if np.allclose(diffs, 0.0):
        return {"statistic": 0.0, "p_value": 1.0, "effect_size_dz": 0.0, "note": "identical values"}
    stat, p_val = wilcoxon(vals_a, vals_b, zero_method="wilcox")
    std_diff = float(np.std(diffs, ddof=1)) if len(diffs) > 1 else 0.0
    dz = float(np.mean(diffs) / std_diff) if std_diff > 1e-12 else math.copysign(1.0, float(np.mean(diffs)))
    return {
        "statistic": float(stat),
        "p_value": float(p_val),
        "effect_size_dz": dz,
    }
