"""Evaluation metrics, with uncertainty reported alongside every headline number.

Why not accuracy: with imbalanced data, "always predict legit" can score high
accuracy while catching zero scams. We report per-class precision/recall/F1,
PR-AUC, recall at a fixed false-positive rate, calibration error, abstention, and
confidence intervals.
"""

from __future__ import annotations

import math
from collections.abc import Sequence

import numpy as np
from sklearn.metrics import average_precision_score, precision_recall_fscore_support, roc_curve


def wilson_interval(k: int, n: int, z: float = 1.96) -> tuple[float, float]:
    """95% Wilson score interval for a proportion k/n."""
    if n == 0:
        return (0.0, 1.0)
    p = k / n
    denom = 1 + z * z / n
    centre = (p + z * z / (2 * n)) / denom
    half = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / denom
    return (max(0.0, centre - half), min(1.0, centre + half))


def fpr_upper_bound_zero_errors(n: int, confidence: float = 0.95) -> float:
    """Exact one-sided upper bound on a rate when 0 errors are seen in n trials."""
    return 1.0 - (1.0 - confidence) ** (1.0 / n) if n else 1.0


def expected_calibration_error(y_true: Sequence[int], y_prob: Sequence[float],
                               n_bins: int = 10) -> float:
    y_true, y_prob = np.asarray(y_true, float), np.asarray(y_prob, float)
    if len(y_true) == 0:
        return float("nan")
    bins = np.linspace(0.0, 1.0, n_bins + 1)
    idx = np.clip(np.digitize(y_prob, bins[1:-1], right=True), 0, n_bins - 1)
    ece = 0.0
    for b in range(n_bins):
        mask = idx == b
        if mask.any():
            ece += mask.mean() * abs(y_prob[mask].mean() - y_true[mask].mean())
    return float(ece)


def recall_at_fpr(y_true: Sequence[int], scores: Sequence[float], max_fpr: float) -> dict:
    y_true, scores = np.asarray(y_true), np.asarray(scores, float)
    if len(set(y_true.tolist())) < 2:
        return {"recall": float("nan"), "threshold": float("nan"), "fpr": float("nan")}
    fpr, tpr, thr = roc_curve(y_true, scores)
    ok = np.where(fpr <= max_fpr)[0]
    i = ok[np.argmax(tpr[ok])]
    return {"recall": float(tpr[i]), "threshold": float(thr[i]), "fpr": float(fpr[i])}


def binary_report(y_true: Sequence[int], y_pred: Sequence[int],
                  scores: Sequence[float] | None = None) -> dict:
    y_true, y_pred = np.asarray(y_true), np.asarray(y_pred)
    tp = int(((y_true == 1) & (y_pred == 1)).sum())
    fp = int(((y_true == 0) & (y_pred == 1)).sum())
    fn = int(((y_true == 1) & (y_pred == 0)).sum())
    tn = int(((y_true == 0) & (y_pred == 0)).sum())
    out = {
        "n": len(y_true), "tp": tp, "fp": fp, "fn": fn, "tn": tn,
        "recall": tp / (tp + fn) if tp + fn else float("nan"),
        "recall_ci95": wilson_interval(tp, tp + fn),
        "precision": tp / (tp + fp) if tp + fp else float("nan"),
        "fpr": fp / (fp + tn) if fp + tn else float("nan"),
        "fpr_ci95": wilson_interval(fp, fp + tn),
    }
    if fp == 0 and fp + tn:
        out["fpr_upper95_zero_errors"] = fpr_upper_bound_zero_errors(fp + tn)
    if scores is not None and len(set(y_true.tolist())) == 2:
        out["pr_auc"] = float(average_precision_score(y_true, scores))
    return out


def per_class_report(y_true: Sequence[str], y_pred: Sequence[str]) -> dict:
    labels = sorted(set(y_true) | set(y_pred))
    p, r, f, s = precision_recall_fscore_support(y_true, y_pred, labels=labels, average=None,
                                                 zero_division=0)
    return {lab: {"precision": float(p[i]), "recall": float(r[i]), "f1": float(f[i]),
                  "support": int(s[i])} for i, lab in enumerate(labels)}


def cluster_bootstrap_ci(values: Sequence[int], groups: Sequence, n_boot: int = 2000,
                         seed: int = 0) -> tuple[float, float] | None:
    """95% CI for a proportion when rows come in clusters (near-duplicate campaigns).

    Resamples whole GROUPS with replacement, so 150 copies of 3 templates count as 3
    pieces of evidence, not 150. `values` are 0/1 outcomes (e.g. "detected" for true
    scams, "false alarm" for hard negatives). Returns None if there are < 2 groups,
    because no honest interval exists then. Review finding methodology-5.
    """
    v = np.asarray(values, dtype=float)
    g = np.asarray(groups)
    uniq = np.unique(g)
    if len(uniq) < 2:
        return None
    sums = np.array([v[g == u].sum() for u in uniq])
    counts = np.array([(g == u).sum() for u in uniq])
    rng = np.random.default_rng(seed)
    idx = rng.integers(0, len(uniq), size=(n_boot, len(uniq)))
    rates = sums[idx].sum(axis=1) / counts[idx].sum(axis=1)
    return (float(np.percentile(rates, 2.5)), float(np.percentile(rates, 97.5)))
