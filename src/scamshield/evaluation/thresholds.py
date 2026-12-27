"""Choosing an operating threshold from validation data, with explicit costs.

Why not 0.5 or "best F1": neither reflects that a missed scam and a false alarm on a
genuine bank message hurt differently. We minimise expected cost
    cost = c_fn * FN + c_fp * FP
over candidate thresholds, optionally subject to a ceiling on the false-positive rate
among HARD NEGATIVES (genuine messages that look like scams). The threshold must be
chosen on the VALIDATION split; the test split is only for the final report.

How the ceiling (metric M1) is checked, after two review rounds:
  * on the exact one-sided 95% UPPER BOUND, not the point estimate (Phase 1 definition);
  * with `groups`, ALSO at campaign level (a campaign "fails" if any of its rows is a false
    alarm). 150 copies of 3 templates are 3 pieces of evidence, not 150. The stricter of
    the two bounds is used;
  * if no threshold can PROVE the ceiling (common with small validation sets: proving
    <= 3% needs ~99 hard-negative campaigns with zero errors), the result is NOT "never
    flag anything". It is the best available threshold, marked feasible=False/unproven,
    so the report stays informative and honest. Review finding: the earlier fallback to
    threshold=inf made every downstream metric 0.
"""

from __future__ import annotations

from collections.abc import Sequence

import numpy as np


def upper95(k: int, n: int) -> float:
    """Exact one-sided 95% (Clopper-Pearson) upper bound for k errors in n trials."""
    from scipy.stats import beta

    if n == 0:
        return float("nan")
    return 1.0 if k >= n else float(beta.ppf(0.95, k + 1, n - k))


def choose_threshold(y_true: Sequence[int], scores: Sequence[float], c_fn: float, c_fp: float,
                     hard_negative: Sequence[bool] | None = None,
                     max_hard_negative_fpr: float | None = None,
                     groups: Sequence | None = None) -> dict:
    """Cost-minimising threshold (predict scam when score >= threshold), see module doc."""
    y = np.asarray(y_true, dtype=int)
    s = np.asarray(scores, dtype=float)
    if len(y) == 0:
        raise ValueError("empty validation set")
    hn = np.zeros(len(y), bool) if hard_negative is None else np.asarray(hard_negative, bool)
    hn_neg = hn & (y == 0)
    n_hn = int(hn_neg.sum())
    g = np.asarray(groups) if groups is not None else np.arange(len(y))
    hn_campaigns = np.unique(g[hn_neg])
    n_camp = len(hn_campaigns)
    check = max_hard_negative_fpr is not None and n_hn > 0

    rows = []
    for t in np.unique(np.concatenate([s, [np.inf]])):  # inf = "never predict scam"
        pred = s >= t
        k = int((pred & hn_neg).sum())
        k_camp = len(np.unique(g[pred & hn_neg]))
        row_ub = upper95(k, n_hn) if n_hn else float("nan")
        camp_ub = upper95(k_camp, n_camp) if (n_camp and groups is not None) else float("nan")
        bound = np.nanmax([row_ub, camp_ub]) if n_hn else float("nan")
        rows.append({
            "threshold": float(t),
            "cost": float(c_fn * int(((y == 1) & ~pred).sum()) + c_fp * int(((y == 0) & pred).sum())),
            "fn": int(((y == 1) & ~pred).sum()), "fp": int(((y == 0) & pred).sum()),
            "hard_negative_fp": k, "hard_negative_fp_campaigns": k_camp,
            "n_hard_negatives": n_hn, "n_hard_negative_campaigns": n_camp,
            "hard_negative_fpr": (k / n_hn) if n_hn else float("nan"),
            "_point": (max(k / n_hn, (k_camp / n_camp) if (groups is not None and n_camp) else 0.0)
                       if n_hn else float("nan")),
            "hard_negative_fpr_upper95": row_ub,
            "hard_negative_campaign_fpr_upper95": camp_ub,
            "_bound": bound,
        })

    def best_of(cands):  # min cost; ties -> lower threshold (catch more scams)
        return min(cands, key=lambda r: (r["cost"], r["threshold"]))

    if not check:
        best = dict(best_of(rows))
        if max_hard_negative_fpr is None:
            best["feasible"] = True
        else:
            best["feasible"] = None
            best["note"] = "Validation has no hard negatives: the M1 ceiling was NOT checked."
    else:
        proven = [r for r in rows if r["_bound"] <= max_hard_negative_fpr]
        if proven:
            best = dict(best_of(proven))
            best["feasible"] = True
        else:
            # Point estimate at BOTH row and campaign level (review round 3: a row-only point
            # estimate let a threshold flag a whole hard-negative campaign). Never empty:
            # threshold=inf flags nothing, so its point estimate is 0.
            point_ok = [r for r in rows if r["_point"] <= max_hard_negative_fpr]
            best = dict(best_of(point_ok))
            best["feasible"] = False
            best["note"] = (
                f"UNPROVEN: with {n_hn} hard negatives in {n_camp} campaign(s) no threshold "
                f"can show the false-alarm ceiling ({max_hard_negative_fpr:.0%}) at 95% "
                "confidence. The reported threshold is the best available and meets it only "
                "as a point estimate (rows and campaigns).")
    flags_nothing = bool(np.isinf(best["threshold"]) or best["threshold"] > s.max())
    flags_everything = bool(best["threshold"] <= s.min())
    best["degenerate"] = flags_nothing or flags_everything
    if best["degenerate"]:
        what = "nothing" if flags_nothing else "every validation message"
        best["note"] = (best.get("note", "") + f" DEGENERATE: this threshold flags {what}.").strip()
    best.pop("_bound", None)
    best.pop("_point", None)
    return best
