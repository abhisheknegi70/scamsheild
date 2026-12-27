"""Baseline (2): TF-IDF + logistic regression / linear SVM, with leakage checks.

Usage (after eval/make_splits.py has added `group` and `split` columns):
    uv run python eval/train_text_baseline.py data/labelled/core_split.csv
    uv run python eval/train_text_baseline.py data/labelled/core_split.csv --final

Protocol (state it in the report; the viva will ask):
  1. Fit on TRAIN only (vectoriser inside the pipeline). Calibrate with group-aware CV on TRAIN.
  2. Choose the threshold on VALIDATION by expected cost (config/costs.yaml), subject to the
     hard-negative false-positive ceiling checked on its upper 95% bound. Validation metrics
     at that threshold are optimistic, because the threshold was tuned on the same rows.
  3. TEST only with --final, once, after all choices are frozen. A second --final run with
     the same code, data and config is refused unless --overwrite-final is given.
Variants reported side by side: logreg (word+char) [primary], linear SVM, word-only,
char-only, entity-masked (template reliance). Plus:
  * permutation test (labels shuffled at CAMPAIGN level, many times): is there real signal?
    It does NOT detect near-duplicate overlap between splits; the leakage report does.
  * per-scam-class detection recall at the operating threshold (metric M2);
  * scam-type accuracy both "oracle" (on gold scams) and end-to-end (on detected scams).
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
from sklearn.metrics import average_precision_score

from scamshield.config import load_yaml, repo_root
from scamshield.evaluation.metrics import per_class_report
from scamshield.evaluation.report import (
    latency_ms,
    per_class_detection,
    provenance,
    refuse_existing_final,
    score_report,
    write_json,
)
from scamshield.evaluation.splits import leakage_report
from scamshield.evaluation.thresholds import choose_threshold
from scamshield.models.text_baseline import (
    InsufficientCampaignsError,
    fit_calibrated,
    fit_type_classifier,
    scam_probability,
)

SEED = 42
VARIANTS = {
    "logreg_word+char": {"kind": "logreg", "features": "word+char", "masked": False},
    "linsvm_word+char": {"kind": "linsvm", "features": "word+char", "masked": False},
    "logreg_word": {"kind": "logreg", "features": "word", "masked": False},
    "logreg_char": {"kind": "logreg", "features": "char", "masked": False},
    "logreg_masked": {"kind": "logreg", "features": "word+char", "masked": True},
}
PRIMARY = "logreg_word+char"


def load(csv: str) -> pd.DataFrame:
    df = pd.read_csv(csv, dtype=str).fillna("")
    missing = {"text", "label", "split", "group"} - set(df.columns)
    if missing:
        sys.exit(f"Missing columns {sorted(missing)}. Run eval/make_splits.py first.")
    df = df[df["label"].isin(["scam", "legit"])].reset_index(drop=True)
    df["y"] = (df["label"] == "scam").astype(int)
    df["hn"] = (df["hard_negative"].eq("1") if "hard_negative" in df.columns
                else pd.Series(False, index=df.index))  # column is optional
    if "scam_class" not in df.columns:
        df["scam_class"] = np.where(df["y"] == 1, "unknown", "none")
    if "synthetic" in df and (df.loc[df["split"] != "train", "synthetic"] == "1").any():
        sys.exit("Synthetic rows found outside TRAIN. Re-run eval/make_splits.py.")
    return df


def permutation_test(tr: pd.DataFrame, va: pd.DataFrame, real_pr_auc: float, n_perm: int) -> dict:
    """Null distribution of validation PR-AUC with labels shuffled at CAMPAIGN level.

    Shuffling whole campaigns (not rows) keeps the clustered structure of the data, so the
    null is not artificially easy. The null uses the SAME estimator as the real statistic
    (calibrated primary model, predict_proba); review round 2 found that comparing a
    calibrated ensemble with an uncalibrated single model biases the p-value.
    """
    rng = np.random.default_rng(SEED)
    camp_label = tr.groupby("group")["y"].agg(lambda s: int(s.mean() >= 0.5))  # campaign majority label
    camps = camp_label.index.to_numpy()
    nulls = []
    for _ in range(n_perm):
        shuffled = dict(zip(camps, rng.permutation(camp_label.to_numpy()), strict=True))
        y_perm = tr["group"].map(shuffled).to_numpy()
        if len(np.unique(y_perm)) < 2:
            continue
        try:
            model = fit_calibrated(tr["text"], y_perm, tr["group"], seed=SEED,
                                   **VARIANTS[PRIMARY])
        except InsufficientCampaignsError:
            continue  # this shuffle left a class with < 2 campaigns; skip it
        nulls.append(float(average_precision_score(va["y"], scam_probability(model, va["text"]))))
    if not nulls:
        return {"note": "not enough campaigns to permute"}
    nulls_arr = np.array(nulls)
    return {
        "n_permutations": len(nulls), "shuffled_at": "campaign (group) level",
        "null_mean_pr_auc": float(nulls_arr.mean()),
        "null_95th_pct_pr_auc": float(np.percentile(nulls_arr, 95)),
        "real_pr_auc": real_pr_auc,
        "p_value": float((1 + (nulls_arr >= real_pr_auc).sum()) / (1 + len(nulls_arr))),
        "val_prevalence": float(va["y"].mean()),
        "note": "Tests for real signal beyond chance. It does NOT detect near-duplicate "
                "overlap between splits; see leakage_report for that.",
    }


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("csv")
    ap.add_argument("--final", action="store_true", help="also evaluate on TEST (once)")
    ap.add_argument("--overwrite-final", action="store_true")
    ap.add_argument("--permutations", type=int, default=30)
    ap.add_argument("--out-dir", default=str(repo_root()),
                    help="where reports/ and models/ are written (default: repo root)")
    args = ap.parse_args()

    df = load(args.csv)
    tr, va, te = (df[df["split"] == s] for s in ("train", "val", "test"))
    if tr["y"].nunique() < 2 or va["y"].nunique() < 2:
        sys.exit("Train and validation must each contain scam and legit rows.")
    costs = load_yaml("config/costs.yaml")
    prov = provenance(args.csv, SEED, script=__file__)
    out = Path(args.out_dir)
    tag = f"text_{prov['data_sha256']}_{prov['config_fingerprint']}_{prov['code_fingerprint']}"
    dst = out / "reports" / f"ml_{tag}{'_final' if args.final else ''}.json"
    try:  # before any training or writing: a refused run must leave nothing behind
        refuse_existing_final(dst, args.final, args.overwrite_final)
    except FileExistsError as exc:
        sys.exit(str(exc))
    if args.final:  # the test set may have been used before with DIFFERENT code: say so
        earlier = sorted(p.name for p in (Path(args.out_dir) / "reports").glob(
            f"ml_text_{prov['data_sha256']}_{prov['config_fingerprint']}_*_final.json")
            if p != dst)
        if earlier:
            print("WARNING: the test split was already evaluated for this data and config "
                  f"with other code: {earlier}. Report every test evaluation in the viva.",
                  file=sys.stderr)
    report = {
        "baseline": "tfidf_linear", **prov,
        "sizes": {s: {"n": len(d), "scam": int(d["y"].sum()),
                      "campaigns": int(d["group"].nunique()),
                      "hard_negatives": int(d["hn"].sum())}
                  for s, d in (("train", tr), ("val", va), ("test", te))},
        "costs": costs,
        "protocol": "fit+calibrate on train; threshold on val (val metrics optimistic); "
                    "test only with --final",
        "leakage_report": {"val": leakage_report(tr["text"].tolist(), va["text"].tolist()),
                           "test": leakage_report(tr["text"].tolist(), te["text"].tolist())},
        "variants": {},
    }

    models = {}
    try:
        for name, kw in VARIANTS.items():
            model = fit_calibrated(tr["text"], tr["y"], tr["group"], seed=SEED, **kw)
            models[name] = model
            val_scores = scam_probability(model, va["text"])
            thr = choose_threshold(va["y"], val_scores, costs["cost_false_negative"],
                                   costs["cost_false_positive"], va["hn"],
                                   costs.get("max_hard_negative_fpr"), groups=va["group"])
            if thr["feasible"] is not True or thr["degenerate"]:
                print(f"WARNING [{name}]: {thr.get('note', 'threshold not proven')}",
                      file=sys.stderr)
            entry = {"threshold_choice": thr,
                     "val": score_report(va["y"], val_scores, thr["threshold"], va["hn"],
                                         va["group"]),
                     "val_per_class_detection_M2": per_class_detection(
                         va["y"], va["scam_class"], val_scores, thr["threshold"], va["group"])}
            if args.final and len(te):
                te_scores = scam_probability(model, te["text"])
                entry["test"] = score_report(te["y"], te_scores, thr["threshold"], te["hn"],
                                             te["group"])
                entry["test_per_class_detection_M2"] = per_class_detection(
                    te["y"], te["scam_class"], te_scores, thr["threshold"], te["group"])
            report["variants"][name] = entry
    except InsufficientCampaignsError as exc:
        sys.exit(f"Cannot train: {exc}")
    if args.final and not len(te):
        report["test_skipped"] = "test split is empty"
        print("WARNING: --final given but the test split is empty.", file=sys.stderr)
    elif args.final and te["y"].nunique() < 2:
        report["test_note"] = ("test split has only one class: PR-AUC and recall-at-FPR are "
                               "undefined; per-class recall (M2) and false-alarm rates still are")
        print(f"WARNING: {report['test_note']}", file=sys.stderr)

    primary = models[PRIMARY]
    primary_thr = report["variants"][PRIMARY]["threshold_choice"]["threshold"]
    real_pr_auc = report["variants"][PRIMARY]["val"]["at_threshold"].get("pr_auc")
    report["permutation_test"] = (permutation_test(tr, va, real_pr_auc, args.permutations)
                                  if real_pr_auc is not None and args.permutations > 0 else {})
    report["latency_primary"] = latency_ms(lambda xs: scam_probability(primary, xs),
                                           va["text"].tolist())

    scams_tr = tr[tr["y"] == 1]
    if scams_tr["scam_class"].nunique() >= 2:
        types = fit_type_classifier(scams_tr["text"], scams_tr["scam_class"], seed=SEED)
        type_report = {"note": "oracle = per-class metrics on GOLD scams, assuming perfect "
                               "detection (optimistic). type_accuracy_given_detected = accuracy "
                               "only among scams the detector flagged (conditional). "
                               "detected_and_correct_share = share of ALL gold scams that were "
                               "both detected and typed correctly (the true end-to-end number)."}
        for split_name, d in [("val", va)] + ([("test", te)] if args.final else []):
            gold = d[d["y"] == 1]
            if not len(gold):
                continue
            pred_types = list(types.predict(gold["text"].tolist()))
            detected = scam_probability(primary, gold["text"]) >= primary_thr
            type_report[split_name] = {
                "oracle": per_class_report(gold["scam_class"].tolist(), pred_types),
                "type_accuracy_given_detected": (
                    float(np.mean(np.array(pred_types)[detected] ==
                                  gold["scam_class"].to_numpy()[detected]))
                    if detected.any() else None),
                "detected_and_correct_share": float(np.mean(
                    detected & (np.array(pred_types) == gold["scam_class"].to_numpy()))),
                "detected_share": float(detected.mean()),
            }
        report["scam_type"] = type_report

    (out / "models").mkdir(parents=True, exist_ok=True)
    joblib.dump(primary, out / "models" / f"{tag}.joblib")
    write_json(out / "models" / f"{tag}.json",
               {"variant": PRIMARY, "threshold": report["variants"][PRIMARY]["threshold_choice"],
                **prov})
    try:
        print(write_json(dst, report, final=args.final, overwrite_final=args.overwrite_final))
    except FileExistsError as exc:
        sys.exit(str(exc))
    print(f"Saved {dst}")


if __name__ == "__main__":
    main()
