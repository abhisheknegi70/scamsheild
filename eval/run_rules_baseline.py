"""Baseline (1): rules only. Evaluates the v0 pipeline on one split of a labelled CSV.

Usage:
    uv run python eval/run_rules_baseline.py data/labelled/core_split.csv --split val

Outputs a JSON report in reports/ named with the ruleset version and config
fingerprint, so every number traces back to exact rules and config.

Scoring choices (state them in the report):
  * "scam" prediction = risk_level in {suspicious, high}; "legit" = low.
  * insufficient_info = ABSTAIN: counted separately, excluded from precision/recall,
    and reported as an abstention rate per true label. (A system that abstains on
    everything would otherwise look perfect on precision.)
  * Also reported: "abstain counted as legit", the pessimistic view for recall.
  * Hard negatives (hard_negative=1) get their own false-positive rate with CI.
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

import pandas as pd

from scamshield.analysers.rules import load_ruleset
from scamshield.config import load_yaml, repo_root
from scamshield.evaluation.metrics import binary_report, per_class_report, wilson_interval
from scamshield.evaluation.report import per_class_detection, provenance, write_json
from scamshield.evaluation.thresholds import upper95
from scamshield.fusion import noisy_or
from scamshield.pipeline import analyze
from scamshield.schemas import AnalyzeRequest


def legit_discount_effect(out: pd.DataFrame) -> dict:
    """How often does legit evidence (e.g. one official link) pull a result below
    'suspicious' that the scam signals alone would have flagged? Reported per true label:
    flips on true scams are missed scams caused by the discount; flips on legit messages
    are false alarms it prevented. Decision recorded 2026-12-24: measure before changing."""
    suspicious_min = load_yaml("config/thresholds.yaml")["suspicious_min"]
    flipped = (out["has_legit"] & (out["undiscounted"] >= suspicious_min)
               & ~out["level"].isin(["suspicious", "high"]))
    result = {"suspicious_min": suspicious_min}
    for label, grp in out.groupby("label"):
        k, n = int(flipped[grp.index].sum()), len(grp)
        result[label] = {"n": n, "with_legit_evidence": int(grp["has_legit"].sum()),
                         "flipped_below_suspicious": k, "rate": k / n if n else float("nan"),
                         "rate_ci95": wilson_interval(k, n)}
    return result


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("csv")
    ap.add_argument("--split", default="val", choices=["train", "val", "test"])
    ap.add_argument("--out-dir", default=str(repo_root()),
                    help="where reports/ is written (default: repo root)")
    ap.add_argument("--overwrite-final", action="store_true")
    args = ap.parse_args()
    if args.split == "test":
        print("WARNING: test split. Use it once, after all tuning is frozen on val.")

    df = pd.read_csv(args.csv, dtype=str).fillna("")
    df = df[df["split"] == args.split].reset_index(drop=True)
    if df.empty:
        raise SystemExit(f"No rows in split {args.split}")

    rows = []
    for r in df.itertuples():
        res = analyze(AnalyzeRequest(text=r.text or None, url=getattr(r, "url", "") or None))
        rows.append({
            "id": r.id, "label": r.label, "scam_class": r.scam_class,
            "hard_negative": getattr(r, "hard_negative", "0") == "1",
            "level": res.risk_level, "score": res.risk_score,
            "top_type": res.scam_types[0].type if res.scam_types else "none",
            # For the Phase 4 decision on the legit discount (see docs/phase3_notes.md):
            "has_legit": any(e.direction == "legit" for e in res.evidence),
            "undiscounted": noisy_or([e.weight for e in res.evidence if e.direction == "scam"]),
        })
    out = pd.DataFrame(rows)
    out["y"] = (out["label"] == "scam").astype(int)
    answered = out[out["level"] != "insufficient_info"]
    pred = answered["level"].isin(["suspicious", "high"]).astype(int)

    report = {
        "baseline": "rules_only_v0",
        "ruleset_version": load_ruleset().version,
        **provenance(args.csv, seed=0, script=__file__),
        "split": args.split,
        "n": len(out),
        "level_counts": out["level"].value_counts().to_dict(),
        "abstention_rate_by_label": out.groupby("label")["level"]
            .apply(lambda s: float((s == "insufficient_info").mean())).to_dict(),
        "answered_only": binary_report(answered["y"], pred, answered["score"]),
        "abstain_as_legit": binary_report(
            out["y"], out["level"].isin(["suspicious", "high"]).astype(int), out["score"]),
    }
    groups = df["group"] if "group" in df.columns else df["id"]
    hn_mask = out["hard_negative"].to_numpy()
    if hn_mask.any():
        flagged = out["level"].isin(["suspicious", "high"]).to_numpy()
        report["hard_negatives"] = binary_report(out["y"][hn_mask], flagged[hn_mask].astype(int))
        # M1 at campaign level, like the ML baselines (review round 3): templated hard
        # negatives are few pieces of evidence, however many rows they have.
        camps = groups.to_numpy()[hn_mask]
        k_camp = len(set(camps[flagged[hn_mask]]))
        report["hard_negatives"].update({
            "campaigns": len(set(camps)), "campaigns_with_false_alarm": k_camp,
            "campaign_fpr_upper95": upper95(k_camp, len(set(camps)))})
    report["legit_discount_effect"] = legit_discount_effect(out)
    # Metric M2 for the rules baseline too: detection recall per scam class, with campaign
    # counts (groups from make_splits; each row is its own campaign if absent).
    detected = out["level"].isin(["suspicious", "high"]).astype(float)
    report["per_class_detection_M2"] = per_class_detection(
        out["y"], out["scam_class"], detected, 0.5, groups.to_numpy())
    scams = out[out["y"] == 1]
    if len(scams):
        report["scam_type_top1_on_true_scams"] = per_class_report(
            scams["scam_class"].tolist(), scams["top_type"].tolist())
        report["scam_type_note"] = ("oracle: scam type measured on gold scams only, whatever "
                                    "the detection outcome (optimistic)")

    # Data, config and code hashes in the name: different datasets or code never collide
    # (review finding repro_security-3). Test-split reports are never silently overwritten.
    dst = Path(args.out_dir) / "reports" / (
        f"rules_v0_{args.split}_{report['ruleset_version']}_{report['data_sha256']}_"
        f"{report['config_fingerprint']}_{report['code_fingerprint']}.json")
    try:
        print(write_json(dst, report, final=args.split == "test",
                         overwrite_final=args.overwrite_final))
    except FileExistsError as exc:
        sys.exit(str(exc))
    print(f"Saved {dst}")


if __name__ == "__main__":
    main()
