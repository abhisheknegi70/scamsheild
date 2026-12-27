"""Baseline (3): lexical URL features + gradient boosting, split by REGISTERED DOMAIN.

Usage:
    uv run python eval/train_url_baseline.py data/labelled/urls.csv [--final]

Input CSV columns: url, label (scam|legit), optional hard_negative (1/0), optional
synthetic (1/0). Rows sharing a registered domain never cross train/val/test, otherwise
the model can memorise domains instead of learning lexical patterns. Defanged URLs
(hxxp, [.]) are refanged before parsing; URLs a browser would reject are grouped by a
lenient host guess and counted in the report (`parse_failed`).
Same protocol as the text baseline: threshold on val by cost, test only with --final.
"""

from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

import numpy as np
import pandas as pd
from ada_url import URL as WhatwgURL
from sklearn.metrics import average_precision_score

from scamshield.analysers.url_features import _registered
from scamshield.config import load_yaml, repo_root
from scamshield.evaluation.report import (
    latency_ms,
    provenance,
    refuse_existing_final,
    score_report,
    write_json,
)
from scamshield.evaluation.splits import assign_splits
from scamshield.evaluation.thresholds import choose_threshold
from scamshield.models.url_lexical import (
    FEATURE_NAMES,
    NON_WEB_SCHEMES,
    featurise,
    fit_url_model,
    host_prefix,
    lenient_host,
    to_parsable,
)

SEED = 42


def registered_domain(url: str) -> tuple[str, bool]:
    """(grouping key, parsed_ok). Unparseable URLs fall back to a lenient host guess."""
    scheme = re.match(r"^\s*([a-zA-Z][a-zA-Z0-9+.-]*):", url)
    if scheme and scheme.group(1).lower() in NON_WEB_SCHEMES:
        return "non-web:" + scheme.group(1).lower(), False  # mailto:, tel:, upi: ...
    try:
        parsed = (WhatwgURL(to_parsable(url)).hostname or "").lower()
        host = host_prefix(parsed)
        ok = bool(host) and host == parsed  # characters dropped -> not a clean parse
    except ValueError:
        host, ok = lenient_host(url), False
    if not host or host in ("http", "https", "hxxp", "hxxps"):
        return "unparseable:" + url.strip()[:40], False
    return (_registered(host) or host), ok


def permutation_test(tr, va, real_pr_auc: float, n_perm: int) -> dict:
    rng = np.random.default_rng(SEED)
    dom_label = tr.groupby("domain")["y"].agg(lambda s: int(s.mean() >= 0.5))  # campaign majority label
    doms = dom_label.index.to_numpy()
    nulls = []
    for _ in range(n_perm):
        mapping = dict(zip(doms, rng.permutation(dom_label.to_numpy()), strict=True))
        y_perm = tr["domain"].map(mapping).to_numpy()
        if len(np.unique(y_perm)) < 2:
            continue
        m = fit_url_model(tr["url"], y_perm, seed=SEED)
        nulls.append(float(average_precision_score(va["y"],
                                                   m.predict_proba(featurise(va["url"]))[:, 1])))
    if not nulls:
        return {"note": "not enough domains to permute"}
    arr = np.array(nulls)
    return {"n_permutations": len(nulls), "shuffled_at": "registered-domain level",
            "null_mean_pr_auc": float(arr.mean()),
            "null_95th_pct_pr_auc": float(np.percentile(arr, 95)),
            "real_pr_auc": real_pr_auc,
            "p_value": float((1 + (arr >= real_pr_auc).sum()) / (1 + len(arr))),
            "val_prevalence": float(va["y"].mean())}


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("csv")
    ap.add_argument("--final", action="store_true")
    ap.add_argument("--overwrite-final", action="store_true")
    ap.add_argument("--permutations", type=int, default=30)
    ap.add_argument("--out-dir", default=str(repo_root()))
    args = ap.parse_args()

    df = pd.read_csv(args.csv, dtype=str).fillna("")
    if not {"url", "label"} <= set(df.columns):
        sys.exit("Need columns: url, label")
    df = df[df["label"].isin(["scam", "legit"]) & (df["url"].str.strip() != "")]
    df = df.drop_duplicates("url").reset_index(drop=True)
    df["y"] = (df["label"] == "scam").astype(int)
    df["hn"] = (df["hard_negative"].eq("1") if "hard_negative" in df.columns
                else pd.Series(False, index=df.index))  # column is optional
    keys = df["url"].map(registered_domain)
    df["domain"] = [k for k, _ in keys]
    df["parse_failed"] = [not ok for _, ok in keys]
    groups = pd.factorize(df["domain"])[0]
    df["split"] = assign_splits((df["label"] + ":" + df["hn"].astype(str)).tolist(),
                                groups.tolist(), seed=SEED)
    if "synthetic" in df:
        synth_domains = set(df.loc[df["synthetic"] == "1", "domain"])
        df.loc[df["domain"].isin(synth_domains), "split"] = "train"
    tr, va, te = (df[df["split"] == s] for s in ("train", "val", "test"))
    if tr["y"].nunique() < 2 or va["y"].nunique() < 2:
        sys.exit("Train and validation must each contain scam and legit URLs.")

    shared = set(tr["domain"]) & (set(va["domain"]) | set(te["domain"]))
    if shared:
        sys.exit(f"Internal error: registered domains cross splits: {sorted(shared)[:5]}")
    for part, d in (("val", va), ("test", te)):
        if not d["hn"].any():
            print(f"WARNING: {part} has no hard-negative URLs; metric M1 cannot be checked there.",
                  file=sys.stderr)

    costs = load_yaml("config/costs.yaml")
    prov = provenance(args.csv, SEED, script=__file__)
    tag = f"url_{prov['data_sha256']}_{prov['config_fingerprint']}_{prov['code_fingerprint']}"
    dst = Path(args.out_dir) / "reports" / f"ml_{tag}{'_final' if args.final else ''}.json"
    try:  # before training: a refused run must leave nothing behind
        refuse_existing_final(dst, args.final, args.overwrite_final)
    except FileExistsError as exc:
        sys.exit(str(exc))
    if args.final:  # the test set may have been used before with DIFFERENT code: say so
        earlier = sorted(p.name for p in (Path(args.out_dir) / "reports").glob(
            f"ml_url_{prov['data_sha256']}_{prov['config_fingerprint']}_*_final.json")
            if p != dst)
        if earlier:
            print("WARNING: the test split was already evaluated for this data and config "
                  f"with other code: {earlier}. Report every test evaluation in the viva.",
                  file=sys.stderr)
    model = fit_url_model(tr["url"], tr["y"], seed=SEED)
    val_scores = model.predict_proba(featurise(va["url"]))[:, 1]
    thr = choose_threshold(va["y"], val_scores, costs["cost_false_negative"],
                           costs["cost_false_positive"], va["hn"],
                           costs.get("max_hard_negative_fpr"), groups=va["domain"])
    if thr["feasible"] is not True or thr["degenerate"]:
        print(f"WARNING: {thr.get('note', 'threshold not proven')}", file=sys.stderr)
    report = {
        "baseline": "url_lexical_hgb", **prov, "features": FEATURE_NAMES,
        "split_by": "registered_domain",
        "sizes": {s: {"n": len(d), "scam": int(d["y"].sum()),
                      "domains": int(d["domain"].nunique()),
                      "hard_negatives": int(d["hn"].sum()),
                      "parse_failed": int(d["parse_failed"].sum()),
                      "parse_failed_scam": int((d["parse_failed"] & (d["y"] == 1)).sum())}
                  for s, d in (("train", tr), ("val", va), ("test", te))},
        "threshold_choice": thr,
        "val": score_report(va["y"], val_scores, thr["threshold"], va["hn"], va["domain"]),
        "latency": latency_ms(lambda xs: model.predict_proba(featurise(xs)), va["url"].tolist()),
    }
    real = report["val"]["at_threshold"].get("pr_auc")
    report["permutation_test"] = (permutation_test(tr, va, real, args.permutations)
                                  if real is not None and args.permutations > 0 else {})
    if args.final and len(te):
        report["test"] = score_report(te["y"], model.predict_proba(featurise(te["url"]))[:, 1],
                                      thr["threshold"], te["hn"], te["domain"])
        if te["y"].nunique() < 2:
            report["test_note"] = "test split has only one class: PR-AUC is undefined"
            print(f"WARNING: {report['test_note']}", file=sys.stderr)
    elif args.final:
        report["test_skipped"] = "test split is empty"
        print("WARNING: --final given but the test split is empty.", file=sys.stderr)
    try:
        print(write_json(dst, report, final=args.final, overwrite_final=args.overwrite_final))
    except FileExistsError as exc:
        sys.exit(str(exc))
    print(f"Saved {dst}")


if __name__ == "__main__":
    main()
