"""Assign leakage-aware train/val/test splits to a labelled CSV.

Usage:
    uv run python eval/make_splits.py data/labelled/core.csv data/labelled/core_split.csv

Rules enforced:
  * rows with synthetic=1 are forced into TRAIN (never val/test);
  * near-duplicates (after entity masking) share a group and never cross splits;
  * a leakage report is printed for val and test against train.
"""

from __future__ import annotations

import json
import sys

import pandas as pd

from scamshield.evaluation.splits import assign_splits, leakage_report, near_duplicate_groups

SEED = 42


def main(src: str, dst: str) -> None:
    df = pd.read_csv(src, dtype=str).fillna("")
    required = {"id", "text", "label", "scam_class", "synthetic"}
    missing = required - set(df.columns)
    if missing:
        sys.exit(f"Missing columns: {sorted(missing)}")
    before = len(df)
    df = df.drop_duplicates(subset=["text"]).reset_index(drop=True)
    print(f"Exact duplicates removed: {before - len(df)}")

    df["group"] = near_duplicate_groups(df["text"].tolist())
    # Stratify on hard_negative too, so validation and test get hard negatives (metric M1
    # cannot be checked without them). Review finding methodology-2.
    hn = df["hard_negative"] if "hard_negative" in df.columns else "0"
    strat = df["label"] + ":" + df["scam_class"] + ":" + hn
    df["split"] = assign_splits(strat.tolist(), df["group"].tolist(), seed=SEED)
    # Synthetic rows (and their whole group) go to train only.
    synth_groups = set(df.loc[df["synthetic"] == "1", "group"])
    df.loc[df["group"].isin(synth_groups), "split"] = "train"

    print(df.groupby(["split", "label"]).size().to_string())
    if "hard_negative" in df.columns:
        for part in ("val", "test"):
            n_groups = df.loc[(df["split"] == part) & (df["hard_negative"] == "1"), "group"].nunique()
            print(f"{part}: {n_groups} hard-negative campaign(s)")
            if n_groups == 0:
                print(f"WARNING: {part} has no hard negatives; metric M1 cannot be checked there. "
                      "Collect more hard-negative campaigns (see labelling guidelines).")
    train = df.loc[df["split"] == "train", "text"].tolist()
    for part in ("val", "test"):
        rep = leakage_report(train, df.loc[df["split"] == part, "text"].tolist())
        print(part, json.dumps(rep, indent=1))
    df.to_csv(dst, index=False, lineterminator="\n")  # same bytes on Windows and Linux
    print(f"Wrote {dst}")


if __name__ == "__main__":
    if len(sys.argv) != 3:
        sys.exit(__doc__)
    main(sys.argv[1], sys.argv[2])
