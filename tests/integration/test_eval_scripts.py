"""The evaluation scripts run end to end on a tiny fixture CSV (mechanics only, not results).

All outputs go to a temporary --out-dir: tests never write to or delete from the real
reports/ or models/ folders (review finding repro_security-3).
"""

import json
import subprocess
import sys
from pathlib import Path

import pandas as pd

ROOT = Path(__file__).resolve().parents[2]

FIXTURE = [
    ("f1", "Pay registration fee Rs 999 to confirm your internship", "scam", "internship_fee", "0", "0"),
    ("f2", "Pay registration fee Rs 499 to confirm your internship", "scam", "internship_fee", "0", "0"),
    ("f3", "Your KYC is expired, click link to update or account blocked", "scam", "bank_kyc", "0", "0"),
    ("f4", "Your OTP is 123456. Do not share it with anyone.", "legit", "none", "1", "0"),
    ("f5", "Your parcel was delivered today. Thanks for shopping", "legit", "none", "1", "0"),
    ("f6", "Enter your UPI PIN to receive Rs 2000 cashback", "scam", "upi_collect", "0", "1"),
] * 4


def _strict_json(text: str):
    def reject(const):
        raise ValueError(f"non-standard JSON constant {const}")
    return json.loads(text, parse_constant=reject)


def test_make_splits_then_rules_baseline(tmp_path):
    src = tmp_path / "core.csv"
    cols = ("id", "text", "label", "scam_class", "hard_negative", "synthetic")
    rows = [{**dict(zip(cols, r, strict=True)), "id": f"{r[0]}-{i}", "text": f"{r[1]} ref {i}",
             "url": ""} for i, r in enumerate(FIXTURE)]
    pd.DataFrame(rows).to_csv(src, index=False)
    dst = tmp_path / "core_split.csv"
    subprocess.run([sys.executable, str(ROOT / "eval/make_splits.py"), str(src), str(dst)],
                   check=True, capture_output=True, text=True)
    out = pd.read_csv(dst, dtype=str)
    assert set(out.loc[out["synthetic"] == "1", "split"]) == {"train"}
    assert b"\r\n" not in dst.read_bytes()  # LF on every OS

    out_dir = tmp_path / "out"
    proc = subprocess.run([sys.executable, str(ROOT / "eval/run_rules_baseline.py"), str(dst),
                           "--split", "train", "--out-dir", str(out_dir)],
                          check=True, capture_output=True, text=True)
    saved = Path(proc.stdout.strip().splitlines()[-1].removeprefix("Saved "))
    assert saved.parent == out_dir / "reports" and saved.exists()
    report = _strict_json(saved.read_text(encoding="utf-8"))
    assert report["baseline"] == "rules_only_v0"
    assert report["data_sha256"] in saved.name and report["code_fingerprint"] in saved.name
    assert "answered_only" in report and "abstention_rate_by_label" in report
    effect = report["legit_discount_effect"]
    assert {"scam", "legit"} <= set(effect) and "flipped_below_suspicious" in effect["scam"]
    hn = report["hard_negatives"]
    assert {"campaigns", "campaign_fpr_upper95"} <= set(hn)  # M1 like-for-like with ML
    assert "oracle" in report["scam_type_note"]
    m2 = report["per_class_detection_M2"]
    assert {"internship_fee", "bank_kyc", "upi_collect"} & set(m2)
    assert all("campaigns" in v and "recall_wilson_ci95" in v for v in m2.values())
