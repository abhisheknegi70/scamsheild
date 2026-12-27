"""The ML baseline scripts run end to end on SYNTHETIC fixtures (mechanics only).

Everything is written to a temporary --out-dir; the real reports/ and models/ folders
are never touched.
"""

import json
import subprocess
import sys
from pathlib import Path

import pandas as pd
import pytest

from tests.fixtures_synthetic import message_rows, url_rows

ROOT = Path(__file__).resolve().parents[2]


def _run(*args) -> subprocess.CompletedProcess:
    return subprocess.run([sys.executable, *map(str, args)], capture_output=True, text=True,
                          cwd=ROOT, check=False)  # callers assert on returncode


def _strict_json(path: Path):
    def reject(const):
        raise ValueError(f"non-standard JSON constant {const}")
    return json.loads(path.read_text(encoding="utf-8"), parse_constant=reject)


def _saved(proc) -> Path:
    return Path(proc.stdout.strip().splitlines()[-1].removeprefix("Saved "))


def _split_fixture(tmp_path) -> Path:
    src, dst = tmp_path / "core.csv", tmp_path / "core_split.csv"
    pd.DataFrame(message_rows(n_per_template=6)).to_csv(src, index=False)
    proc = _run(ROOT / "eval/make_splits.py", src, dst)
    assert proc.returncode == 0, proc.stderr
    return dst


def test_text_baseline_script_full_report_and_final_protection(tmp_path):
    dst = _split_fixture(tmp_path)
    out = tmp_path / "out"
    proc = _run(ROOT / "eval/train_text_baseline.py", dst, "--final", "--permutations", "3",
                "--out-dir", out)
    assert proc.returncode == 0, proc.stderr[-2000:]
    path = _saved(proc)
    assert path.parent == out / "reports" and path.name.endswith("_final.json")
    report = _strict_json(path)  # strictly valid JSON (no NaN/Infinity)
    for key in ("data_sha256", "config_fingerprint", "code_fingerprint", "versions"):
        assert key in report and report["code_fingerprint"] in path.name
    assert set(report["variants"]) >= {"logreg_word+char", "linsvm_word+char", "logreg_masked"}
    primary = report["variants"]["logreg_word+char"]
    assert "campaigns" in primary["val"] and "note_on_intervals" in primary["val"]
    assert "val_per_class_detection_M2" in primary and "test_per_class_detection_M2" in primary
    perm = report["permutation_test"]
    assert perm["n_permutations"] >= 1 and "p_value" in perm and "does NOT" in perm["note"]
    assert "oracle" in report["scam_type"]["note"] and "val" in report["scam_type"]
    assert {"val", "test"} <= set(report["leakage_report"])
    assert any(p.suffix == ".joblib" for p in (out / "models").iterdir())
    assert not list((ROOT / "reports").glob(path.name))  # nothing written to the real folder

    again = _run(ROOT / "eval/train_text_baseline.py", dst, "--final", "--permutations", "0",
                 "--out-dir", out)
    assert again.returncode != 0 and "already evaluated" in again.stderr


def test_text_baseline_refuses_synthetic_rows_outside_train(tmp_path):
    dst = _split_fixture(tmp_path)
    df = pd.read_csv(dst, dtype=str)
    df.loc[df["split"] == "val", "synthetic"] = "1"
    df.to_csv(dst, index=False)
    proc = _run(ROOT / "eval/train_text_baseline.py", dst, "--out-dir", tmp_path / "o")
    assert proc.returncode != 0 and "Synthetic rows found outside TRAIN" in proc.stderr


def test_text_baseline_requires_split_columns(tmp_path):
    src = tmp_path / "raw.csv"
    pd.DataFrame(message_rows(n_per_template=2)).to_csv(src, index=False)
    proc = _run(ROOT / "eval/train_text_baseline.py", src, "--out-dir", tmp_path / "o")
    assert proc.returncode != 0 and "make_splits" in proc.stderr


def test_text_baseline_single_scam_campaign_gives_clear_error(tmp_path):
    dst = _split_fixture(tmp_path)
    df = pd.read_csv(dst, dtype=str)
    scam_train = (df["split"] == "train") & (df["label"] == "scam")
    df.loc[scam_train, "group"] = "only-one-campaign"
    df.to_csv(dst, index=False)
    proc = _run(ROOT / "eval/train_text_baseline.py", dst, "--permutations", "0",
                "--out-dir", tmp_path / "o")
    assert proc.returncode != 0 and "independent campaign" in proc.stderr


def test_text_baseline_without_hard_negative_column(tmp_path):
    dst = _split_fixture(tmp_path)
    pd.read_csv(dst, dtype=str).drop(columns=["hard_negative"]).to_csv(dst, index=False)
    proc = _run(ROOT / "eval/train_text_baseline.py", dst, "--permutations", "0",
                "--out-dir", tmp_path / "o")
    assert proc.returncode == 0, proc.stderr[-1500:]


@pytest.mark.parametrize("final", [False, True])
def test_url_baseline_splits_by_registered_domain(tmp_path, final):
    src = tmp_path / "urls.csv"
    rows = url_rows()
    rows += [{"url": f"https://www.site0.com/p{i}", "label": "legit", "hard_negative": "0"}
             for i in range(5)]
    # Defanged and malformed URLs of one host must group with that host, not each other.
    rows += [{"url": "hxxps://site1[.]com/x", "label": "legit", "hard_negative": "0"},
             {"url": "http://site1.com|/bad", "label": "legit", "hard_negative": "0"}]
    pd.DataFrame(rows).drop(columns=["hard_negative"]).to_csv(src, index=False)  # optional col
    out = tmp_path / "out"
    proc = _run(ROOT / "eval/train_url_baseline.py", src, "--permutations", "3",
                "--out-dir", out, *(["--final"] if final else []))
    assert proc.returncode == 0, proc.stderr[-2000:]
    report = _strict_json(_saved(proc))
    assert report["split_by"] == "registered_domain"
    assert ("test" in report) == final
    assert "p_value" in report["permutation_test"]
    assert sum(s["parse_failed"] for s in report["sizes"].values()) >= 1


def test_refused_final_run_leaves_model_files_untouched(tmp_path):
    dst = _split_fixture(tmp_path)
    out = tmp_path / "out"
    first = _run(ROOT / "eval/train_text_baseline.py", dst, "--final", "--permutations", "0",
                 "--out-dir", out)
    assert first.returncode == 0, first.stderr[-1500:]
    before = {p.name: p.stat().st_mtime_ns for p in (out / "models").iterdir()}
    again = _run(ROOT / "eval/train_text_baseline.py", dst, "--final", "--permutations", "0",
                 "--out-dir", out)
    assert again.returncode != 0 and "already evaluated" in again.stderr
    assert {p.name: p.stat().st_mtime_ns for p in (out / "models").iterdir()} == before


def test_final_with_empty_or_one_class_test_is_reported_not_silent(tmp_path):
    dst = _split_fixture(tmp_path)
    df = pd.read_csv(dst, dtype=str)
    one_class = tmp_path / "one_class.csv"
    df[~((df["split"] == "test") & (df["label"] == "legit"))].to_csv(one_class, index=False)
    proc = _run(ROOT / "eval/train_text_baseline.py", one_class, "--final", "--permutations", "0",
                "--out-dir", tmp_path / "o1")
    assert proc.returncode == 0, proc.stderr[-1500:]
    report = _strict_json(_saved(proc))
    assert "test_note" in report and "only one class" in proc.stderr
    assert "test_per_class_detection_M2" in report["variants"]["logreg_word+char"]
    assert "detected_and_correct_share" in report["scam_type"]["val"]

    empty = tmp_path / "empty_test.csv"
    df[df["split"] != "test"].to_csv(empty, index=False)
    proc2 = _run(ROOT / "eval/train_text_baseline.py", empty, "--final", "--permutations", "0",
                 "--out-dir", tmp_path / "o2")
    assert proc2.returncode == 0 and "test split is empty" in proc2.stderr
    assert _strict_json(_saved(proc2))["test_skipped"] == "test split is empty"


def test_unproven_threshold_warns_on_console(tmp_path):
    dst = _split_fixture(tmp_path)
    proc = _run(ROOT / "eval/train_text_baseline.py", dst, "--permutations", "0",
                "--out-dir", tmp_path / "o")
    assert proc.returncode == 0
    report = _strict_json(_saved(proc))
    thr = report["variants"]["logreg_word+char"]["threshold_choice"]
    # The fixture's validation split has hard negatives from a single campaign, so a 3%
    # ceiling cannot be proven: this must be reported, loudly, with a usable threshold.
    assert thr["n_hard_negative_campaigns"] >= 1
    assert thr["feasible"] is False and "UNPROVEN" in thr["note"]
    assert "WARNING" in proc.stderr and thr["threshold"] != "inf"


def test_warns_when_test_split_was_used_before_with_other_code(tmp_path):
    from scamshield.config import config_fingerprint
    from scamshield.evaluation.report import content_sha256
    dst = _split_fixture(tmp_path)
    out = tmp_path / "out"
    (out / "reports").mkdir(parents=True)
    earlier = (out / "reports" /
               f"ml_text_{content_sha256(dst)}_{config_fingerprint()}_deadbeef0000_final.json")
    earlier.write_text("{}", encoding="utf-8")  # an earlier test evaluation with other code
    proc = _run(ROOT / "eval/train_text_baseline.py", dst, "--final", "--permutations", "0",
                "--out-dir", out)
    assert proc.returncode == 0, proc.stderr[-1500:]
    assert "already evaluated for this data and config with other code" in proc.stderr
    assert earlier.name in proc.stderr
