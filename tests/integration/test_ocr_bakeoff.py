"""The OCR bake-off script runs end to end on SYNTHETIC images (mechanics only)."""

import json
import subprocess
import sys
from pathlib import Path

from tests.fixtures_images import SCAM_LINES, render_text

ROOT = Path(__file__).resolve().parents[2]


def test_bakeoff_reports_error_rates_and_verdict_agreement(tmp_path):
    data = tmp_path / "ocr_eval"
    data.mkdir()
    (data / "kyc.png").write_bytes(render_text())
    (data / "kyc.txt").write_text("\n".join(SCAM_LINES), encoding="utf-8")
    lunch = ["Shall we meet for lunch at 1 tomorrow?"]
    (data / "lunch.png").write_bytes(render_text(lunch))
    (data / "lunch.txt").write_text(lunch[0], encoding="utf-8")
    (data / "broken.png").write_bytes(b"not an image")
    (data / "broken.txt").write_text("x", encoding="utf-8")
    out = tmp_path / "out"
    proc = subprocess.run([sys.executable, str(ROOT / "eval/ocr_bakeoff.py"), str(data),
                           "--out-dir", str(out)], capture_output=True, text=True, cwd=ROOT,
                          check=False)
    assert proc.returncode == 0, proc.stderr[-1500:]
    saved = Path(proc.stdout.strip().splitlines()[-1].removeprefix("Saved "))
    report = json.loads(saved.read_text(encoding="utf-8"))
    r = report["engines"]["rapidocr"]
    assert r["n"] == 2 and 0 <= r["cer_mean"] <= 1 and 0 <= r["verdict_agreement"] <= 1
    assert r["link_recall"] is not None
    assert report["skipped"] and report["skipped"][0]["image"] == "broken.png"
    assert saved.parent == out / "reports"


def test_bakeoff_counts_failed_reads_instead_of_crashing(tmp_path, monkeypatch):
    import importlib.util

    from scamshield.ocr import OcrUnavailable
    spec = importlib.util.spec_from_file_location("ocr_bakeoff", ROOT / "eval/ocr_bakeoff.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    data = tmp_path / "d"
    data.mkdir()
    (data / "a.png").write_bytes(render_text())
    (data / "a.txt").write_text("\n".join(SCAM_LINES), encoding="utf-8")

    def boom(*a, **k):
        raise OcrUnavailable("took too long")
    monkeypatch.setattr(mod, "run_ocr", boom)
    monkeypatch.setattr(sys, "argv", ["ocr_bakeoff.py", str(data), "--out-dir", str(tmp_path / "o")])
    mod.main()
    report = json.loads(next((tmp_path / "o" / "reports").glob("*.json")).read_text("utf-8"))
    r = report["engines"]["rapidocr"]
    assert r["failures"] == 1 and r["verdict_agreement"] == 0.0 and r["cer_mean"] is None
