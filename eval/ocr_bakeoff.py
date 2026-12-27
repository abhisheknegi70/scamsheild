"""OCR bake-off: how well does OCR read real screenshots, and does it change the verdict?

Usage:
    uv run python eval/ocr_bakeoff.py data/ocr_eval/ [--out-dir DIR]

Input folder: pairs of files with the same name, e.g.
    kyc_01.png  +  kyc_01.txt   (hand-typed transcription of exactly what the image shows)
Use REAL screenshots (WhatsApp/SMS, low quality is the point) with personal details
removed BEFORE saving. Synthetic rendered text overstates OCR quality; never report it.

Per engine (RapidOCR always; Tesseract only if installed) it reports:
  * CER / WER: character / word error rate after light normalisation (case, spacing);
  * latency per image on this machine;
  * VERDICT AGREEMENT: share of images where analysing the OCR text gives the same
    risk level as analysing the transcription. This is the number that matters for the
    product: an OCR error that does not change the verdict is harmless.
  * link recall: share of links in the transcription that survive OCR exactly.
"""

from __future__ import annotations

import argparse
import hashlib
import re
import shutil
import sys
import time
from pathlib import Path

import numpy as np
from rapidfuzz.distance import Levenshtein

from scamshield.config import repo_root
from scamshield.entities import extract
from scamshield.evaluation.report import code_fingerprint, versions, write_json
from scamshield.normalise import clean
from scamshield.ocr import (
    ImageRejected,
    OcrUnavailable,
    load_image_safely,
    load_ocr_config,
    run_ocr,
)
from scamshield.pipeline import analyze
from scamshield.schemas import AnalyzeRequest

IMAGE_EXT = {".png", ".jpg", ".jpeg", ".webp"}


def norm(text: str) -> str:
    return re.sub(r"\s+", " ", clean(text)).strip().lower()


def error_rates(truth: str, hyp: str) -> tuple[float, float]:
    t, h = norm(truth), norm(hyp)
    cer = Levenshtein.distance(t, h) / max(1, len(t))
    tw, hw = t.split(), h.split()
    wer = Levenshtein.distance(tw, hw) / max(1, len(tw))
    return cer, wer


def verdict(text: str) -> str:
    if not text.strip():
        return "insufficient_info"
    return analyze(AnalyzeRequest(text=text[:5000])).risk_level


def tesseract_reader():
    """Return a reader function if Tesseract (binary + pytesseract) is installed, else None."""
    if shutil.which("tesseract") is None:
        return None
    try:
        import pytesseract
    except ImportError:
        return None
    return lambda rgb: pytesseract.image_to_string(rgb)


def folder_hash(pairs: list[tuple[Path, Path]]) -> str:
    h = hashlib.sha256()
    for img, txt in pairs:
        h.update(img.name.encode())
        h.update(img.read_bytes())
        h.update(txt.read_bytes().replace(b"\r\n", b"\n"))
    return h.hexdigest()[:12]


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("folder")
    ap.add_argument("--out-dir", default=str(repo_root()))
    args = ap.parse_args()
    folder = Path(args.folder)
    pairs = sorted((p, p.with_suffix(".txt")) for p in folder.iterdir()
                   if p.suffix.lower() in IMAGE_EXT and p.with_suffix(".txt").exists())
    if not pairs:
        sys.exit(f"No image+transcription pairs found in {folder} (e.g. kyc_01.png + kyc_01.txt).")

    cfg = load_ocr_config()
    engines = {"rapidocr": lambda rgb: run_ocr(rgb, cfg).text}
    tess = tesseract_reader()
    if tess is not None:
        engines["tesseract"] = tess
    report = {"n_images": len(pairs), "data_sha256": folder_hash(pairs),
              "code_fingerprint": code_fingerprint(__file__), "versions": versions(),
              "engines_unavailable": [] if tess else ["tesseract (not installed)"],
              "ocr_config": cfg.__dict__, "engines": {}}

    rows = {name: [] for name in engines}
    skipped = []
    for img_path, txt_path in pairs:
        truth = txt_path.read_text(encoding="utf-8")
        try:
            rgb = load_image_safely(img_path.read_bytes(), cfg)
        except ImageRejected as exc:
            skipped.append({"image": img_path.name, "reason": str(exc)})
            continue
        truth_verdict = verdict(truth)
        truth_links = {s.value.lower() for s in extract(clean(truth)).urls}
        for name, read in engines.items():
            t0 = time.perf_counter()
            try:
                hyp = read(rgb)
            except (OcrUnavailable, RuntimeError, OSError, ValueError) as exc:  # recorded, not dropped
                rows[name].append({"image": img_path.name, "error": type(exc).__name__,
                                   "seconds": time.perf_counter() - t0,
                                   "verdict_truth": truth_verdict, "verdict_ocr": "error",
                                   "links_in_truth": len(truth_links), "links_recovered": 0})
                continue
            secs = time.perf_counter() - t0
            cer, wer = error_rates(truth, hyp)
            hyp_links = {s.value.lower() for s in extract(clean(hyp)).urls}
            rows[name].append({
                "image": img_path.name, "cer": cer, "wer": wer, "seconds": secs,
                "verdict_truth": truth_verdict, "verdict_ocr": verdict(hyp),
                "links_in_truth": len(truth_links),
                "links_recovered": len(truth_links & hyp_links),
            })

    for name, rs in rows.items():
        if not rs:
            continue
        ok = [r for r in rs if "error" not in r]
        links_total = sum(r["links_in_truth"] for r in rs)
        report["engines"][name] = {
            "n": len(rs),
            "failures": len(rs) - len(ok),  # counted as verdict disagreements below
            "cer_mean": float(np.mean([r["cer"] for r in ok])) if ok else None,
            "cer_median": float(np.median([r["cer"] for r in ok])) if ok else None,
            "wer_mean": float(np.mean([r["wer"] for r in ok])) if ok else None,
            "seconds_median": float(np.median([r["seconds"] for r in rs])),
            "seconds_p95": float(np.percentile([r["seconds"] for r in rs], 95)),
            "verdict_agreement": float(np.mean([r["verdict_truth"] == r["verdict_ocr"]
                                                for r in rs])),
            "verdict_disagreements": [r for r in rs if r["verdict_truth"] != r["verdict_ocr"]],
            "link_recall": (sum(r["links_recovered"] for r in rs) / links_total
                            if links_total else None),
            "per_image": rs,
        }
    report["skipped"] = skipped
    report["note"] = ("Per-image CER/WER compare normalised text (case and spacing ignored). "
                      "Report the folder's provenance (real vs synthetic) alongside these numbers.")
    dst = Path(args.out_dir) / "reports" / f"ocr_bakeoff_{report['data_sha256']}_{report['code_fingerprint']}.json"
    print(write_json(dst, report))
    print(f"Saved {dst}")


if __name__ == "__main__":
    main()
