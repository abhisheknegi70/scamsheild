"""One place that turns (labels, scores, threshold) into the metrics we report."""

from __future__ import annotations

import hashlib
import json
import platform
import time
from collections.abc import Callable, Sequence
from pathlib import Path

import numpy as np

from scamshield.evaluation.metrics import (
    binary_report,
    cluster_bootstrap_ci,
    expected_calibration_error,
    recall_at_fpr,
    wilson_interval,
)
from scamshield.evaluation.thresholds import upper95


def score_report(y: Sequence[int], scores: Sequence[float], threshold: float,
                 hard_negative: Sequence[bool] | None = None,
                 groups: Sequence | None = None) -> dict:
    """Metrics at a threshold. With `groups`, also campaign counts and group-bootstrap CIs
    (Wilson/binomial intervals assume independent rows, which templated data is not)."""
    y = np.asarray(y, dtype=int)
    s = np.asarray(scores, dtype=float)
    pred = (s >= threshold).astype(int)
    out = {
        "threshold": threshold,
        "at_threshold": binary_report(y, pred, s),
        "recall_at_fpr_1pct": recall_at_fpr(y, s, 0.01),
        "recall_at_fpr_5pct": recall_at_fpr(y, s, 0.05),
        "ece_10_bins": expected_calibration_error(y, s),
        "prevalence": float(y.mean()) if len(y) else float("nan"),
    }
    hn = (np.asarray(hard_negative, bool) & (y == 0)) if hard_negative is not None else None
    if hn is not None and hn.any():
        out["hard_negatives"] = binary_report(y[hn], pred[hn])
    if groups is not None:
        g = np.asarray(groups)
        pos = y == 1
        out["campaigns"] = {"scam": len(np.unique(g[pos])),
                            "legit": len(np.unique(g[y == 0])),
                            "hard_negative": len(np.unique(g[hn])) if hn is not None else 0}
        out["recall_group_bootstrap_ci95"] = (cluster_bootstrap_ci(pred[pos], g[pos])
                                              if pos.any() else None)
        if hn is not None and hn.any():
            out["hard_negative_fpr_group_bootstrap_ci95"] = cluster_bootstrap_ci(pred[hn], g[hn])
            camps = np.unique(g[hn])
            k_camp = len(np.unique(g[hn & (pred == 1)]))
            out["hard_negative_campaign_fpr_upper95"] = upper95(k_camp, len(camps))
        out["note_on_intervals"] = (
            "Wilson/exact row intervals treat rows as independent, which templated data is not. "
            "Group-bootstrap intervals resample whole campaigns but are unreliable with fewer "
            "than about 10 campaigns and collapse to zero width when there are no errors; "
            "for M1 use hard_negative_campaign_fpr_upper95 (exact bound over campaigns). "
            "None/null = fewer than 2 campaigns.")
    return out


def per_class_detection(y: Sequence[int], classes: Sequence[str], scores: Sequence[float],
                        threshold: float, groups: Sequence) -> dict:
    """Metric M2: detection recall per scam class at the operating threshold."""
    y = np.asarray(y, dtype=int)
    cls = np.asarray(classes)
    det = np.asarray(scores, dtype=float) >= threshold
    g = np.asarray(groups)
    out = {}
    for c in sorted(set(cls[y == 1])):
        m = (y == 1) & (cls == c)
        k, n = int(det[m].sum()), int(m.sum())
        out[str(c)] = {"n": n, "campaigns": len(np.unique(g[m])), "detected": k,
                       "recall": k / n, "recall_wilson_ci95": wilson_interval(k, n),
                       "recall_group_bootstrap_ci95": cluster_bootstrap_ci(det[m], g[m])}
    return out


def latency_ms(predict: Callable[[list], object], items: Sequence, repeats: int = 1) -> dict:
    """Per-item prediction latency on this machine (single item at a time, CPU)."""
    times = []
    for item in list(items)[:200]:
        for _ in range(repeats):
            t0 = time.perf_counter()
            predict([item])
            times.append((time.perf_counter() - t0) * 1000)
    if not times:
        return {}
    return {"median_ms": float(np.median(times)), "p95_ms": float(np.percentile(times, 95)),
            "n": len(times), "machine": platform.processor() or platform.machine()}


def file_sha256(path: str | Path) -> str:
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()[:12]


# --- provenance and safe writing -------------------------------------------------------
def content_sha256(path: str | Path) -> str:
    """Hash of file CONTENT: line endings normalised and a UTF-8 BOM ignored, so the same
    data hashes the same on Windows/Linux and from Excel's "CSV UTF-8" export."""
    data = Path(path).read_bytes().replace(b"\r\n", b"\n")
    return hashlib.sha256(data.removeprefix(b"\xef\xbb\xbf")).hexdigest()[:12]


def code_fingerprint(script: str | Path | None = None) -> str:
    """Hash of the code that ACTUALLY ran: the imported scamshield package (not a copy found
    via SCAMSHIELD_ROOT) minus the UI and API, which cannot change results, plus the running
    script. Review findings correctness-8 / repro_security-1."""
    import scamshield

    pkg = Path(scamshield.__file__).resolve().parent
    files = sorted(p for p in pkg.rglob("*.py")
                   if not ({"ui", "api"} & set(p.relative_to(pkg).parts)))
    h = hashlib.sha256()
    for p in files:
        h.update(p.relative_to(pkg).as_posix().encode())
        h.update(p.read_bytes().replace(b"\r\n", b"\n"))
    if script is not None:
        sp = Path(script).resolve()
        h.update(sp.name.encode())
        h.update(sp.read_bytes().replace(b"\r\n", b"\n"))
    return h.hexdigest()[:12]


def versions() -> dict:
    from importlib.metadata import PackageNotFoundError, version

    out = {"python": platform.python_version()}
    for pkg in ("scikit-learn", "numpy", "scipy", "pandas", "joblib", "ada-url", "tldextract"):
        try:
            out[pkg] = version(pkg)
        except PackageNotFoundError:
            out[pkg] = None
    return out


def provenance(data_path: str | Path, seed: int, script: str | Path | None = None) -> dict:
    from scamshield.config import config_fingerprint

    return {"data_sha256": content_sha256(data_path), "config_fingerprint": config_fingerprint(),
            "code_fingerprint": code_fingerprint(script), "seed": seed, "versions": versions()}


def refuse_existing_final(path: Path, final: bool, overwrite_final: bool) -> None:
    """Call BEFORE training: a refused --final run must not leave new model files behind."""
    if final and path.exists() and not overwrite_final:
        raise FileExistsError(f"{path} exists: the test split was already evaluated with this "
                              "exact code, data and config. Use --overwrite-final only if you "
                              "understand why you are re-running on test.")


def jsonable(obj):
    """Replace NaN/Infinity (not valid JSON) with None / "inf" / "-inf", recursively."""
    if isinstance(obj, dict):
        return {str(k): jsonable(v) for k, v in obj.items()}
    if isinstance(obj, (list, tuple)):
        return [jsonable(v) for v in obj]
    if isinstance(obj, (np.floating, float)):
        f = float(obj)
        if np.isnan(f):
            return None
        if np.isinf(f):
            return "inf" if f > 0 else "-inf"
        return f
    if isinstance(obj, np.integer):
        return int(obj)
    if isinstance(obj, np.bool_):
        return bool(obj)
    return obj


def write_json(path: Path, obj, *, final: bool = False, overwrite_final: bool = False) -> str:
    """Write strictly valid JSON. A final (test-set) report is never silently overwritten:
    evaluating on test twice must stay visible. Returns the JSON text."""
    text = json.dumps(jsonable(obj), indent=2, allow_nan=False)
    path.parent.mkdir(parents=True, exist_ok=True)
    if final and path.exists() and not overwrite_final:
        raise FileExistsError(f"{path} exists: the test split was already evaluated with this "
                              "exact code, data and config. Use --overwrite-final only if you "
                              "understand why you are re-running on test.")
    path.write_text(text, encoding="utf-8")
    return text
