"""Screenshot OCR: safe image loading + an engine interface (milestone 3.4).

Security (the image is untrusted input). Every guard below exists because a review found
a concrete attack or failure (see docs/phase3_notes.md, "OCR review"):
  * size cap on the encoded bytes;
  * Pillow is only allowed to try the ALLOWLISTED parsers (PNG, JPEG, WebP). Without
    `formats=`, Pillow tries every plugin first: a 5 MB fake EPS took ~10 s to reject;
  * pixel cap read from the header BEFORE decoding (a tiny file declaring a huge canvas, a
    "decompression bomb", is refused without allocating it); Pillow's bomb warning is
    also an error;
  * JPEGs with too many scans are refused before decoding: a progressive JPEG padded with
    empty scans cost ~8 ms per scan, i.e. up to an hour of CPU for a 5 MB file;
  * animated images refused; images with a side under 32 px refused. The OCR library
    blows thin images up internally: an 87-byte 1x2000 PNG asked for a ~12 GB tensor;
  * EXIF orientation applied by hand (malformed EXIF cannot crash it), transparency
    composited onto a contrasting background, 16-bit images scaled to 8-bit; then the
    image is rebuilt as plain RGB pixels, so no metadata travels further;
  * decoding AND OCR run inside one bounded worker: at most one job runs and at most one
    waits (`admission`); more requests get an immediate "busy" instead of queueing;
    a job that has not started when its caller gives up is cancelled; the timeout counts
    execution, not queue time. (A running Python thread cannot be killed; the single
    worker bounds the damage.)

Tall phone screenshots are read in overlapping STRIPS at native width instead of being
shrunk: shrinking a 1080x2400 screenshot to fit 2000 px made words run together.

Engine choice: RapidOCR = PaddleOCR PP-OCRv4 models via ONNX on CPU, Apache-2.0, models
bundled in the wheel (no runtime download; verified). Tesseract can be compared in
eval/ocr_bakeoff.py if installed.
"""

from __future__ import annotations

import io
import re
import struct
import threading
import time
import warnings
from concurrent.futures import CancelledError, ThreadPoolExecutor
from concurrent.futures import TimeoutError as FutureTimeout
from dataclasses import dataclass, field
from functools import lru_cache

import numpy as np
from PIL import Image, UnidentifiedImageError

from scamshield.config import load_yaml
from scamshield.qr import QrConfig, QrScan, decode_qr_codes, load_qr_config

MIN_SIDE = 32           # px: anything thinner cannot hold a readable line of text
MAX_JPEG_SCANS = 32     # a normal progressive JPEG has ~10 scans
_ORIENTATION_TAG = 0x0112
_TRANSPOSE = {2: Image.Transpose.FLIP_LEFT_RIGHT, 3: Image.Transpose.ROTATE_180,
              4: Image.Transpose.FLIP_TOP_BOTTOM, 5: Image.Transpose.TRANSPOSE,
              6: Image.Transpose.ROTATE_270, 7: Image.Transpose.TRANSVERSE,
              8: Image.Transpose.ROTATE_90}


class ImageRejected(ValueError):
    """The upload is not an acceptable image. The message is safe to show to users."""


class ImageTooLarge(ImageRejected):
    """The upload exceeds the size limit (HTTP 413)."""


class OcrUnavailable(RuntimeError):
    """OCR is busy, timed out or failed. The message is safe to show to users."""


@dataclass(frozen=True)
class OcrConfig:
    max_bytes: int
    max_pixels: int
    max_side: int
    allowed_formats: tuple[str, ...]
    threads: int
    use_angle_classifier: bool
    min_line_confidence: float
    low_confidence_warning: float
    timeout_seconds: float
    upscale_below: int = 1000       # upscale when the WIDTH is below this
    upscale_factor: float = 1.5
    strip_ratio: float = 2.0        # strip height = strip_ratio x width
    strip_overlap: int = 120        # px of overlap between strips
    max_strips: int = 6             # longer screenshots: only the top part is read
    max_lines_per_strip: int = 60   # text boxes recognised per strip (bounds work)


@lru_cache(maxsize=1)
def load_ocr_config() -> OcrConfig:
    c = load_yaml("config/ocr.yaml")
    return OcrConfig(
        int(c["max_bytes"]), int(c["max_pixels"]), int(c["max_side"]),
        tuple(f.upper() for f in c["allowed_formats"]), int(c["threads"]),
        bool(c["use_angle_classifier"]), float(c["min_line_confidence"]),
        float(c["low_confidence_warning"]), float(c["timeout_seconds"]),
        int(c.get("upscale_below", 1000)), float(c.get("upscale_factor", 1.5)),
        float(c.get("strip_ratio", 2.0)), int(c.get("strip_overlap", 120)),
        int(c.get("max_strips", 6)), int(c.get("max_lines_per_strip", 60)))


# --- safe loading --------------------------------------------------------------------------
def _jpeg_scan_count(data: bytes) -> int:
    # Inside entropy-coded data every 0xFF byte is followed by 0x00 (byte stuffing), so the
    # SOS marker FF DA can only appear as a real marker (or in an embedded thumbnail).
    return data.count(b"\xff\xda")


MAX_PNG_CHUNKS = 512     # real screenshots have a handful; padding tricks have hundreds of k
MAX_JPEG_SEGMENTS = 512
MAX_JPEG_FILL = 64       # consecutive 0xFF fill bytes before a marker


def _structure_ok(data: bytes) -> bool:
    """Cheap pre-scan BEFORE Pillow: Pillow's PNG/JPEG parsers loop in pure Python over every
    chunk/segment, so a 5 MB file stuffed with empty chunks cost 2-3.5 s of CPU (holding the
    GIL) per upload (verification finding). This walk stops at the first limit."""
    if data[:8] == b"\x89PNG\r\n\x1a\n":
        pos, n = 8, 0
        while pos + 8 <= len(data):
            length = int.from_bytes(data[pos:pos + 4], "big")
            ctype = data[pos + 4:pos + 8]
            n += 1
            if n > MAX_PNG_CHUNKS:
                return False
            if ctype in (b"IDAT", b"IEND"):
                return True
            pos += 12 + length
        return True
    if data[:2] == b"\xff\xd8":
        pos, n = 2, 0
        while pos < len(data):
            fill = 0
            while pos < len(data) and data[pos] == 0xFF:
                fill += 1
                pos += 1
                if fill > MAX_JPEG_FILL:
                    return False  # stop at the limit, never walk the whole padding
            if fill == 0 or fill > MAX_JPEG_FILL or pos >= len(data):
                return fill <= MAX_JPEG_FILL
            marker = data[pos]
            pos += 1
            n += 1
            if n > MAX_JPEG_SEGMENTS:
                return False
            if marker == 0xDA or marker == 0xD9:  # start of scan / end of image
                return True
            if 0xD0 <= marker <= 0xD7 or marker == 0x01:  # markers without a length
                continue
            pos += int.from_bytes(data[pos:pos + 2], "big")
        return True
    return True  # WebP is parsed by libwebp (C), not Python loops


def _apply_orientation(img: Image.Image) -> Image.Image:
    try:
        orientation = img.getexif().get(_ORIENTATION_TAG)
    except (TypeError, ValueError, KeyError, IndexError, OSError, SyntaxError, struct.error):
        return img  # malformed EXIF must not crash the upload (review finding)
    method = _TRANSPOSE.get(orientation) if isinstance(orientation, int) else None
    return img.transpose(method) if method is not None else img


def _to_rgb(img: Image.Image) -> Image.Image:
    """RGB without losing what the user sees: transparency composited, 16-bit scaled.
    Memory-light: no full-size float copies (verification finding: ~45 bytes/pixel)."""
    if img.mode.startswith("I;16") or img.mode in ("I", "F"):
        arr = np.asarray(img)
        if img.mode.startswith("I;16"):
            arr8 = (arr.astype(np.uint16) >> 8).astype(np.uint8)
        else:
            top = 65535 if arr.max() > 255 else 255
            arr8 = (np.clip(arr, 0, top) * (255 / top)).astype(np.uint8)
        img = Image.fromarray(arr8, "L")
    has_alpha = img.mode in ("RGBA", "LA", "PA") or "transparency" in img.info  # incl. tRNS key
    if not has_alpha:
        return img.convert("RGB")
    rgba = img.convert("RGBA")
    probe = rgba.copy()
    probe.thumbnail((128, 128))  # decide the background from a small copy
    px = np.asarray(probe)
    opaque = px[..., 3] > 128
    light = bool(opaque.any()) and float(px[..., :3][opaque].mean()) > 160
    bg = Image.new("RGBA", rgba.size, (0, 0, 0, 255) if light else (255, 255, 255, 255))
    return Image.alpha_composite(bg, rgba).convert("RGB")


def load_image_safely(data: bytes, cfg: OcrConfig | None = None) -> np.ndarray:
    """Validate and decode an uploaded image into an RGB uint8 array (no metadata)."""
    cfg = cfg or load_ocr_config()
    if not data:
        raise ImageRejected("The file is empty.")
    if len(data) > cfg.max_bytes:
        raise ImageTooLarge(f"The image is too large (limit {cfg.max_bytes // 1_000_000} MB).")
    with warnings.catch_warnings():
        warnings.simplefilter("error", Image.DecompressionBombWarning)
        if not _structure_ok(data):
            raise ImageRejected("This image file is unusually built and cannot be checked. "
                                "Please take a normal screenshot instead.")
        try:  # only the allowlisted parsers may look at the bytes
            img = Image.open(io.BytesIO(data), formats=list(cfg.allowed_formats))
        except (UnidentifiedImageError, Image.DecompressionBombError,
                Image.DecompressionBombWarning, OSError, ValueError, TypeError) as exc:
            raise ImageRejected("This file is not a supported image (PNG, JPEG or WebP).") from exc
        try:
            if img.format not in cfg.allowed_formats:  # e.g. MPO
                raise ImageRejected("Only PNG, JPEG or WebP screenshots are supported.")
            w, h = img.size
            if w * h > cfg.max_pixels:
                raise ImageRejected("The image dimensions are too large.")
            if min(w, h) < MIN_SIDE:
                raise ImageRejected("The image is too thin to contain readable text. "
                                    "Please upload the whole message.")
            if getattr(img, "n_frames", 1) > 1:
                raise ImageRejected("Animated images are not supported.")
            if img.format == "JPEG" and _jpeg_scan_count(data) > MAX_JPEG_SCANS:
                raise ImageRejected("This JPEG is unusually built and cannot be checked. "
                                    "Please take a normal screenshot (PNG) instead.")
            img.load()  # decode now, inside the guarded block
            rgb = _to_rgb(_apply_orientation(img))
        except ImageRejected:
            raise
        except Exception as exc:  # any decoder surprise becomes a safe message, never a 500
            raise ImageRejected("The image could not be read; it may be damaged.") from exc
        finally:
            img.close()
    if rgb.width > cfg.max_side:  # cap the WIDTH only; tall screenshots are read in strips
        new_h = round(rgb.height * cfg.max_side / rgb.width)
        if new_h < MIN_SIDE:  # a long thin banner: text would be unreadable after scaling
            raise ImageRejected("The image is too wide and thin to read. Please crop it to "
                                "the message.")
        rgb = rgb.resize((cfg.max_side, new_h), Image.Resampling.LANCZOS)
    if min(rgb.size) < MIN_SIDE:
        raise ImageRejected("The image is too thin to contain readable text. "
                            "Please upload the whole message.")
    return np.array(rgb, dtype=np.uint8)


# --- engine ---------------------------------------------------------------------------------
@dataclass(frozen=True)
class OcrLine:
    text: str
    confidence: float
    top: float
    left: float
    bottom: float = 0.0


@dataclass
class OcrResult:
    text: str
    lines: list[OcrLine] = field(default_factory=list)
    mean_confidence: float | None = None
    engine: str = ""
    seconds: float = 0.0
    dropped_lines: int = 0          # detected but below the confidence floor
    partial: bool = False           # very long screenshot: only the top part was read
    run_together: bool = False      # long letter runs: spaces probably lost
    qr: QrScan | None = None        # QR codes in the same image (read_image only)


def _reading_order(lines: list[OcrLine]) -> list[OcrLine]:
    """Rows anchored on their FIRST line's vertical span, each row left to right.

    Anchoring (not a growing union) stops consecutive lines of a slightly tilted photo from
    chaining into one row and being scrambled (verification finding)."""
    rows: list[list[OcrLine]] = []
    for ln in sorted(lines, key=lambda x: x.top):
        centre = (ln.top + (ln.bottom or ln.top)) / 2
        if rows:
            anchor = rows[-1][0]
            if anchor.top <= centre <= (anchor.bottom or anchor.top):
                rows[-1].append(ln)
                continue
        rows.append([ln])
    return [ln for row in rows for ln in sorted(row, key=lambda x: x.left)]


# A token is a link only if the WHOLE token is one (words glued onto a link must still count).
_URLISH = re.compile(r"(?i)^(?:[a-z][a-z0-9+.-]*://|www\.|[a-z0-9-]+(?:\.[a-z0-9-]+)+(?:[/?#:]|$))")


def looks_run_together(text: str) -> bool:
    """Spaces probably lost by OCR: very long non-link tokens, or almost no spaces at all.
    (The first version only counted purely alphabetic tokens and missed real cases such as
    'yourKYChas' + punctuation/digits; verification finding.)"""
    tokens = [t for t in text.split() if not _URLISH.search(t)]
    if any(len(t) >= 20 for t in tokens):
        return True
    letters = sum(c.isalpha() for c in "".join(tokens))
    spaces = max(0, len(tokens) - 1)
    return letters >= 40 and spaces / letters < 0.06


def _similar(a: str, b: str) -> bool:
    from rapidfuzz.fuzz import ratio

    ka, kb = "".join(a.lower().split()), "".join(b.lower().split())
    return ka == kb or ratio(ka, kb) >= 85


def _strips(rgb: np.ndarray, cfg: OcrConfig,
            max_height: int | None = None) -> tuple[list[tuple[int, np.ndarray]], bool]:
    """Overlapping horizontal strips (offset, pixels) at native width, and a partial flag.
    `max_height` keeps each strip within the engine's own size limit, so it is not shrunk."""
    h, w = rgb.shape[:2]
    step_h = max(MIN_SIDE * 2, int(cfg.strip_ratio * w))
    if max_height:
        step_h = max(MIN_SIDE * 2, min(step_h, max_height))
    if h <= step_h:
        return [(0, rgb)], False
    # Always move forward: overlap is at most half a strip (a narrow image has short strips).
    advance = max(1, step_h - min(cfg.strip_overlap, step_h // 2))
    out, top = [], 0
    while top < h and len(out) < cfg.max_strips:
        out.append((top, rgb[top: top + step_h]))
        if top + step_h >= h:
            break
        top += advance
    covered = out[-1][0] + step_h
    return out, covered < h


ENGINE_MAX_SIDE = 2000  # RapidOCR's own max_side_len: larger inputs are shrunk internally
EDGE_PX = 3             # a box this close to an internal strip cut was cut in half


class RapidOcrEngine:
    name = "rapidocr-onnxruntime"

    def __init__(self, cfg: OcrConfig) -> None:
        from rapidocr_onnxruntime import RapidOCR

        self._cfg = cfg
        # text_score=0: get every detected line, so dropped ones can be COUNTED and reported.
        # det_max_candidates caps the boxes recognised per strip (bounds work per image).
        self._engine = RapidOCR(intra_op_num_threads=cfg.threads, inter_op_num_threads=1,
                                use_cls=cfg.use_angle_classifier, text_score=0.0,
                                det_max_candidates=cfg.max_lines_per_strip)

    def _factor(self, width: int) -> float:
        if width >= self._cfg.upscale_below or self._cfg.upscale_factor <= 1:
            return 1.0
        return max(1.0, min(self._cfg.upscale_factor, self._cfg.max_side / width))

    def _prepare(self, rgb: np.ndarray) -> tuple[np.ndarray, float]:
        """Upscale narrow images (words lose their spaces when text is small)."""
        h, w = rgb.shape[:2]
        f = self._factor(w)
        if f <= 1:
            return rgb, 1.0
        img = Image.fromarray(rgb).resize((round(w * f), round(h * f)), Image.Resampling.LANCZOS)
        return np.array(img), f

    def _read_one(self, rgb: np.ndarray, offset: float, cut_top: bool,
                  cut_bottom: bool) -> tuple[list[OcrLine], int]:
        img, f = self._prepare(rgb)
        result, _ = self._engine(np.ascontiguousarray(img[:, :, ::-1]))  # arrays are BGR
        h = rgb.shape[0]
        kept, dropped = [], 0
        for box, text, score in result or []:
            text = str(text).strip()
            if not text:
                continue
            pts = np.asarray(box, dtype=float) / f
            top, bottom = float(pts[:, 1].min()), float(pts[:, 1].max())
            # A line touching an internal cut is a half line; the overlap (taller than a
            # line of text) guarantees the whole line is read in the neighbouring strip.
            if (cut_top and top <= EDGE_PX) or (cut_bottom and bottom >= h - EDGE_PX):
                continue
            if float(score) < self._cfg.min_line_confidence:
                dropped += 1
                continue
            kept.append(OcrLine(text=text, confidence=float(score), top=top + offset,
                                left=float(pts[:, 0].min()), bottom=bottom + offset))
        return kept, dropped

    def read(self, rgb: np.ndarray, deadline: float | None = None) -> OcrResult:
        t0 = time.perf_counter()
        max_h = int(ENGINE_MAX_SIDE / self._factor(rgb.shape[1]))
        strips, partial = _strips(rgb, self._cfg, max_height=max_h)
        lines: list[OcrLine] = []
        dropped = 0
        for i, (offset, strip) in enumerate(strips):
            if i and deadline is not None and time.monotonic() > deadline:
                partial = True  # out of time: stop instead of running on in the background
                break
            got, d = self._read_one(strip, offset, cut_top=i > 0,
                                    cut_bottom=i < len(strips) - 1)
            dropped += d
            prev_end = strips[i - 1][0] + strips[i - 1][1].shape[0] if i else 0
            for ln in got:
                # Duplicates can only come from the overlap with the PREVIOUS strip; repeats
                # inside one strip ("Yes", "Yes") are genuine and kept.
                in_overlap = i > 0 and ln.top < prev_end
                if in_overlap and any(o.top >= offset - EDGE_PX and abs(ln.top - o.top) < 25
                                      and _similar(ln.text, o.text) for o in lines):
                    continue
                lines.append(ln)
        lines = _reading_order(lines)
        mean = float(np.mean([ln.confidence for ln in lines])) if lines else None
        text = "\n".join(ln.text for ln in lines)
        return OcrResult(text=text, lines=lines, mean_confidence=mean, engine=self.name,
                         seconds=time.perf_counter() - t0, dropped_lines=dropped,
                         partial=partial, run_together=looks_run_together(text))


# --- bounded execution ----------------------------------------------------------------------
_engine_lock = threading.Lock()
_engine: RapidOcrEngine | None = None
_executor = ThreadPoolExecutor(max_workers=1, thread_name_prefix="ocr")
_admission = threading.BoundedSemaphore(2)  # one running + one waiting


def get_engine() -> RapidOcrEngine:
    global _engine
    with _engine_lock:
        if _engine is None:
            _engine = RapidOcrEngine(load_ocr_config())
        return _engine


def _submit(job, cfg: OcrConfig):
    """Run `job` in the single OCR worker: refuse when busy, time execution only."""
    if not _admission.acquire(blocking=False):
        raise OcrUnavailable("ScamShield is busy reading another screenshot. "
                             "Please try again in a moment.")
    started = threading.Event()

    def wrapped():
        started.set()
        return job(time.monotonic() + cfg.timeout_seconds)

    try:
        future = _executor.submit(wrapped)
    except Exception:
        _admission.release()
        raise
    future.add_done_callback(lambda _f: _admission.release())
    if not started.wait(cfg.timeout_seconds) and future.cancel():
        raise OcrUnavailable("ScamShield is busy reading another screenshot. "
                             "Please try again in a moment.")
    try:
        return future.result(timeout=cfg.timeout_seconds)  # execution time only
    except FutureTimeout as exc:
        raise OcrUnavailable("Reading the screenshot took too long. Try a smaller or "
                             "clearer screenshot, or paste the text instead.") from exc
    except (ImageRejected, OcrUnavailable):
        raise
    except CancelledError as exc:
        raise OcrUnavailable("Please try again in a moment.") from exc
    except Exception as exc:  # engine failure: never leak internals to the user
        raise OcrUnavailable("The screenshot could not be read. Please paste the text "
                             "instead.") from exc


def run_ocr(rgb: np.ndarray, cfg: OcrConfig | None = None) -> OcrResult:
    """OCR an already-decoded image in the bounded worker (used by the bake-off)."""
    cfg = cfg or load_ocr_config()
    return _submit(lambda deadline: get_engine().read(rgb, deadline), cfg)


def read_image(data: bytes, cfg: OcrConfig | None = None,
               qr_cfg: QrConfig | None = None) -> OcrResult:
    """Decode, read QR codes AND OCR inside the bounded worker, so all of it is bounded.
    QR decoding comes first: it is fast (milliseconds) and exact, unlike OCR."""
    cfg = cfg or load_ocr_config()
    qr_cfg = qr_cfg or load_qr_config()

    def job(deadline: float) -> OcrResult:
        rgb = load_image_safely(data, cfg)
        scan = decode_qr_codes(rgb, qr_cfg) if qr_cfg.enabled else None
        result = get_engine().read(rgb, deadline)
        result.qr = scan
        return result

    return _submit(job, cfg)
