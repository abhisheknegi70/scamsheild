"""QR codes in screenshots (milestone 3.5).

Decoder choice. MEASURED on 8 generated cases (clean screenshot, 110 px small code, JPEG
quality 35, 12 degree rotation, blur, perspective photo, two codes, dark-mode inverted):
  * zxing-cpp 3.2.2 (Apache-2.0, wheels for Python 3.12): 8/8 correct, median 9 ms. CHOSEN.
  * pyzbar: 7/8 (missed dark mode), 28 ms, and needs the zbar DLL on Windows.
  * OpenCV QRCodeDetectorAruco: 7/8 (missed dark mode), 61 ms.
  * OpenCV QRCodeDetector: 6/8 (missed small and dark mode), 79 ms.
Synthetic images only: re-measure on real screenshots.

Time bound. Random noise decodes fast (2000x12500 in 252 ms), but the QR review found an
ADVERSARIAL image (tiled QR finder patterns, a 198 KB PNG) that took 208 s, and decode
time grows faster than the image area (measured: 1 MP 1.2 s, 2 MP 4.3 s, 4 MP 7.8 s; zxing
options made no real difference). A running thread cannot be stopped, so the decoder runs
in a CHILD PROCESS (scamshield.qr_worker) that is killed when it exceeds
`timeout_seconds`; the screenshot check then continues without QR results and says so.

Security. The decoded content is untrusted text written by whoever made the code:
  * it is NEVER opened, fetched or followed (same rule as pasted links);
  * it is cut to `max_payload_chars` for display and analysis, and the cut is reported;
  * at most `max_codes` codes are checked; the rest are counted, not silently dropped;
  * one odd code cannot stop the others or the OCR (per-code errors are contained);
  * decoder error details (they include C++ source locations) are never shown to users.

What the content means is decided here (kind), what it implies is decided in the
pipeline and rules, so this module has no opinions about scams.
"""

from __future__ import annotations

import atexit
import json
import queue
import re
import subprocess
import sys
import threading
import time
from dataclasses import dataclass, field
from functools import lru_cache
from typing import Literal

import numpy as np
from PIL import Image

from scamshield.config import load_yaml
from scamshield.entities import URL_RE, UpiLink, parse_upi_link
from scamshield.normalise import strip_invisible

QrKind = Literal["upi_payment", "link", "text", "other"]

# Parsing a UPI link reads the WHOLE content, not the display cut, so a padded note cannot
# push the payee out of view. A QR code holds at most ~7,089 characters; this is a backstop.
_PARSE_CAP = 8192
# ASCII only: with IGNORECASE alone, [a-z] also matched U+0130, whose lower() is TWO
# characters, so a 32-character "scheme" grew past the schema limit and crashed the
# request with a 500 (QR review).
_SCHEME_RE = re.compile(r"^([a-z][a-z0-9+.\-]{0,31}):", re.IGNORECASE | re.ASCII)
_WEB_SCHEMES = frozenset({"http", "https"})
# Structured QR formats that are not web links. Anything else that looks like "word:" is
# treated as ordinary text ("Note: ...", "Dear customer: ..." are common in plain text).
_STRUCTURED = frozenset({
    "tel", "sms", "smsto", "mailto", "matmsg", "mecard", "wifi", "begin", "geo", "bitcoin",
    "ethereum", "market", "intent", "javascript", "data", "file", "ftp", "whatsapp",
})
# EMVCo merchant-presented codes (the format behind Bharat QR) start with the payload
# format indicator "000201". Their layout is NOT verified on real Indian standees, so they
# are recognised as payment codes but not parsed.
_EMVCO_PREFIX = "000201"
EMVCO_SCHEME = "emvco"


@dataclass(frozen=True)
class QrConfig:
    enabled: bool
    max_codes: int
    max_payload_chars: int
    timeout_seconds: float = 3.0          # decode time, excluding the child's start-up
    # First start (Python + numpy + zxing imports; ~1.2 s measured). Well below the OCR
    # job's 30 s, so a decoder that never starts cannot make the screenshot check time out.
    startup_timeout_seconds: float = 10.0


@lru_cache(maxsize=1)
def load_qr_config() -> QrConfig:
    c = load_yaml("config/qr.yaml")
    return QrConfig(bool(c["enabled"]), int(c["max_codes"]), int(c["max_payload_chars"]),
                    float(c.get("timeout_seconds", 3.0)),
                    float(c.get("startup_timeout_seconds", 10.0)))


@dataclass(frozen=True)
class QrCode:
    kind: QrKind
    content: str               # decoded text (invisible characters removed), cut
    truncated: bool
    scheme: str | None         # lower-case ASCII scheme ("upi", "https", "emvco"), or None
    upi: UpiLink | None = None  # parsed payment request, for kind "upi_payment"

    @property
    def is_payment(self) -> bool:
        """A code whose scanning starts a payment (parsed UPI request or EMVCo code)."""
        return self.kind == "upi_payment" or self.scheme == EMVCO_SCHEME


@dataclass
class QrScan:
    codes: list[QrCode] = field(default_factory=list)
    unreadable: bool = False   # something QR-like was found but could not be decoded
    not_checked: int = 0       # readable codes beyond max_codes
    failed: bool = False       # decoding failed or took too long; QR codes are unknown


def classify_payload(raw: str, cfg: QrConfig | None = None) -> QrCode:
    """Decide what kind of content a QR code holds. Never opens anything."""
    cfg = cfg or load_qr_config()
    # Invisible characters removed first: a leading BOM or zero-width space made a payment
    # code read as plain "text", which lost the payment advice (QR review).
    text = strip_invisible(raw).strip().strip("\u2800")  # also the visible-blank Braille cell
    truncated = len(text) > cfg.max_payload_chars
    content = text[: cfg.max_payload_chars]
    if text.startswith(_EMVCO_PREFIX):
        return QrCode("other", content, truncated, EMVCO_SCHEME)
    m = _SCHEME_RE.match(text)
    scheme = m.group(1).lower() if m else None
    # A link or payment request is ONE token. Content with spaces or line breaks after a
    # harmless first link would otherwise hide the rest from every check (QR review): such
    # content is analysed as text instead, where links and UPI links are still extracted.
    single = not any(ch.isspace() for ch in text)
    # Payment codes may hold raw spaces inside field values ("pn=Kirana Store" is seen in
    # the wild; not verified how often), so for them only a LINE BREAK ends the code.
    one_line = "\n" not in text and "\r" not in text and "\u2028" not in text

    if scheme == "upi" and one_line:
        return QrCode("upi_payment", content, truncated, scheme, parse_upi_link(text[:_PARSE_CAP]))
    if scheme in _WEB_SCHEMES and single:
        return QrCode("link", content, truncated, scheme)
    if m and one_line and text[m.end(): m.end() + 2] == "//":
        # An app link (e.g. a payment app's own scheme) that carries a UPI payee is a
        # payment request too, whatever the app. Exact app formats are NOT verified, so
        # only the generic "pa=<something@handle>" test is used.
        link = parse_upi_link(text[:_PARSE_CAP])
        if link.payee_vpa and "@" in link.payee_vpa:
            return QrCode("upi_payment", content, truncated, scheme, link)
        if single:
            return QrCode("other", content, truncated, scheme)
    if scheme in _STRUCTURED:
        return QrCode("other", content, truncated, scheme)
    if single and URL_RE.fullmatch(content):  # a bare address such as "www.example.com/login"
        return QrCode("link", content, truncated, None)
    return QrCode("text", content, truncated, None)


# --- decoding in a killable child process ---------------------------------------------------
class QrDecodeFailed(RuntimeError):
    """The decoder could not start, died, or took too long. Never shown to users."""


class _DecoderProcess:
    """One persistent child process running scamshield.qr_worker; one request at a time.

    On a timeout or any protocol error the child is killed and a new one is started for the
    next request. `-I` (isolated mode) keeps the current directory and PYTHON* variables out
    of the child's import path.
    """

    RETRY_AFTER_START_FAILURE = 60.0  # s; a decoder that cannot start is not retried per request

    def __init__(self, cmd: list[str] | None = None) -> None:
        self.cmd = cmd or [sys.executable, "-I", "-m", "scamshield.qr_worker"]
        self._proc: subprocess.Popen | None = None
        self._frames: queue.Queue[bytes | None] = queue.Queue()
        self._lock = threading.Lock()
        self._no_start_until = 0.0

    @staticmethod
    def _reader(stream, frames: queue.Queue) -> None:
        try:
            while True:
                header = stream.read(4)
                if len(header) < 4:
                    break
                n = int.from_bytes(header, "big")
                body = stream.read(n)
                if len(body) < n:  # cut off mid-reply: the child died
                    break
                frames.put(body)
        except (OSError, ValueError):
            pass
        frames.put(None)  # end of stream

    def _start(self, startup_timeout: float) -> None:
        if time.monotonic() < self._no_start_until:
            raise QrDecodeFailed("decoder recently failed to start")
        flags = getattr(subprocess, "CREATE_NO_WINDOW", 0)  # no console window on Windows
        self._proc = subprocess.Popen(self.cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                      stderr=subprocess.DEVNULL, creationflags=flags)
        self._frames = queue.Queue()
        threading.Thread(target=self._reader, args=(self._proc.stdout, self._frames),
                         daemon=True, name="qr-reader").start()
        try:
            ready = self._frames.get(timeout=startup_timeout)
        except queue.Empty:
            ready = None
        try:
            ok = ready is not None and json.loads(ready) == {"ready": True}
        except ValueError:
            ok = False
        if not ok:
            self.kill()
            self._no_start_until = time.monotonic() + self.RETRY_AFTER_START_FAILURE
            raise QrDecodeFailed("decoder did not start")

    def kill(self) -> None:
        proc, self._proc = self._proc, None
        if proc is not None:
            try:
                proc.kill()
                proc.wait(timeout=5)
            except (OSError, subprocess.TimeoutExpired):
                pass

    def decode(self, gray: np.ndarray, timeout: float, startup_timeout: float) -> list[dict]:
        with self._lock:
            while self._proc is not None and not self._frames.empty():  # stale replies
                if self._frames.get_nowait() is None:
                    self.kill()
            if self._proc is None or self._proc.poll() is not None:
                self._start(startup_timeout)
            h, w = gray.shape
            try:
                self._proc.stdin.write(h.to_bytes(4, "big") + w.to_bytes(4, "big"))
                self._proc.stdin.write(np.ascontiguousarray(gray).tobytes())
                self._proc.stdin.flush()
                frame = self._frames.get(timeout=timeout)
            except (OSError, ValueError, queue.Empty) as exc:
                self.kill()
                raise QrDecodeFailed("decoder timed out or failed") from exc
            if frame is None:
                self.kill()
                raise QrDecodeFailed("decoder exited")
            try:
                results = json.loads(frame)
            except ValueError as exc:
                self.kill()
                raise QrDecodeFailed("bad decoder reply") from exc
            if not isinstance(results, list) or not all(isinstance(r, dict) for r in results):
                self.kill()
                raise QrDecodeFailed("bad decoder reply")
            return results


_decoder = _DecoderProcess()
atexit.register(_decoder.kill)


def _corners(result: dict) -> list[tuple[float, float]]:
    try:
        pts = [(float(x), float(y)) for x, y in result.get("corners", [])][:4]
    except (TypeError, ValueError):
        return []
    return pts if len(pts) == 4 else []


def _area(pts: list[tuple[float, float]]) -> float:
    return abs(sum(x1 * y2 - x2 * y1 for (x1, y1), (x2, y2) in zip(pts, pts[1:] + pts[:1]))) / 2


def _inside(pt: tuple[float, float], box: list[tuple[float, float]]) -> bool:
    xs, ys = [x for x, _ in box], [y for _, y in box]
    return min(xs) <= pt[0] <= max(xs) and min(ys) <= pt[1] <= max(ys)


# The smallest QR code is 21x21 modules, so anything smaller cannot be one.
_MIN_CODE_AREA = 21 * 21


def summarise_results(results: list[dict], cfg: QrConfig) -> QrScan:
    """Turn raw decoder results into a QrScan (top to bottom; per-code errors contained)."""
    scan = QrScan()
    readable_boxes = [b for r in results if r.get("valid") and (b := _corners(r))]
    seen: set[str] = set()

    def order(r: dict) -> tuple[float, float]:
        box = _corners(r)
        return (box[0][1], box[0][0]) if box else (float("inf"), float("inf"))

    for r in sorted(results, key=order):
        if not r.get("valid"):
            # MEASURED: one damaged code produced several error results, some combining
            # finder patterns of different codes and some with no position at all. So no
            # count is reported, only whether an unreadable code is likely: a located result
            # of plausible size that does not sit on a code that WAS read. Known false alarm:
            # UI icons shaped like finder patterns (checkboxes), hence the cautious wording.
            box = _corners(r)
            if box and _area(box) >= _MIN_CODE_AREA:
                centre = (sum(x for x, _ in box) / 4, sum(y for _, y in box) / 4)
                if not any(_inside(centre, rb) for rb in readable_boxes):
                    scan.unreadable = True
            continue
        text = r.get("text")
        if not isinstance(text, str) or not text.strip() or text in seen:
            continue  # empty, or the same code shown twice (counts once)
        seen.add(text)
        if len(scan.codes) >= cfg.max_codes:
            scan.not_checked += 1
            continue
        try:
            code = classify_payload(text, cfg)
        except Exception:  # noqa: BLE001 - one odd code must not lose the others or the OCR
            scan.failed = True
            continue
        if code.content:  # only invisible characters: nothing to show or check
            scan.codes.append(code)
    return scan


def decode_qr_codes(rgb: np.ndarray, cfg: QrConfig | None = None,
                    decoder: _DecoderProcess | None = None) -> QrScan:
    """Find and decode QR codes in an RGB uint8 image, with a hard time limit."""
    cfg = cfg or load_qr_config()
    decoder = decoder or _decoder
    gray = np.asarray(Image.fromarray(rgb).convert("L"))  # 1/3 of the bytes to the child
    try:
        results = decoder.decode(gray, cfg.timeout_seconds, cfg.startup_timeout_seconds)
    except QrDecodeFailed:
        return QrScan(failed=True)
    except Exception:  # noqa: BLE001 - e.g. the child cannot be started in this environment
        decoder.kill()
        return QrScan(failed=True)
    try:
        return summarise_results(results, cfg)
    except Exception:  # noqa: BLE001 - an unexpected reply shape must not lose the OCR result
        return QrScan(failed=True)
