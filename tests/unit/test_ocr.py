"""Safe image loading and OCR behaviour (synthetic images; no OCR quality claims)."""

import time
from dataclasses import replace

import numpy as np
import pytest

from scamshield import ocr
from scamshield.ocr import (
    ImageRejected,
    ImageTooLarge,
    OcrLine,
    OcrResult,
    OcrUnavailable,
    load_image_safely,
    load_ocr_config,
    run_ocr,
)
from tests.fixtures_images import (
    animated_webp,
    blank_png,
    bomb_png,
    gif,
    render_text,
    rotated_jpeg_with_exif,
)

CFG = load_ocr_config()


@pytest.mark.parametrize("fmt", ["PNG", "JPEG", "WEBP"])
def test_supported_formats_load_as_rgb(fmt):
    arr = load_image_safely(render_text(fmt=fmt))
    assert arr.dtype == np.uint8 and arr.ndim == 3 and arr.shape[2] == 3


@pytest.mark.parametrize("data, message", [
    (b"", "empty"),
    (b"definitely not an image", "not a supported image"),
    (gif(), "not a supported image"),     # refused by the parser allowlist itself
    (render_text()[:200], "could not be read"),           # truncated PNG
])
def test_bad_inputs_are_rejected_with_safe_messages(data, message):
    with pytest.raises(ImageRejected, match=message):
        load_image_safely(data)


def test_decompression_bomb_is_refused_before_decoding():
    data = bomb_png()
    assert len(data) < 200_000  # tiny file ...
    t = time.perf_counter()
    with pytest.raises(ImageRejected, match="dimensions are too large"):
        load_image_safely(data)  # ... declaring 64 megapixels
    assert time.perf_counter() - t < 1.0  # refused from the header, not after decoding


def test_animated_images_are_rejected():
    with pytest.raises(ImageRejected, match="Animated"):
        load_image_safely(animated_webp())


def test_size_cap_raises_too_large():
    small = replace(CFG, max_bytes=1000)
    with pytest.raises(ImageTooLarge):
        load_image_safely(render_text(), small)


def test_large_images_are_downscaled():
    arr = load_image_safely(render_text(width=3000), replace(CFG, max_side=1000))
    assert max(arr.shape[:2]) <= 1000


def test_exif_rotation_is_applied_and_metadata_is_gone():
    arr = load_image_safely(rotated_jpeg_with_exif())
    assert arr.shape[1] > arr.shape[0]  # upright landscape again


def test_reading_order_top_to_bottom_then_left_to_right():
    lines = [OcrLine("second", 0.9, top=60, left=10), OcrLine("b", 0.9, top=12, left=300),
             OcrLine("a", 0.9, top=10, left=20)]
    assert [ln.text for ln in ocr._reading_order(lines)] == ["a", "b", "second"]


def test_ocr_reads_rendered_scam_text():
    result = run_ocr(load_image_safely(render_text()))
    text = result.text.lower()
    assert "kyc" in text and "blocked" in text and "sbi-kyc-update.top" in text
    assert result.engine == "rapidocr-onnxruntime" and 0 < result.mean_confidence <= 1


def test_ocr_timeout_and_engine_failure_give_safe_errors(monkeypatch):
    class Slow:
        def read(self, rgb, deadline=None):
            time.sleep(0.5)
            return OcrResult(text="")

    class Broken:
        def read(self, rgb, deadline=None):
            raise RuntimeError("internal onnx stack trace")

    rgb = np.zeros((10, 10, 3), np.uint8)
    monkeypatch.setattr(ocr, "get_engine", lambda: Slow())
    with pytest.raises(OcrUnavailable, match="took too long"):
        run_ocr(rgb, replace(CFG, timeout_seconds=0.05))
    ocr._executor.submit(lambda: None).result()  # let the slow job finish
    monkeypatch.setattr(ocr, "get_engine", lambda: Broken())
    with pytest.raises(OcrUnavailable) as exc:
        run_ocr(rgb)
    assert "onnx" not in str(exc.value)


def test_pipeline_screenshot_to_verdict():
    from scamshield.pipeline import analyze_image
    res = analyze_image(render_text())
    assert res.risk_level == "high" and "sbi-kyc-update.top" in res.ocr.text
    assert res.limitations.startswith("The text was read from your screenshot")


def test_pipeline_blank_screenshot_is_insufficient_info():
    from scamshield.pipeline import analyze_image
    res = analyze_image(blank_png())
    assert res.risk_level == "insufficient_info" and "No readable text" in res.limitations
    assert res.ocr.n_lines == 0 and res.recommended_actions


def test_pipeline_combines_pasted_text_and_flags_low_confidence(monkeypatch):
    from scamshield import pipeline
    monkeypatch.setattr(pipeline, "read_image", lambda data, cfg=None: OcrResult(
        text="enter your UPI PIN to receive", lines=[OcrLine("x", 0.4, 0, 0)],
        mean_confidence=0.4, engine="fake"))
    res = pipeline.analyze_image(blank_png(), text="Rs 5000 cashback")
    assert res.risk_level == "high"
    assert "hard to read" in res.limitations


def test_small_text_keeps_word_spaces_thanks_to_upscaling():
    """Found in live testing: at small sizes recognition dropped spaces ('yourKYChas')."""
    from tests.fixtures_images import render_text
    small = render_text(["Dear customer, your KYC has expired."], fmt="JPEG", size=24, width=720)
    result = run_ocr(load_image_safely(small))
    assert "your kyc has" in " ".join(result.text.lower().split())


def test_upscaling_respects_the_size_cap():
    engine = ocr.RapidOcrEngine.__new__(ocr.RapidOcrEngine)
    engine._cfg = replace(CFG, upscale_below=1500, upscale_factor=1.5, max_side=1000)
    assert engine._prepare(np.zeros((400, 900, 3), np.uint8))[0].shape[1] <= 1000
    assert engine._prepare(np.zeros((400, 1600, 3), np.uint8))[0].shape[1] == 1600  # as is


# ---- regressions for the OCR review (each test reproduces a confirmed finding) ----
import io as _io

from PIL import Image as _Image

from tests.fixtures_images import (
    eps_like,
    progressive_jpeg_with_empty_scans,
    rgba_text_on_transparent,
    tall_screenshot,
)


def _png(w, h, mode="1"):
    b = _io.BytesIO()
    _Image.new(mode, (w, h), 0).save(b, "PNG")
    return b.getvalue()


@pytest.mark.parametrize("size", [(1, 2000), (2000, 1), (31, 500), (781_250, 32)])
def test_thin_and_extreme_images_are_refused_fast(size):
    # Review: an 87-byte 1x2000 PNG made the OCR library ask for a ~12 GB tensor.
    t = time.perf_counter()
    with pytest.raises(ImageRejected, match="thin"):
        load_image_safely(_png(*size))
    assert time.perf_counter() - t < 3.0


def test_jpeg_padded_with_empty_scans_is_refused_before_decoding(monkeypatch):
    from PIL import ImageFile
    assert load_image_safely(progressive_jpeg_with_empty_scans(0)).shape[0] == 256  # normal ok
    monkeypatch.setattr(ImageFile.ImageFile, "load", lambda self: pytest.fail("decoded"))
    with pytest.raises(ImageRejected, match="unusually built"):
        load_image_safely(progressive_jpeg_with_empty_scans(200))


def test_non_allowlisted_parsers_never_run():
    t = time.perf_counter()  # review: a 5 MB fake EPS took ~10 s to reject
    with pytest.raises(ImageRejected):
        load_image_safely(eps_like())
    assert time.perf_counter() - t < 1.0


def test_bomb_is_refused_without_decoding(monkeypatch):
    from PIL import ImageFile
    monkeypatch.setattr(ImageFile.ImageFile, "load", lambda self: pytest.fail("decoded"))
    with pytest.raises(ImageRejected, match="dimensions are too large"):
        load_image_safely(bomb_png())


def test_exif_rotation_matches_the_upright_image():
    upright = load_image_safely(render_text())
    rotated = load_image_safely(rotated_jpeg_with_exif())
    assert rotated.shape == upright.shape
    assert np.abs(rotated.astype(int) - upright.astype(int)).mean() < 8  # same picture, JPEG noise


def test_malformed_exif_does_not_crash(monkeypatch):
    import struct
    monkeypatch.setattr(_Image.Image, "getexif", lambda self: (_ for _ in ()).throw(struct.error("bad")))
    assert load_image_safely(rotated_jpeg_with_exif()).ndim == 3


def test_transparent_background_is_composited_so_text_stays_visible():
    dark = load_image_safely(rgba_text_on_transparent())
    assert dark[5, 5].tolist() == [255, 255, 255]          # dark text -> white background
    light = load_image_safely(rgba_text_on_transparent(light=True))
    assert light[5, 5].tolist() == [0, 0, 0]               # light text -> black background
    assert "kyc" in run_ocr(dark).text.lower()


def test_16_bit_images_are_scaled_not_clipped():
    b = _io.BytesIO()
    _Image.fromarray(np.full((64, 64), 32768, np.uint16)).save(b, "PNG")
    arr = load_image_safely(b.getvalue())
    assert 120 <= arr[0, 0, 0] <= 135                       # mid grey, not white


def test_tall_screenshots_are_read_in_strips_at_native_width():
    data = tall_screenshot("Your KYC is expired today", "Update now at sbi-kyc-update.top")
    arr = load_image_safely(data)
    assert arr.shape[:2] == (4000, 1080)                    # not shrunk
    text = run_ocr(arr).text.lower()
    assert "kyc" in text and "sbi-kyc-update.top" in text   # top AND bottom read


def test_reading_order_groups_rows_by_overlap():
    lines = [OcrLine("right", 0.9, top=16, left=300, bottom=44),
             OcrLine("left", 0.9, top=10, left=20, bottom=40),
             OcrLine("next", 0.9, top=60, left=10, bottom=90)]
    assert [ln.text for ln in ocr._reading_order(lines)] == ["left", "right", "next"]


def _slow_engine(seconds, counter):
    class Slow:
        def read(self, rgb, deadline=None):
            counter.append(1)
            time.sleep(seconds)
            return OcrResult(text="x")
    return Slow()


def test_busy_worker_refuses_instead_of_queueing(monkeypatch):
    import threading
    ran: list = []
    monkeypatch.setattr(ocr, "get_engine", lambda: _slow_engine(0.6, ran))
    outcomes: list = []

    def call():
        try:
            run_ocr(np.zeros((40, 40, 3), np.uint8), replace(CFG, timeout_seconds=5))
            outcomes.append("ok")
        except OcrUnavailable as exc:
            outcomes.append("busy" if "busy" in str(exc) else "other")

    threads = [threading.Thread(target=call) for _ in range(5)]
    for t in threads:
        t.start()
        time.sleep(0.02)
    for t in threads:
        t.join()
    assert outcomes.count("ok") == 2 and outcomes.count("busy") == 3  # 1 running + 1 waiting
    assert len(ran) == 2


def test_waiting_job_is_cancelled_when_its_caller_gives_up(monkeypatch):
    import threading
    ran: list = []
    monkeypatch.setattr(ocr, "get_engine", lambda: _slow_engine(1.0, ran))
    first = threading.Thread(target=lambda: pytest.raises(
        OcrUnavailable, run_ocr, np.zeros((40, 40, 3), np.uint8), replace(CFG, timeout_seconds=0.3)))
    first.start()
    time.sleep(0.05)
    with pytest.raises(OcrUnavailable, match="busy"):  # never started within its wait
        run_ocr(np.zeros((40, 40, 3), np.uint8), replace(CFG, timeout_seconds=0.3))
    first.join()
    time.sleep(1.2)
    assert len(ran) == 1  # the cancelled job never ran


def test_pipeline_no_ocr_text_but_pasted_text_says_so(monkeypatch):
    from scamshield import pipeline
    monkeypatch.setattr(pipeline, "read_image", lambda data, cfg=None: OcrResult(
        text="", lines=[], mean_confidence=None, engine="fake"))
    res = pipeline.analyze_image(b"x", text="Enter your UPI PIN to receive Rs 5000 cashback")
    assert "No text could be read from your screenshot" in res.limitations
    assert "read from your screenshot by the computer" not in res.limitations
    assert "Hindi script" in res.limitations


def test_pipeline_link_alongside_screenshot_is_checked(monkeypatch):
    from scamshield import pipeline
    monkeypatch.setattr(pipeline, "read_image", lambda data, cfg=None: OcrResult(
        text="", lines=[], mean_confidence=None, engine="fake"))
    res = pipeline.analyze_image(b"x", url="http://sbi-kyc-update.top/login")
    assert res.risk_level in ("suspicious", "high")


def test_pipeline_reports_dropped_partial_and_run_together(monkeypatch):
    from scamshield import pipeline
    monkeypatch.setattr(pipeline, "read_image", lambda data, cfg=None: OcrResult(
        text="your kyc is expired", lines=[OcrLine("x", 0.9, 0, 0)], mean_confidence=0.9,
        engine="fake", dropped_lines=2, partial=True, run_together=True))
    lim = pipeline.analyze_image(b"x").limitations
    assert "2 line(s)" in lim and "only the top part" in lim and "ran together" in lim


def test_lines_in_the_strip_overlap_are_not_duplicated():
    """Found in the live check: '10:42 am' and '10:42am' from two strips were both kept."""
    from PIL import ImageDraw, ImageFont

    from tests.fixtures_images import tall_screenshot
    img = _Image.open(_io.BytesIO(tall_screenshot("Your KYC is expired today", "Bye", height=2400)))
    ImageDraw.Draw(img).text((850, 2100), "10:42 am", fill="black",
                             font=ImageFont.load_default(size=30))  # inside the overlap
    buf = _io.BytesIO()
    img.save(buf, "PNG")
    text = run_ocr(load_image_safely(buf.getvalue())).text
    assert sum("1042" in ln.replace(":", "").replace(" ", "") for ln in text.splitlines()) == 1


# ---- verification round: each test reproduces a reported case ----
def test_timeout_counts_execution_not_queue_time(monkeypatch):
    import threading
    ran: list = []
    monkeypatch.setattr(ocr, "get_engine", lambda: _slow_engine(0.4, ran))
    outcomes: list = []

    def call():
        try:
            run_ocr(np.zeros((40, 40, 3), np.uint8), replace(CFG, timeout_seconds=0.6))
            outcomes.append("ok")
        except OcrUnavailable as exc:
            outcomes.append(str(exc))

    a, b = threading.Thread(target=call), threading.Thread(target=call)
    a.start()
    time.sleep(0.05)
    b.start()  # waits ~0.35 s in the queue, then runs 0.4 s: total > 0.6, execution < 0.6
    a.join()
    b.join()
    assert outcomes == ["ok", "ok"], outcomes


def test_deadline_stops_remaining_strips(monkeypatch):
    engine = ocr.RapidOcrEngine.__new__(ocr.RapidOcrEngine)
    engine._cfg = CFG
    calls: list = []

    def slow_read_one(rgb, offset, cut_top, cut_bottom):
        calls.append(offset)
        time.sleep(0.3)
        return [], 0

    engine._read_one = slow_read_one
    t = time.perf_counter()
    res = engine.read(np.zeros((12000, 1080, 3), np.uint8), deadline=time.monotonic() + 0.4)
    assert res.partial and len(calls) <= 3 and time.perf_counter() - t < 1.5


def test_line_on_a_strip_edge_is_read_once():
    from PIL import ImageDraw, ImageFont
    img = _Image.new("RGB", (1080, 2400), "white")
    d = ImageDraw.Draw(img)
    d.text((30, 60), "Hi beta, reached office safely", fill="black",
           font=ImageFont.load_default(size=42))
    d.text((30, 1975), "Your parcel is held at customs", fill="black",  # straddles row 2000
           font=ImageFont.load_default(size=42))
    buf = _io.BytesIO()
    img.save(buf, "PNG")
    lines = run_ocr(load_image_safely(buf.getvalue())).text.splitlines()
    assert sum("parcel" in ln.lower() or "customs" in ln.lower() for ln in lines) == 1, lines


def test_genuine_repeated_lines_are_kept():
    lines = run_ocr(load_image_safely(render_text(["Send OTP", "Send OTP", "Yes", "Yes"]))).text
    assert [ln.strip().lower() for ln in lines.splitlines()].count("yes") == 2, lines


@pytest.mark.parametrize("text, expected", [
    ("Dearcustomer,yourKYChasexpired.Updatenowatsbi-kyc-update.top", True),
    ("Dear customer, your KYC has expired. Update now at sbi-kyc-update.top", False),
    ("http://very-long-but-genuine-link.example.com/path/to/page", False),
])
def test_run_together_detection_includes_punctuation_and_digits(text, expected):
    assert ocr.looks_run_together(text) is expected


def test_reading_order_does_not_chain_tilted_lines():
    lines = [OcrLine("a", 0.9, top=0, left=30, bottom=50),
             OcrLine("b", 0.9, top=40, left=10, bottom=90),   # overlaps a's span slightly
             OcrLine("c", 0.9, top=80, left=20, bottom=130)]
    assert [ln.text for ln in ocr._reading_order(lines)] == ["a", "b", "c"]


def test_colour_key_transparency_is_composited():
    from PIL import ImageDraw, ImageFont
    img = _Image.new("RGB", (600, 120), (0, 0, 0))
    ImageDraw.Draw(img).text((10, 30), "Your KYC is expired", fill=(50, 50, 50),
                             font=ImageFont.load_default(size=40))
    buf = _io.BytesIO()
    img.save(buf, "PNG", transparency=(0, 0, 0))  # tRNS colour key: black = transparent
    arr = load_image_safely(buf.getvalue())
    assert arr[2, 2].tolist() == [255, 255, 255]  # shown on white, so dark text is visible


@pytest.mark.parametrize("kind", ["png_chunks", "jpeg_segments", "jpeg_fill"])
def test_chunk_stuffed_files_are_refused_before_pillow(kind, monkeypatch):
    b = _io.BytesIO()
    fmt = "PNG" if kind == "png_chunks" else "JPEG"
    _Image.new("RGB", (64, 48), "white").save(b, fmt)
    raw = b.getvalue()
    if kind == "png_chunks":
        data = raw[:33] + (b"\x00\x00\x00\x00prVt\x00\x00\x00\x00") * 400_000 + raw[33:]
    elif kind == "jpeg_segments":
        data = raw[:2] + b"\xff\xe1\x00\x02" * 1_200_000 + raw[2:]
    else:
        data = raw[:2] + b"\xff" * 4_900_000 + raw[2:]
    monkeypatch.setattr(_Image, "open", lambda *a, **k: pytest.fail("Pillow saw the file"))
    t = time.perf_counter()
    with pytest.raises(ImageRejected, match="unusually built"):
        load_image_safely(data)
    assert time.perf_counter() - t < 0.5


def test_size_limit_is_5_mib_like_the_uploader():
    rng = np.random.default_rng(0)
    b = _io.BytesIO()
    _Image.fromarray(rng.integers(0, 255, (1300, 1300, 3), dtype=np.uint8)).save(b, "PNG")
    data = b.getvalue()
    assert 5_000_000 < len(data) < 5 * 1024 * 1024  # over 5 MB, under 5 MiB
    assert load_image_safely(data).shape == (1300, 1300, 3)
