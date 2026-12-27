"""SYNTHETIC IMAGE FIXTURES: rendered text and hostile files for testing code paths only.

Clean rendered text is far easier to read than real WhatsApp screenshots, so OCR numbers
on these images say nothing about real quality and must never be reported.
"""

from __future__ import annotations

import io

from PIL import Image, ImageDraw, ImageFont

SCAM_LINES = ["Dear customer, your KYC is expired.", "Account will be blocked today.",
              "Update now: sbi-kyc-update.top/login"]


def render_text(lines: list[str] = SCAM_LINES, fmt: str = "PNG", size: int = 34,
                width: int = 900) -> bytes:
    font = ImageFont.load_default(size=size)
    img = Image.new("RGB", (width, 40 + 70 * len(lines)), "white")
    draw = ImageDraw.Draw(img)
    for i, line in enumerate(lines):
        draw.text((20, 20 + i * 70), line, fill="black", font=font)
    buf = io.BytesIO()
    img.save(buf, fmt)
    return buf.getvalue()


def blank_png(w: int = 400, h: int = 200) -> bytes:
    buf = io.BytesIO()
    Image.new("RGB", (w, h), "white").save(buf, "PNG")
    return buf.getvalue()


def bomb_png(side: int = 8000) -> bytes:
    """Small file declaring a huge canvas (64 megapixels): must be refused before decoding."""
    buf = io.BytesIO()
    Image.new("1", (side, side), 0).save(buf, "PNG", optimize=True)
    return buf.getvalue()


def animated_webp() -> bytes:
    frames = [Image.new("RGB", (64, 64), c) for c in ("white", "black")]
    buf = io.BytesIO()
    frames[0].save(buf, "WEBP", save_all=True, append_images=frames[1:], duration=100)
    return buf.getvalue()


def gif() -> bytes:
    buf = io.BytesIO()
    Image.new("RGB", (64, 64), "white").save(buf, "GIF")
    return buf.getvalue()


def rotated_jpeg_with_exif(lines: list[str] = SCAM_LINES) -> bytes:
    """Text stored sideways with EXIF Orientation=6, as phones do; plus a GPS tag."""
    upright = Image.open(io.BytesIO(render_text(lines)))
    stored = upright.rotate(90, expand=True)  # stored rotated; viewers rotate it back
    exif = Image.Exif()
    exif[0x0112] = 6  # Orientation: rotate 90 CW to display
    exif[0x8825] = {1: "N", 2: (28.0, 36.0, 0.0)}  # GPSInfo (must not survive)
    buf = io.BytesIO()
    stored.save(buf, "JPEG", exif=exif, quality=95)
    return buf.getvalue()


def rgba_text_on_transparent(lines: list[str] = SCAM_LINES, light: bool = False) -> bytes:
    """Text on a fully transparent background (as saved from chat apps / stickers)."""
    font = ImageFont.load_default(size=34)
    img = Image.new("RGBA", (900, 40 + 70 * len(lines)), (0, 0, 0, 0))
    draw = ImageDraw.Draw(img)
    colour = (255, 255, 255, 255) if light else (0, 0, 0, 255)
    for i, line in enumerate(lines):
        draw.text((20, 20 + i * 70), line, fill=colour, font=font)
    buf = io.BytesIO()
    img.save(buf, "PNG")
    return buf.getvalue()


def tall_screenshot(top_line: str, bottom_line: str, width: int = 1080,
                    height: int = 4000) -> bytes:
    """A long phone screenshot with text at the very top and the very bottom."""
    font = ImageFont.load_default(size=44)
    img = Image.new("RGB", (width, height), "white")
    draw = ImageDraw.Draw(img)
    draw.text((30, 40), top_line, fill="black", font=font)
    draw.text((30, height - 120), bottom_line, fill="black", font=font)
    buf = io.BytesIO()
    img.save(buf, "PNG")
    return buf.getvalue()


def progressive_jpeg_with_empty_scans(extra_scans: int, side: int = 256) -> bytes:
    """Progressive JPEG with `extra_scans` empty SOS segments after the first scan."""
    buf = io.BytesIO()
    Image.new("RGB", (side, side), (128, 128, 128)).save(buf, "JPEG", progressive=True)
    data = buf.getvalue()
    first_sos = data.index(b"\xff\xda")
    next_marker = data.index(b"\xff\xda", first_sos + 2)  # start of the second scan
    empty_sos = b"\xff\xda\x00\x08\x01\x01\x00\x00\x00\x00"
    return data[:next_marker] + empty_sos * extra_scans + data[next_marker:]


def eps_like(size: int = 4_900_000) -> bytes:
    """Not an allowlisted format: a large EPS-looking file renamed .png."""
    return b"%!PS-Adobe-3.0\n" + b"%\n" * ((size - 16) // 2)
