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


# ---- QR codes (milestone 3.5). Encoded with OpenCV, decoded by zxing-cpp in the app, so
# the encoder is independent of the decoder under test. SYNTHETIC: clean, generated codes
# are far easier than real photos and screenshots.
def qr_array(payload: str, module_px: int = 6):
    import cv2
    import numpy as np
    small = cv2.QRCodeEncoder.create().encode(payload)  # 1 px per module, quiet zone included
    return np.kron(small, np.ones((module_px, module_px), dtype=np.uint8))


def qr_screenshot(payloads: list[str], lines: list[str] = (), *, width: int = 900,
                  dark_mode: bool = False, damage: bool = False, module_px: int = 6,
                  fmt: str = "PNG", damage_index: int | None = None) -> bytes:
    """Optional text lines on top, then each QR code below the previous one.
    `damage` damages every code; `damage_index` only the code at that position."""
    import numpy as np
    codes = [qr_array(p, module_px) for p in payloads]
    height = 40 + 70 * len(lines) + sum(c.shape[0] + 40 for c in codes) + 20
    img = Image.new("L", (width, max(height, 64)), 255)
    draw = ImageDraw.Draw(img)
    font = ImageFont.load_default(size=34)
    for i, line in enumerate(lines):
        draw.text((20, 20 + i * 70), line, fill=0, font=font)
    arr = np.array(img)
    y = 40 + 70 * len(lines)
    for i, code in enumerate(codes):
        h, w = code.shape
        if damage or i == damage_index:  # wipe a band through the middle: found, not decodable
            code = code.copy()
            code[h // 2 - h // 6: h // 2 + h // 6, :] = 255
        arr[y:y + h, 40:40 + w] = code
        y += h + 40
    if dark_mode:
        arr = 255 - arr
    buf = io.BytesIO()
    Image.fromarray(arr).convert("RGB").save(buf, fmt)
    return buf.getvalue()


def finder_pattern_grid(height: int, width: int) -> bytes:
    """ADVERSARIAL: tiled 1-px QR finder patterns. Found by the QR review: the decoder's
    work grows faster than the image area (2000x12500 took 208 s before the time limit)."""
    import numpy as np
    f = np.zeros((7, 7), np.uint8)
    f[1:6, 1:6] = 255
    f[2:5, 2:5] = 0
    tile = np.full((8, 8), 255, np.uint8)
    tile[:7, :7] = f
    grid = np.tile(tile, (height // 8 + 1, width // 8 + 1))[:height, :width]
    buf = io.BytesIO()
    Image.fromarray(grid).save(buf, "PNG")
    return buf.getvalue()


def checkbox_form() -> bytes:
    """A form with ticked-style checkboxes: no QR code, but shaped like finder patterns."""
    img = Image.new("RGB", (900, 700), "white")
    d = ImageDraw.Draw(img)
    font = ImageFont.load_default(size=30)
    for k in range(5):
        for x in (40, 500):
            d.rectangle([x, 40 + k * 120, x + 28, 68 + k * 120], outline="black", width=4)
            d.rectangle([x + 8, 48 + k * 120, x + 20, 60 + k * 120], fill="black")
        d.text((140, 45 + k * 120), f"I agree to term {k}", fill="black", font=font)
    buf = io.BytesIO()
    img.save(buf, "PNG")
    return buf.getvalue()
