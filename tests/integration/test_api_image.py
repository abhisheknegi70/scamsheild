"""Screenshot endpoint: success path, rejections, limits and privacy of error messages."""

import base64
import os

from fastapi.testclient import TestClient

from scamshield import pipeline
from scamshield.api.main import app
from scamshield.ocr import OcrUnavailable
from scamshield.schemas import AnalysisWithOcr
from tests.fixtures_images import bomb_png, render_text

client = TestClient(app)
PATH = "/v1/analyze/image"


def b64(data: bytes) -> str:
    return base64.b64encode(data).decode()


def test_screenshot_returns_verdict_and_ocr_text():
    r = client.post(PATH, json={"image_base64": b64(render_text())})
    assert r.status_code == 200
    body = AnalysisWithOcr.model_validate(r.json())
    assert body.risk_level == "high" and "kyc" in body.ocr.text.lower()


def test_data_url_prefix_is_accepted():
    r = client.post(PATH, json={"image_base64": "data:image/png;base64," + b64(render_text())})
    assert r.status_code == 200


def test_invalid_base64_and_non_images_are_422_with_safe_message():
    r = client.post(PATH, json={"image_base64": "@@@not base64@@@"})
    assert r.status_code == 422 and "base64" in r.json()["detail"]
    r = client.post(PATH, json={"image_base64": b64(b"%PDF-1.7 not an image")})
    assert r.status_code == 422 and "PNG, JPEG or WebP" in r.json()["detail"]


def test_oversized_image_is_413():
    r = client.post(PATH, json={"image_base64": b64(os.urandom(5 * 1024 * 1024 + 1))})
    assert r.status_code == 413


def test_decompression_bomb_is_422():
    r = client.post(PATH, json={"image_base64": b64(bomb_png())})
    assert r.status_code == 422 and "dimensions" in r.json()["detail"]


def test_ocr_unavailable_is_503(monkeypatch):
    def boom(*a, **k):
        raise OcrUnavailable("Reading the screenshot took too long.")
    monkeypatch.setattr("scamshield.api.main.analyze_image", boom)
    r = client.post(PATH, json={"image_base64": b64(render_text())})
    assert r.status_code == 503 and "took too long" in r.json()["detail"]


def test_validation_error_does_not_echo_the_image_or_text():
    secret = "MY-SECRET-ACCOUNT-1234567890"
    r = client.post(PATH, json={"image_base64": b64(b"x"), "text": secret, "extra": secret})
    assert r.status_code == 422 and secret not in r.text


def test_image_body_limit_is_per_path():
    big_json = {"image_base64": b64(os.urandom(1_000_000))}  # ~1.3 MB body
    assert client.post(PATH, json=big_json).status_code != 413          # allowed here
    assert client.post("/v1/analyze", json={"text": "a" * 200_000}).status_code == 413


def test_pasted_text_is_combined_with_screenshot(monkeypatch):
    from scamshield.ocr import OcrResult
    monkeypatch.setattr(pipeline, "read_image", lambda data, cfg=None: OcrResult(
        text="", lines=[], mean_confidence=None, engine="fake"))
    r = client.post(PATH, json={"image_base64": b64(render_text()),
                                "text": "Enter your UPI PIN to receive Rs 5000 cashback"})
    assert r.status_code == 200 and r.json()["risk_level"] == "high"


# ---- OCR review regressions ----
def test_chunked_upload_without_length_is_refused():
    def body():
        yield b'{"image_base64": "'
        yield b"A" * 1000
        yield b'"}'
    r = client.post(PATH, content=body(), headers={"content-type": "application/json"})
    assert r.status_code == 411


def test_size_limits_agree_and_always_give_the_friendly_message():
    just_over = client.post(PATH, json={"image_base64": b64(os.urandom(5_300_000))})
    assert just_over.status_code == 413 and "5 MB" in just_over.json()["detail"]
    too_long = client.post(PATH, json={"image_base64": "A" * 7_150_000})  # > schema limit
    assert too_long.status_code == 413 and "5 MB" in too_long.json()["detail"]


def test_more_rejections_are_safe_422s():
    from tests.fixtures_images import gif
    for payload in ({"image_base64": b64(gif())},
                    {"image_base64": "data:text/plain;base64," + b64(render_text())},
                    {"image_base64": ""}):
        r = client.post(PATH, json=payload)
        assert r.status_code == 422, payload["image_base64"][:30]


def test_link_sent_with_screenshot_is_analysed(monkeypatch):
    from scamshield.ocr import OcrResult
    monkeypatch.setattr(pipeline, "read_image", lambda data, cfg=None: OcrResult(
        text="", lines=[], mean_confidence=None, engine="fake"))
    r = client.post(PATH, json={"image_base64": b64(render_text()),
                                "url": "http://sbi-kyc-update.top/login"})
    assert r.status_code == 200 and r.json()["risk_level"] in ("suspicious", "high")


def test_fake_content_length_with_chunked_encoding_is_refused():
    r = client.post(PATH, content=b'{"image_base64": "x"}',
                    headers={"content-type": "application/json", "transfer-encoding": "chunked"})
    assert r.status_code == 411


def test_image_path_body_cap_is_enforced_by_the_middleware():
    # Not JSON: if the middleware cap were missing this would be a 422 parse error instead.
    r = client.post(PATH, content=b"x" * 7_300_000, headers={"content-type": "application/json"})
    assert r.status_code == 413 and "5 MB" in r.json()["detail"]


# ---- QR codes (milestone 3.5) ----
def test_qr_code_in_screenshot_is_decoded_and_returned(monkeypatch):
    from scamshield import ocr
    from scamshield.ocr import OcrResult
    from tests.fixtures_images import qr_screenshot

    class FakeEngine:  # real image decoding and QR reading; only the OCR model is faked
        def read(self, rgb, deadline):
            return OcrResult(text="Your OLX payment is ready. Scan this QR to receive Rs 4999.",
                             engine="fake")
    monkeypatch.setattr(ocr, "get_engine", lambda: FakeEngine())
    upi = "upi://pay?pa=refund.desk@ybl&pn=Refund%20Desk&am=4999"
    r = client.post(PATH, json={"image_base64": b64(qr_screenshot([upi]))})
    assert r.status_code == 200
    body = AnalysisWithOcr.model_validate(r.json())
    assert body.risk_level == "high"
    assert body.qr.codes[0].kind == "upi_payment" and body.qr.codes[0].payee_vpa == "refund.desk@ybl"
    assert any(e.rule_id == "UP-RECV-001" for e in body.evidence)
