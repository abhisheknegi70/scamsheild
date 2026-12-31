"""Headless Streamlit tests using streamlit.testing.v1.AppTest (no browser, no network)."""

from pathlib import Path

import httpx
import pytest

from scamshield.ui import client as ui_client

st_testing = pytest.importorskip("streamlit.testing.v1")
AppTest = st_testing.AppTest

APP = str(Path(__file__).resolve().parents[2] / "ui" / "app.py")


def _run(monkeypatch, text: str = "", url: str = "", backend: str = "local"):
    monkeypatch.setenv("SCAMSHIELD_BACKEND", backend)
    at = AppTest.from_file(APP, default_timeout=60)
    at.run()
    at.text_area(key="message_text").input(text)
    at.text_input(key="message_url").input(url)
    at.button(key="submit").click()
    at.run()
    assert not at.exception, at.exception
    return at


def _markdown_rendered(at) -> list[str]:
    """Every element kind whose value Streamlit renders as Markdown."""
    vals = [m.value for m in at.markdown] + [c.value for c in at.caption]
    vals += [e.value for e in (*at.error, *at.warning, *at.info, *at.success)]
    vals += [h.value for h in at.subheader] + [h.value for h in at.header]
    vals += [t.value for t in at.title] + [getattr(x, "label", "") for x in at.expander]
    return [str(v) for v in vals]


def _all_text(at) -> str:
    parts = [e.value for e in at.text] + [c.value for c in at.code] + _markdown_rendered(at)
    return "\n".join(str(p) for p in parts)


def test_initial_page_renders(monkeypatch):
    monkeypatch.setenv("SCAMSHIELD_BACKEND", "local")
    at = AppTest.from_file(APP, default_timeout=60).run()
    assert not at.exception
    assert "ScamShield" in at.title[0].value
    assert "1930" in _all_text(at)


def test_high_risk_message_shows_verdict_evidence_and_actions_once(monkeypatch):
    at = _run(monkeypatch, text="Your KYC is expired. Account will be blocked today. "
                                "Update now: http://sbi-kyc-update.top/login")
    blob = _all_text(at)
    assert "High risk" in at.error[0].value
    assert "Why we think so" in [s.value for s in at.subheader]
    assert "sbi-kyc-update[.]top" in blob
    assert "sbi-kyc-update.top" not in blob  # bare domain too, not only the http:// form
    assert "%" not in "".join(t.value for t in at.text if "Fake bank" in t.value)
    assert blob.count("call the cybercrime helpline 1930") == 1  # footer not duplicated


def test_markdown_injection_in_message_and_link_box_is_never_rendered(monkeypatch):
    at = _run(monkeypatch, text="Enter your UPI PIN [here](http://evil.top/win) to receive "
                                "Rs 5000 cashback", url="[x](http://evil2.ru/y)")
    assert any("[here](hxxp[:]//evil[.]top/win)" in c.value for c in at.code)
    for v in _markdown_rendered(at):
        assert "evil" not in v and "](" not in v, v


def test_empty_submission_warns(monkeypatch):
    at = _run(monkeypatch, text="   ")
    assert "Please paste a message or a link" in at.warning[0].value


def test_unknown_message_explains_why_up_front_and_says_not_safe(monkeypatch):
    at = _run(monkeypatch, text="Shall we meet for lunch tomorrow at 1?")
    subheaders = [s.value for s in at.subheader]
    assert "Why we could not decide" in subheaders
    assert "Why we think so" not in subheaders
    assert "NOT mean it is safe" in _all_text(at)


def test_api_down_shows_friendly_error(monkeypatch):
    # Hermetic: no real socket. (Review: port 9 may be a live service on some Windows setups.)
    def refuse(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("refused", request=request)

    monkeypatch.setattr(ui_client, "_make_client",
                        lambda: httpx.Client(transport=httpx.MockTransport(refuse)))
    at = _run(monkeypatch, text="hello there friend", backend="http")
    assert "could not be reached" in at.error[0].value


def test_link_box_input_is_defanged_in_every_plain_text_element(monkeypatch):
    at = _run(monkeypatch, url="sbi-kyc.tk/login")
    plain = [t.value for t in at.text] + [c.value for c in at.code] + [str(j.value) for j in at.json]
    assert any("sbi-kyc[.]tk" in p for p in plain)
    assert not any("sbi-kyc.tk" in p for p in plain), plain
    assert any("[.]" in c.value for c in at.caption) or any(
        "cannot be opened by mistake" in c.value for c in at.caption)


def test_screenshot_upload_shows_verdict_and_defanged_ocr_text(monkeypatch):
    from tests.fixtures_images import render_text
    monkeypatch.setenv("SCAMSHIELD_BACKEND", "local")
    at = AppTest.from_file(APP, default_timeout=120)
    at.run()
    at.file_uploader(key="screenshot_0").upload("msg.png", render_text(), "image/png")
    at.button(key="submit").click()
    at.run()
    assert not at.exception, at.exception
    assert "High risk" in at.error[0].value
    assert any(getattr(e, "label", "") == "Text we read from your screenshot" for e in at.expander)
    codes = [c.value for c in at.code]
    assert any("sbi-kyc-update[.]top" in c for c in codes)
    assert not any("sbi-kyc-update.top" in c for c in codes)  # OCR text is defanged too
    ocr_block = next(c for c in codes if "Dear customer" in c)  # the OCR text block
    assert "\n" in ocr_block and "sbi-kyc-update[.]top" in ocr_block  # lines kept, defanged


def test_bad_screenshot_shows_friendly_error(monkeypatch):
    monkeypatch.setenv("SCAMSHIELD_BACKEND", "local")
    at = AppTest.from_file(APP, default_timeout=60)
    at.run()
    at.file_uploader(key="screenshot_0").upload("fake.png", b"not really a png", "image/png")
    at.button(key="submit").click()
    at.run()
    assert not at.exception
    assert "not a supported image" in at.error[0].value


def _upload_and_check(monkeypatch, data, url="", fake_ocr=None):
    if fake_ocr is not None:
        from scamshield import pipeline
        monkeypatch.setattr(pipeline, "read_image", lambda d, cfg=None: fake_ocr)
    monkeypatch.setenv("SCAMSHIELD_BACKEND", "local")
    at = AppTest.from_file(APP, default_timeout=120)
    at.run()
    at.text_input(key="message_url").input(url)
    at.file_uploader(key="screenshot_0").upload("msg.png", data, "image/png")
    at.button(key="submit").click()
    at.run()
    assert not at.exception, at.exception
    return at


def test_link_with_screenshot_is_used_and_inputs_are_stated(monkeypatch):
    from scamshield.ocr import OcrResult
    from tests.fixtures_images import blank_png
    at = _upload_and_check(monkeypatch, blank_png(), url="http://sbi-kyc-update.top/login",
                           fake_ocr=OcrResult(text="", lines=[], mean_confidence=None, engine="f"))
    captions = " ".join(c.value for c in at.caption)
    assert "Checked: your link + your screenshot." in captions
    assert at.error or at.warning  # the scam link is not dropped: a warning-level verdict shows


def test_low_quality_reading_is_flagged_in_the_panel(monkeypatch):
    from scamshield.ocr import OcrLine, OcrResult
    from tests.fixtures_images import blank_png
    fake = OcrResult(text="your kyc is expired at 10:42", lines=[OcrLine("x", 0.4, 0, 0)],
                     mean_confidence=0.4, engine="f", dropped_lines=3)
    at = _upload_and_check(monkeypatch, blank_png(), fake_ocr=fake)
    warnings_ = " ".join(w.value for w in at.warning)
    assert "Check the text above" in warnings_ and "3 line(s) could not be read" in warnings_
    assert any("10:42" in c.value for c in at.code)  # clock times are not bracketed


def test_screenshot_is_cleared_after_a_check(monkeypatch):
    at = _upload_and_check(monkeypatch, render_text_png())
    at.run()  # next interaction
    keys = [u.key for u in at.file_uploader]
    assert keys == ["screenshot_1"] and at.file_uploader[0].value is None


def render_text_png():
    from tests.fixtures_images import render_text
    return render_text()


def test_screenshot_is_cleared_after_a_failed_check_too(monkeypatch):
    from scamshield import pipeline
    from scamshield.ocr import OcrUnavailable

    def fail(data, cfg=None):
        raise OcrUnavailable("Reading the screenshot took too long.")
    monkeypatch.setattr(pipeline, "read_image", fail)
    monkeypatch.setenv("SCAMSHIELD_BACKEND", "local")
    at = AppTest.from_file(APP, default_timeout=60)
    at.run()
    at.file_uploader(key="screenshot_0").upload("msg.png", render_text_png(), "image/png")
    at.button(key="submit").click()
    at.run()
    assert "took too long" in at.error[0].value
    at.run()
    assert [u.key for u in at.file_uploader] == ["screenshot_1"]
    assert at.file_uploader[0].value is None


def test_qr_codes_are_shown_defanged_with_what_they_do(monkeypatch):
    from scamshield.ocr import OcrResult
    from scamshield.qr import QrScan, classify_payload
    from tests.fixtures_images import blank_png
    scan = QrScan(codes=[classify_payload("upi://pay?pa=refund.desk@ybl&pn=Refund&am=4999"),
                         classify_payload("https://sbi-kyc-update.top/login")])
    at = _upload_and_check(monkeypatch, blank_png(),
                           fake_ocr=OcrResult(text="", engine="fake", qr=scan))
    assert any(getattr(e, "label", "") == "QR codes in your screenshot" for e in at.expander)
    texts = [t.value for t in at.text]
    assert "QR code 1: UPI payment request" in texts
    assert "Pays to UPI ID: refund[.]desk@ybl" in texts  # untrusted, so defanged too
    codes = [c.value for c in at.code]
    assert any("sbi-kyc-update[.]top" in c for c in codes)
    assert not any("sbi-kyc-update.top" in c for c in codes)
    assert any("starts a payment FROM your account" in c.value for c in at.caption)


def test_hostile_qr_fields_stay_plain_single_line_and_defanged(monkeypatch):
    """QR review: payee/note text could add lines that looked like ScamShield's labels, and
    amount/note defanging was untested."""
    from scamshield.ocr import OcrResult
    from scamshield.qr import QrScan, classify_payload
    from scamshield.ui.presenter import LINK_NOTICE
    from tests.fixtures_images import blank_png
    payload = ("upi://pay?pa=a@ybl&pn=%5BClaim%5D(http://evil.example)%0APays%20to%20UPI%20ID:"
               "%20refund@sbi&am=10.00&tn=**bold**%20%3Cb%3Ex%3C/b%3E%0Aevil.example")
    scan = QrScan(codes=[classify_payload(payload)])
    at = _upload_and_check(monkeypatch, blank_png(),
                           fake_ocr=OcrResult(text="", engine="fake", qr=scan))
    rendered = "\n".join(_markdown_rendered(at))
    for raw in ("evil.example", "[Claim]", "**bold**", "<b>x</b>", "refund@sbi"):
        assert raw not in rendered, raw  # untrusted text never reaches Markdown
    detail_lines = [t.value for t in at.text if t.value.startswith(("Pays to", "Name in",
                                                                    "Amount in", "Payment note"))]
    assert len(detail_lines) == 4 and all("\n" not in t for t in detail_lines)
    assert not any("evil.example" in t for t in detail_lines)
    assert any("10[.]00" in t for t in detail_lines)
    assert any(c.value == LINK_NOTICE for c in at.caption)


@pytest.mark.parametrize(("scan_kwargs", "needle"), [
    ({"failed": True}, "could not be checked"),
    ({"unreadable": True}, "may be a QR code"),
    ({"not_checked": 2}, "2 more QR codes"),
])
def test_qr_panel_shows_states_without_cards(monkeypatch, scan_kwargs, needle):
    from scamshield.ocr import OcrResult
    from scamshield.qr import QrScan
    from tests.fixtures_images import blank_png
    at = _upload_and_check(monkeypatch, blank_png(),
                           fake_ocr=OcrResult(text="", engine="fake", qr=QrScan(**scan_kwargs)))
    assert any(getattr(e, "label", "") == "QR codes in your screenshot" for e in at.expander)
    assert any(needle in w.value for w in at.warning)


def test_older_service_without_qr_support_is_explained(monkeypatch):
    from scamshield.pipeline import analyze_image
    from tests.fixtures_images import blank_png

    def old_service(image, text=None, url=None):
        result = analyze_image(image, text, url=url)
        result.meta.schema_version = "0.1.0"  # what an API started before the update sends
        return result
    monkeypatch.setattr(ui_client, "analyze_image_local", old_service)
    at = _upload_and_check(monkeypatch, blank_png())
    assert any("older version" in i.value for i in at.info)
