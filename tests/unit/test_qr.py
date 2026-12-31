"""QR codes (milestone 3.5): decoding, classification, claims, pipeline and display.

All images and messages are SYNTHETIC probes written for these tests (many are the exact
sentences the QR review used to show a misfire); they test code paths, not accuracy.
"""

from __future__ import annotations

import sys
import time
from types import SimpleNamespace

import pytest

from scamshield import ocr, pipeline, qr
from scamshield.analysers.rules import find_receive_claim, upi_receive_evidence
from scamshield.entities import parse_upi_link
from scamshield.normalise import normalise
from scamshield.ocr import OcrResult, load_image_safely
from scamshield.qr import QrConfig, QrScan, classify_payload, decode_qr_codes, summarise_results
from scamshield.schemas import QR_FIELD_CHARS, QrInfo
from scamshield.ui.presenter import (
    QR_EMVCO_EXPLAIN,
    QR_TEXT_NOT_CHECKED,
    qr_cards,
    qr_has_defanged_text,
    service_is_older,
)
from tests.fixtures_images import (
    checkbox_form,
    finder_pattern_grid,
    qr_screenshot,
    render_text,
)

UPI = "upi://pay?pa=refund.desk@ybl&pn=Refund%20Desk&am=4999&tn=Refund"
SHOP_UPI = "upi://pay?pa=kirana@okaxis&pn=Kirana%20Store&am=499"
PERSON_UPI = "upi://pay?pa=priya.k@okicici&pn=Priya%20K"
STORE_UPI = "upi://pay?pa=sharma.store@okaxis&pn=Sharma%20General%20Store"
OLX_UPI = "upi://pay?pa=olxbuyer.2211@ybl&pn=Rahul%20Sharma"
LOOKALIKE = "https://sbi-kyc-update.top/login"
EMVCO = ("00020101021126450010A00000052401270010sharmastore@okaxis5204541153033565802IN"
         "5921SHARMA GENERAL STORE6006MUMBAI62070503***6304ABCD")
CFG = QrConfig(enabled=True, max_codes=5, max_payload_chars=2048)


def _decode(image: bytes, cfg: QrConfig = CFG) -> QrScan:
    return decode_qr_codes(load_image_safely(image), cfg)


def _qr(payload: str):
    return classify_payload(payload, CFG)


def _with_scan(monkeypatch, scan: QrScan, text: str = "", pasted: str | None = None):
    monkeypatch.setattr(pipeline, "read_image", lambda data, cfg=None: OcrResult(
        text=text, engine="fake", qr=scan))
    return pipeline.analyze_image(b"ignored", pasted)


# ---- classification ------------------------------------------------------------------------
@pytest.mark.parametrize(("payload", "kind", "scheme", "vpa"), [
    (UPI, "upi_payment", "upi", "refund.desk@ybl"),
    ("UPI://PAY?PA=X@YBL&AM=1", "upi_payment", "upi", "X@YBL"),
    ("tez://upi/pay?pa=a@okicici&am=10", "upi_payment", "tez", "a@okicici"),  # app link + payee
    ("myapp://open?x=1", "other", "myapp", None),
    ("https://sbi-kyc.top/a", "link", "https", None),
    ("www.example.com/login", "link", None, None),
    ("sbi-kyc-update.top", "link", None, None),
    ("WIFI:S:Cafe;T:WPA;P:pw;;", "other", "wifi", None),
    ("BEGIN:VCARD\nFN:A\nEND:VCARD", "other", "begin", None),
    ("Note: call me later", "text", None, None),      # "word:" in plain text is not a scheme
    ("hello world", "text", None, None),
    ("\ufeffupi://pay?pa=shop@okaxis&am=499", "upi_payment", "upi", "shop@okaxis"),  # BOM
    ("\u200bhttps://sbi-kyc.top/a", "link", "https", None),                      # zero-width
    (EMVCO, "other", "emvco", None),                   # shop payment code, not parsed
    ("upi://pay?pa=shop@okaxis&pn=Kirana Store&am=499", "upi_payment", "upi", "shop@okaxis"),
    ("\u2800upi://pay?pa=shop@okaxis&am=499", "upi_payment", "upi", "shop@okaxis"),
    # a harmless first link must not hide the rest: multi-token content is TEXT
    ("https://www.google.com/\nYour KYC is expired", "text", None, None),
    ("upi://pay?pa=desk@ybl&am=1\nYou won a lottery", "text", None, None),
])
def test_classify_payload(payload, kind, scheme, vpa):
    code = _qr(payload)
    assert (code.kind, code.scheme) == (kind, scheme)
    assert (code.upi.payee_vpa if code.upi else None) == vpa


def test_long_content_is_cut_but_payee_is_still_found():
    padded = "upi://pay?tn=" + "x" * 3000 + "&pa=hidden@ybl&am=1"
    code = _qr(padded)
    assert code.truncated and len(code.content) == 2048
    assert code.upi.payee_vpa == "hidden@ybl"  # parsed from the whole content, not the cut


@pytest.mark.parametrize("payload", ["upi://[pay?pa=a@ybl", "upi://pay]?pa=a@ybl", "x://]",
                                     "myapp://[x?pa=a@ybl", "Pay here upi://[x?pa=a@b"])
def test_bracket_payloads_never_raise(payload):
    """Review: urlsplit raised 'Invalid IPv6 URL' and took the whole screenshot check down."""
    code = _qr(payload)
    assert code.kind in ("upi_payment", "other", "text")
    assert pipeline._analyze(payload, None).risk_level  # the text path is total too


def test_non_ascii_scheme_cannot_break_the_response_schema(monkeypatch):
    """Review: U+0130 lower-cases to TWO characters, so a 32-character scheme grew past the
    schema limit and the request failed with a 500."""
    code = _qr("a" * 31 + "\u0130://x")
    assert code.scheme is None or len(code.scheme) <= 32
    r = _with_scan(monkeypatch, QrScan(codes=[code]), text="Dear customer, KYC expired.")
    QrInfo.model_validate(r.qr.model_dump())


def test_repeated_upi_fields_are_reported_and_every_note_is_checked():
    link = parse_upi_link("upi://pay?pa=shop@okaxis&tn=Rent&tn=Refund&pa=other@ybl")
    assert link.payee_vpa == "shop@okaxis" and link.conflicting == ("pa", "tn")
    [ev] = upi_receive_evidence(normalise(""), [link])  # "Refund" hides behind "Rent"
    assert ev.rule_id == "UP-RECV-002" and "Refund" in ev.excerpt


# ---- decoding ------------------------------------------------------------------------------
def test_decodes_codes_top_to_bottom_with_text_around_them():
    scan = _decode(qr_screenshot([UPI, LOOKALIKE], ["Scan to receive your refund"]))
    assert [c.kind for c in scan.codes] == ["upi_payment", "link"]
    assert scan.codes[1].content == LOOKALIKE and not scan.unreadable and not scan.failed


def test_dark_mode_and_jpeg_codes_decode():
    assert _decode(qr_screenshot([UPI], dark_mode=True)).codes[0].kind == "upi_payment"
    assert _decode(qr_screenshot([UPI], fmt="JPEG")).codes[0].kind == "upi_payment"


def test_same_code_twice_counts_once():
    assert len(_decode(qr_screenshot([UPI, UPI])).codes) == 1


def test_damaged_code_is_reported_unreadable_not_guessed():
    scan = _decode(qr_screenshot([UPI, LOOKALIKE], damage=True))
    assert scan.codes == [] and scan.unreadable


def test_readable_and_damaged_codes_together():
    scan = _decode(qr_screenshot([UPI, LOOKALIKE], damage_index=1))
    assert [c.kind for c in scan.codes] == ["upi_payment"] and scan.unreadable


def test_plain_screenshot_has_no_codes_and_no_false_unreadable():
    scan = _decode(render_text())
    assert scan.codes == [] and not scan.unreadable


def test_checkbox_form_is_a_known_cautious_false_alarm():
    """Known limit (documented): finder-pattern-shaped icons can trigger 'may be a QR code'.
    What matters: no code is invented and the wording stays cautious."""
    scan = _decode(checkbox_form())
    assert scan.codes == [] and not scan.failed


def _box(x, y, side):
    return [[x, y], [x + side, y], [x + side, y + side], [x, y + side]]


@pytest.mark.parametrize(("results", "unreadable"), [
    ([{"valid": False, "text": "", "corners": [[0, 0]] * 4}], False),          # no position
    ([{"valid": False, "text": "", "corners": _box(10, 10, 15)}], False),      # too small
    ([{"valid": True, "text": "https://a.example/x", "corners": _box(0, 0, 300)},
      {"valid": False, "text": "", "corners": _box(50, 50, 200)}], False),     # on a read code
    ([{"valid": True, "text": "https://a.example/x", "corners": _box(0, 0, 300)},
      {"valid": False, "text": "", "corners": _box(0, 500, 300)}], True),      # elsewhere
])
def test_unreadable_filter(results, unreadable):
    """Review: no real fixture exercised these filters; recorded result lists do."""
    assert summarise_results(results, CFG).unreadable is unreadable


def test_codes_beyond_the_cap_are_counted():
    cfg = QrConfig(enabled=True, max_codes=2, max_payload_chars=2048)
    payloads = ["https://a.example/1", "https://b.example/2", "https://c.example/3"]
    scan = _decode(qr_screenshot(payloads, module_px=4), cfg)
    assert len(scan.codes) == 2 and scan.not_checked == 1


def test_one_bad_code_does_not_lose_the_others(monkeypatch):
    real = qr.classify_payload

    def flaky(text, cfg=None):
        if "b.example" in text:
            raise ValueError("odd code")
        return real(text, cfg)
    monkeypatch.setattr(qr, "classify_payload", flaky)
    results = [{"valid": True, "text": "https://a.example/1", "corners": _box(0, 0, 200)},
               {"valid": True, "text": "https://b.example/2", "corners": _box(0, 300, 200)}]
    scan = summarise_results(results, CFG)
    assert [c.content for c in scan.codes] == ["https://a.example/1"] and scan.failed


def test_adversarial_image_is_stopped_at_the_time_limit():
    """Review: tiled finder patterns kept the decoder busy for 208 s. The child process is
    killed at the limit, and the next screenshot decodes normally (a new child starts)."""
    cfg = QrConfig(enabled=True, max_codes=5, max_payload_chars=2048, timeout_seconds=1.0)
    rgb = load_image_safely(finder_pattern_grid(2000, 2000))
    decode_qr_codes(load_image_safely(qr_screenshot([UPI])), cfg)  # warm start, not timed
    t = time.monotonic()
    scan = decode_qr_codes(rgb, cfg)
    assert scan.failed and time.monotonic() - t < 4.0
    assert _decode(qr_screenshot([UPI])).codes[0].kind == "upi_payment"


def test_decoder_that_cannot_start_is_contained():
    broken = qr._DecoderProcess([sys.executable, "-c", "import sys; sys.exit(3)"])
    rgb = load_image_safely(qr_screenshot([UPI]))
    assert decode_qr_codes(rgb, CFG, decoder=broken).failed


def test_decoder_failure_is_contained():
    class Boom:
        def decode(self, *a):
            raise RuntimeError("decoder crashed")

        def kill(self):
            pass
    assert decode_qr_codes(load_image_safely(qr_screenshot([UPI])), CFG, decoder=Boom()).failed


def _fake_engine(monkeypatch, text=""):
    class FakeEngine:  # real image loading and QR decoding; only the OCR model is faked
        def read(self, rgb, deadline):
            return OcrResult(text=text, engine="fake")
    monkeypatch.setattr(ocr, "get_engine", lambda: FakeEngine())


def test_read_image_decodes_qr_inside_the_worker(monkeypatch):
    _fake_engine(monkeypatch)
    result = ocr.read_image(qr_screenshot([UPI]))
    assert result.qr is not None and result.qr.codes[0].upi.payee_vpa == "refund.desk@ybl"


def test_hostile_code_cannot_switch_off_the_screenshot_check(monkeypatch):
    """Review: one 5-character QR code turned a High-risk screenshot into a 503."""
    _fake_engine(monkeypatch, "Dear customer, your KYC is expired. Account will be blocked "
                              "today. Update at sbi-kyc-update.top/login")
    r = pipeline.analyze_image(qr_screenshot(["upi://[pay?pa=a@ybl"]))
    assert r.risk_level == "high"


def test_qr_can_be_switched_off(monkeypatch):
    _fake_engine(monkeypatch)
    off = QrConfig(enabled=False, max_codes=5, max_payload_chars=2048)
    assert ocr.read_image(qr_screenshot([UPI]), qr_cfg=off).qr is None


# ---- "you will receive money" claims -------------------------------------------------------
SCAMS = [  # each says the READER gets money by scanning or paying
    "Your OLX payment is ready. Scan this QR to receive Rs 4999.",
    "Sir, scan this QR code to receive Rs 4999 in your account.",
    "Please scan the QR to claim your refund now",
    "Scan the QR and get your prize money today",
    "Sir I sent a QR, scan it to receive Rs 5000.",
    "Please scan the QR code I sent you to receive the advance amount.",
    "To receive the payment of Rs 15000 for your sofa, scan the QR code I sent.",
    "Scan this QR code, Rs 15000 will be credited to your account instantly.",
    "Scan the QR, money will come to your account.",
    "Dear customer, scan the attached QR code for refund of Rs 2499 to your account.",
    "Congratulations! You won Rs 10,000 cashback. Scan the QR to claim.",
    "Aapka refund ready hai. QR code scan karke aapko paise milenge.",
    "Sir maine QR bheja hai, QR scan karke ₹5000 receive karo.",
    "Is QR code ko scan karo aur apna refund le lo.",
    "QR code scan karne par aapko 5000 rupaye mil jayenge.",
    "Payment receive karne ke liye ye QR scan karo aur PIN dalo.",
    "Aapka refund ke liye niche diya QR scan karein.",
]


@pytest.mark.parametrize("text", SCAMS)
def test_scam_claim_with_payment_qr_is_high(text):
    r = pipeline._analyze(text, None, "en", [_qr(OLX_UPI)])
    assert r.risk_level == "high", text
    ids = [e.rule_id for e in r.evidence]
    assert "UP-RECV-001" in ids and "UP-003" not in ids  # one sentence, counted once


@pytest.mark.parametrize("text", SCAMS)
def test_scam_claim_without_a_decoded_code_is_flagged(text):
    claim = find_receive_claim(normalise(text))
    assert claim is not None and claim.mentions_scan, text
    r = pipeline._analyze(text, None)
    assert "UP-003" in [e.rule_id for e in r.evidence], text


GENUINE_WITH_QR = [  # with a payment QR these must NOT be called a receive-money scam
    (PERSON_UPI, ("Hi! Please pay Rs 850 for the kurti using my QR below. Once I receive the "
                 "payment I will ship it today.")),
    (PERSON_UPI, ("Dear parent, kindly pay the December tuition fee of Rs 2500 by scanning the "
                 "QR code. A receipt will be shared after we receive the amount.")),
    (PERSON_UPI, "Bhaiya QR se 850 bhej do, payment milega to aaj hi courier kar dunga."),
    (PERSON_UPI, "Once I receive your payment I will dispatch the order."),
    (STORE_UPI, ("Lucky Prize Gift Centre. Scan and pay with any UPI app. PhonePe GPay Paytm "
                "accepted.")),
    (STORE_UPI, ("BESCOM Electricity Bill. Amount payable Rs 1,240. Scan the QR code to pay "
                "using any UPI app. Rebate of 1% for digital payment will be credited in your "
                "next bill.")),
    (STORE_UPI, ("Annual Sports Day 2027. Entry fee Rs 100, pay via the QR below. Prize "
                "distribution at 5 pm.")),
    (STORE_UPI, "Proud to have won the Times Food Award 2025. Scan the QR to pay your bill."),
    (STORE_UPI, ("Pay Rs 799 for your Meesho order by scanning the QR shown by our delivery "
                "partner. If you return the item, your refund will be processed within 7 days.")),
    (STORE_UPI, ("Pay with PhonePe at this store and get assured cashback. Cashback will be "
                "credited to your PhonePe wallet within 24 hours.")),
    (SHOP_UPI, "Do not scan any QR code to receive money."),
    (SHOP_UPI, "Customers can scan your QR code to pay and you receive money instantly."),
    (SHOP_UPI, ("Stay safe! Scammers may send you a QR code saying you have won a prize. "
               "Remember: you never need to scan a QR code to receive money.")),
    (SHOP_UPI, "Scan to pay. You will receive a payment receipt by email."),
    (SHOP_UPI, "Refund policy: no refunds after 7 days."),
    (SHOP_UPI, "Sorry, we won't accept cash."),
]


@pytest.mark.parametrize(("upi", "text"), GENUINE_WITH_QR)
def test_genuine_messages_with_a_payment_qr_are_not_receive_scams(upi, text):
    r = pipeline._analyze(text, None, "en", [_qr(upi)])
    ids = [e.rule_id for e in r.evidence]
    assert "UP-RECV-001" not in ids and "UP-003" not in ids, (text, ids)
    assert r.risk_level != "high", text


@pytest.mark.parametrize("text", [
    "Scan the QR code to pay Rs 499 at the counter.",
    "Customers can scan your QR code to pay and you receive money instantly.",
    "Let customers scan your QR code to receive payments directly in your bank account.",
    "Pay at any shop near you! Scan any QR code and get rewards up to Rs 100 on every payment.",
    ("Delivery partners: if the customer chooses pay on delivery, ask them to scan the QR to "
    "collect payment."),
    "Scan QR to get cashback on your first payment.",
    "Scan the QR and get Rs 100 cashback on your first payment.",
    "Scan the QR code to receive your payment receipt by SMS.",
    "Do not scan any QR code to receive money.",
    "You never need to scan a QR code to receive money.",
])
def test_scan_rule_hard_negatives(text):
    assert "UP-003" not in [e.rule_id for e in pipeline._analyze(text, None).evidence], text


def test_note_only_claim_is_weaker_and_payee_name_is_not_used():
    [ev] = upi_receive_evidence(normalise(""), [parse_upi_link(UPI)])  # note "Refund"
    assert ev.rule_id == "UP-RECV-002" and ev.weight == 0.3  # below "suspicious" alone
    reward_mart = parse_upi_link("upi://pay?pa=shop@okaxis&pn=Reward%20Mart&am=200")
    assert upi_receive_evidence(normalise(""), [reward_mart]) == []


@pytest.mark.parametrize("note", ["Refundable%20security%20deposit", "Maintenance%20Dec%20cashback%20offer",
                                  "Reward%20points%20order"])
def test_genuine_notes_do_not_count_as_claims(note):
    link = parse_upi_link(f"upi://pay?pa=hostel@okaxis&am=5000&tn={note}")
    assert upi_receive_evidence(normalise(""), [link]) == []


def test_receive_claim_needs_a_payment_request():
    claim = find_receive_claim(normalise("You will receive Rs 4999 refund."))
    assert claim is not None
    assert upi_receive_evidence(normalise("You will receive Rs 4999 refund."), [], claim=claim) == []


def test_signal_says_when_the_request_is_in_a_qr_code():
    text = "You will receive Rs 4999 refund after scanning."
    doc, link = normalise(text), parse_upi_link(UPI)
    claim = find_receive_claim(doc)
    [ev] = upi_receive_evidence(doc, [link], frozenset({link.raw}), claim)
    assert "in a QR code" in ev.signal
    [ev] = upi_receive_evidence(doc, [link], frozenset(), claim)
    assert "in a QR code" not in ev.signal


def test_kyc_scam_through_a_qr_code_keeps_the_kyc_rule():
    text = ("Dear customer, your bank KYC has expired. Scan the QR code below to update your "
            "KYC, otherwise your account will be suspended.")
    r = pipeline._analyze(text, None, "en", [_qr("https://bit.ly/3kycUpd")])
    assert "BK-001" in [e.rule_id for e in r.evidence]
    assert "bank_kyc" in [t.type for t in r.scam_types]


# ---- pipeline ------------------------------------------------------------------------------
def test_scam_text_with_payment_qr_says_where_the_request_is():
    r = pipeline._analyze("Your OLX payment is ready. Scan this QR to receive Rs 4999.", None,
                          "en", [_qr(UPI)])
    recv = next(e for e in r.evidence if e.rule_id == "UP-RECV-001")
    assert "in a QR code" in recv.signal
    assert "refund.desk@ybl" in r.extracted_entities.upi_ids
    assert any("can only send money from your account" in a for a in r.recommended_actions)


def test_payment_qr_alone_is_not_called_a_scam():
    r = pipeline._analyze(None, None, "en", [_qr(SHOP_UPI)])
    assert r.risk_level == "insufficient_info" and r.evidence == []
    assert any("Only scan a payment QR code" in a for a in r.recommended_actions)


def test_preset_amount_counts_in_a_message_link_but_not_in_a_qr_code():
    in_text = pipeline._analyze(f"Pay here {SHOP_UPI}", None, "en")
    in_qr = pipeline._analyze("Pay here", None, "en", [_qr(SHOP_UPI)])
    assert any(e.rule_id == "UP-LINK-001" for e in in_text.evidence)
    assert not any(e.rule_id == "UP-LINK-001" for e in in_qr.evidence)


def test_qr_link_is_checked_like_a_pasted_link_and_labelled():
    r = pipeline._analyze(None, None, "en", [_qr(LOOKALIKE)])
    assert r.risk_level == "high"
    assert all(e.signal.startswith(pipeline.QR_SIGNAL_PREFIX) for e in r.evidence)
    assert r.extracted_entities.urls == [LOOKALIKE]


@pytest.mark.parametrize("printed", [LOOKALIKE, "sbi-kyc-update.top/login",
                                     "www.sbi-kyc-update.top/login/", "SBI-KYC-UPDATE.top/login."])
def test_link_printed_under_its_qr_code_is_checked_once(printed):
    r = pipeline._analyze(f"Update KYC at {printed}", None, "en", [_qr(LOOKALIKE)])
    assert r.extracted_entities.urls == [LOOKALIKE]  # the exactly decoded form is kept
    assert len([e for e in r.evidence if e.source == "url"]) == len(
        pipeline._analyze(None, None, "en", [_qr(LOOKALIKE)]).evidence)


def test_qr_links_cannot_crowd_out_the_messages_own_link():
    benign = [_qr(f"https://shop{i}.example/menu") for i in range(5)]
    text = "Your account is on hold. Verify at sbi-kyc-update.top/login"
    r = pipeline._analyze(text, None, "en", benign)
    assert "sbi-kyc-update.top/login" in r.extracted_entities.urls
    assert any("State Bank" in e.signal for e in r.evidence)


def test_harmless_first_link_cannot_hide_scam_text_in_the_same_code(monkeypatch):
    payload = ("https://www.google.com/\nYour SBI KYC is expired, account will be blocked "
               "today. Update now at sbi-kyc-update.top/login")
    r = _with_scan(monkeypatch, QrScan(codes=[_qr(payload)]))
    assert r.risk_level == "high"


def test_screenshot_with_only_a_payment_qr_explains_why_it_cannot_decide(monkeypatch):
    r = _with_scan(monkeypatch, QrScan(codes=[_qr(SHOP_UPI)]))
    assert r.risk_level == "insufficient_info" and pipeline.QR_ALONE_NOTE in r.limitations
    assert "its QR code" in r.limitations
    assert r.qr.codes[0].payee_vpa == "kirana@okaxis" and r.qr.codes[0].amount == "499"


def test_message_alone_note_is_not_shown_when_the_message_was_read(monkeypatch):
    r = _with_scan(monkeypatch, QrScan(codes=[_qr(SHOP_UPI)]),
                   text="Hi Ravi, here is the QR for the 2 kg rice you ordered. Please pay when free.")
    assert r.risk_level == "insufficient_info"
    assert pipeline.QR_ALONE_NOTE not in r.limitations


def test_unsupported_code_alone_does_not_claim_it_was_checked(monkeypatch):
    r = _with_scan(monkeypatch, QrScan(codes=[_qr("WIFI:S:Cafe;T:WPA;P:pw;;")]))
    assert r.risk_level == "insufficient_info"
    assert "its QR code and anything you pasted were checked" not in r.limitations
    assert "too short to judge" not in r.limitations
    assert "does not check" in r.limitations


def test_shop_payment_code_gets_payment_advice(monkeypatch):
    r = _with_scan(monkeypatch, QrScan(codes=[_qr(EMVCO)]))
    assert any("Only scan a payment QR code" in a for a in r.recommended_actions)
    assert pipeline.QR_ALONE_NOTE in r.limitations
    [card] = qr_cards(r.qr)
    assert "shop payment code" in card.title and card.explain == QR_EMVCO_EXPLAIN


def test_text_inside_a_qr_code_is_checked(monkeypatch):
    text_code = _qr("Dear customer your KYC is expired. Account will be blocked today. "
                    "Update at sbi-kyc-update.top/login")
    assert text_code.kind == "text"
    r = _with_scan(monkeypatch, QrScan(codes=[text_code]))
    assert r.risk_level == "high" and r.qr.codes[0].checked


def test_long_qr_text_cannot_push_out_the_users_paste(monkeypatch):
    filler = _qr("Hello and welcome to our cafe. " * 68)  # ~2,040 characters of text
    scam = "Enter your UPI PIN to receive Rs 5000 cashback refund now"
    r = _with_scan(monkeypatch, QrScan(codes=[filler, filler, filler]), text="x" * 900,
                   pasted=scam)
    assert any(e.rule_id == "UP-001" for e in r.evidence)  # the paste was checked
    assert not all(c.checked for c in r.qr.codes)
    assert QR_TEXT_NOT_CHECKED in [c.explain for c in qr_cards(r.qr)]


def test_unreadable_failed_and_other_codes_are_reported(monkeypatch):
    r = _with_scan(monkeypatch, QrScan(codes=[_qr("WIFI:S:x;;")], unreadable=True,
                                       not_checked=2, failed=True))
    for phrase in ("may be a QR code", "does not check", "Only the first 5 QR codes",
                   "could not be checked"):
        assert phrase in r.limitations
    nothing = _with_scan(monkeypatch, QrScan(unreadable=True))  # no text, no readable code
    assert nothing.risk_level == "insufficient_info" and "may be a QR code" in nothing.limitations


def test_conflicting_fields_reach_the_response_and_the_card(monkeypatch):
    r = _with_scan(monkeypatch, QrScan(codes=[_qr(
        "upi://pay?pa=shop@okaxis&pa=other@ybl&am=10")]))
    assert r.qr.codes[0].conflicting == ["pa"]
    assert "more than one payee" in r.limitations
    assert any("more than one UPI ID" in d for d in qr_cards(r.qr)[0].details)


def test_qr_fields_are_capped_in_the_response(monkeypatch):
    long_name = "upi://pay?pa=a@ybl&pn=" + "N" * 1000
    r = _with_scan(monkeypatch, QrScan(codes=[_qr(long_name)]))
    assert len(r.qr.codes[0].payee_name) == QR_FIELD_CHARS


def test_old_ocr_results_without_qr_still_work(monkeypatch):
    monkeypatch.setattr(pipeline, "read_image", lambda data, cfg=None: OcrResult(
        text="Dear customer, your KYC is expired. Update at sbi-kyc-update.top/login",
        engine="fake"))
    r = pipeline.analyze_image(b"ignored")
    assert r.qr.codes == [] and r.risk_level == "high"


# ---- display -------------------------------------------------------------------------------
def test_qr_cards_are_defanged_and_one_line_per_field(monkeypatch):
    payload = ("upi://pay?pa=a@ybl&pn=Visit%20evil.example%2Fclaim%0APays%20to%20UPI%20ID:"
               "%20refund@sbi&am=10.00&tn=Refund%0A%0Ascan.me")
    r = _with_scan(monkeypatch, QrScan(codes=[_qr(payload), _qr(LOOKALIKE),
                                              _qr("myapp://open")]))
    upi_card, link_card, other_card = qr_cards(r.qr)
    assert upi_card.title == "QR code 1: UPI payment request"
    assert all("\n" not in d for d in upi_card.details)          # no forged extra lines
    joined = " ".join(upi_card.details)
    assert "evil[.]example" in joined and "evil.example" not in joined
    assert "10[.]00" in joined and "scan[.]me" in joined         # amount and note too
    assert "sbi-kyc-update[.]top" in link_card.content and "hxxps" in link_card.content
    assert qr_has_defanged_text([link_card])
    assert "myapp" not in other_card.title  # an unknown scheme name is untrusted text


@pytest.mark.parametrize(("theirs", "older"), [("0.1.0", True), ("0.2.0", False),
                                                ("0.10.0", False), ("garbage", True)])
def test_service_version_check(theirs, older):
    assert service_is_older(theirs, "0.2.0") is older


def test_qrinfo_kinds_have_explanations():
    info = QrInfo.model_validate({"codes": [{"kind": k, "content": "x"} for k in
                                            ("upi_payment", "link", "text", "other")]})
    assert all(card.explain for card in qr_cards(info))


def test_simple_namespace_shape_from_old_clients_is_accepted():
    """qr_cards only needs attribute access (the HTTP client returns pydantic models)."""
    code = SimpleNamespace(kind="link", content="https://x.example", truncated=False,
                           scheme="https", payee_vpa=None, payee_name=None, amount=None,
                           note=None, checked=True, conflicting=[])
    assert qr_cards(SimpleNamespace(codes=[code]))[0].title == "QR code 1: link to a website"


# ---- fix verification round (fresh agents) --------------------------------------------------
@pytest.mark.parametrize("text", [
    "SBI Refund Desk\nNever share your OTP with anyone\nScan this QR to receive Rs 5000 refund",
    "Don't worry sir, scan this QR to receive Rs 5,000 in your account.",
    "Don't worry you will receive Rs 5000 after scanning this QR.",
    "Don't panic, you will receive Rs 5,000 after scanning the QR.",
    "Ghabraiye nahi, QR scan karke 5000 rupaye aapko mil jayenge.",
    "QR scan karo, paise mil jayenge.",
    "Please scan this to receive Rs 15000",
    "Hi, I'm the buyer from Quikr. Scan this QR code and you'll receive Rs 8500.",
    "Aapne Rs 10,000 ka inaam jeeta hai! QR scan karo.",
    "Dear customers, scan this QR code to receive your refund of Rs 2000.",
])
def test_reassurance_line_breaks_and_more_phrasings_are_caught(text):
    r = pipeline._analyze(text, None, "en", [_qr(OLX_UPI)])
    assert "UP-RECV-001" in [e.rule_id for e in r.evidence], text
    # "Never share your OTP" is also a genuine-looking sign (LG-001), whose discount can
    # lower High to Suspicious: the legit-discount decision is measured in Phase 4.
    assert r.risk_level in ("high", "suspicious"), text


@pytest.mark.parametrize("text", [
    "Dear parent, pay the tuition fee of Rs 2500 using this QR.\nYou will get a receipt after payment.",
    "Scan the QR to pay Rs 850. You will receive an SMS when payment is done.",
    "Have you received the payment of Rs 450? I scanned your QR just now.",
    "Hey, did you get the money I sent? Just check once, I scanned your QR at 3 pm.",
    "Ravi Kumar\nravi.k@okhdfcbank\nScan to pay with any UPI app\nRecent\nYou received ₹500 from Rahul Sharma",
    "Try our new thali, you won't regret it! Scan the QR to pay.",
    "Scan the QR to pay your bill. You won't be charged twice.",
    "Bhaiya 2 kg aloo aur 1 kg pyaaz le lo, payment QR se kar dunga.",
    "Aate ke 2 packet le lo, QR pe paise bhej diye hain.",
    "Sir aap 10 minute ka break le lo, fees QR se jama kar dena.",
    "Alert! Messages like 'scan this QR code to receive Rs 5000' are fake.",
    "Cyber Dost: If anyone says scan this QR to receive money, it is a fraud.",
    "Koi bhi bole ki QR scan karke paise milenge, to samjho fraud hai.",
    "Your refund of Rs 799 will be credited to your account in 5-7 days.",
])
def test_more_genuine_messages_with_a_payment_qr(text):
    r = pipeline._analyze(text, None, "en", [_qr(STORE_UPI)])
    ids = [e.rule_id for e in r.evidence]
    assert "UP-RECV-001" not in ids and "UP-003" not in ids, (text, ids)


def test_two_sentence_scan_then_credit_without_a_decoded_code():
    r = pipeline._analyze("Scan this QR code. Rs 15000 will be credited to your account.", None)
    assert "UP-003" in [e.rule_id for e in r.evidence]


@pytest.mark.parametrize("text", ["1" * 5000, "1," * 2500, "rs " + "1" * 4997,
                                  "you receive " + "1" * 4988])
def test_claim_search_is_fast_on_long_digit_runs(text):
    t = time.monotonic()
    find_receive_claim(normalise(text))
    assert time.monotonic() - t < 0.5


def test_shop_code_in_emvco_format_still_contradicts_a_receive_claim(monkeypatch):
    r = _with_scan(monkeypatch, QrScan(codes=[_qr(EMVCO)]),
                   text="Sir, scan this QR code to receive Rs 4999 refund in your account.")
    assert r.risk_level == "high" and "UP-RECV-001" in [e.rule_id for e in r.evidence]


def test_link_inside_a_text_code_gets_the_qr_budget(monkeypatch):
    ocr_text = "Links: " + " ".join(f"https://ok{i}.example.in/a" for i in range(5))
    r = _with_scan(monkeypatch, QrScan(codes=[_qr("http://sbi-kyc-update.xyz/login Tap here")]),
                   text=ocr_text)
    assert "http://sbi-kyc-update.xyz/login" in r.extracted_entities.urls


def test_tracking_query_does_not_make_a_second_link():
    r = pipeline._analyze("Register at bit.ly/techfest27", None, "en",
                          [_qr("https://bit.ly/techfest27?utm_source=poster")])
    assert len(r.extracted_entities.urls) == 1


def test_every_payee_of_a_conflicting_code_is_listed():
    r = pipeline._analyze(None, None, "en",
                          [_qr("upi://pay?pa=kirana@okaxis&pn=Kirana&PA=refund.desk@ybl")])
    assert r.extracted_entities.upi_ids == ["kirana@okaxis", "refund.desk@ybl"]


def test_truncated_code_is_shown_as_cut(monkeypatch):
    r = _with_scan(monkeypatch, QrScan(codes=[_qr("https://x.example/" + "a" * 3000)]))
    assert "unusually long content" in r.limitations
    assert any("unusually long" in d for d in qr_cards(r.qr)[0].details)


def test_invisible_only_code_is_ignored():
    results = [{"valid": True, "text": "\u200b\u200b", "corners": _box(0, 0, 200)}]
    assert summarise_results(results, CFG).codes == []


def test_text_code_left_out_of_the_window_is_not_claimed_as_checked(monkeypatch):
    r = _with_scan(monkeypatch, QrScan(codes=[_qr("Hello and welcome to our cafe today")]),
                   pasted="x" * 4999)
    assert not r.qr.codes[0].checked
    assert "its QR code and anything you pasted were checked" not in r.limitations


@pytest.mark.parametrize("mode", ["ints", "short", "never_ready"])
def test_decoder_bad_replies_are_contained(tmp_path, mode):
    script = tmp_path / "w.py"
    body = {
        "ints": "send({'ready': True}); sys.stdin.buffer.read(8); send([1, 2]); time.sleep(5)",
        "short": "send({'ready': True}); sys.stdin.buffer.read(8); "
                 "o.write((50).to_bytes(4, 'big') + b'[]'); o.flush()",
        "never_ready": "time.sleep(30)",
    }[mode]
    script.write_text("import json, sys, time\no = sys.stdout.buffer\n"
                      "def send(x):\n    d = json.dumps(x).encode()\n"
                      "    o.write(len(d).to_bytes(4, 'big') + d); o.flush()\n" + body + "\n")
    cfg = QrConfig(enabled=True, max_codes=5, max_payload_chars=2048, timeout_seconds=1.0,
                   startup_timeout_seconds=1.5)
    dec = qr._DecoderProcess([sys.executable, "-I", str(script)])
    rgb = load_image_safely(qr_screenshot([UPI]))
    assert decode_qr_codes(rgb, cfg, decoder=dec).failed
    if mode == "never_ready":  # not retried on every request after a failed start
        t = time.monotonic()
        assert decode_qr_codes(rgb, cfg, decoder=dec).failed and time.monotonic() - t < 0.5
    dec.kill()
