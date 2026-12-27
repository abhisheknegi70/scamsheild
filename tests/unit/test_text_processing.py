"""Unit tests for normalisation and entity extraction.

All messages in tests are hand-written fixtures that exercise code paths.
They are NOT data and must never be used to report performance.
"""

import time

from scamshield.entities import extract, parse_upi_link
from scamshield.normalise import devanagari_ratio, mixed_script_tokens, normalise


def test_zero_width_removed_and_offsets_align():
    doc = normalise("p\u200bay   now")
    assert doc.cleaned == "pay now"
    assert len(doc.folded) == len(doc.cleaned)


def test_cyrillic_lookalike_folded_for_matching_but_kept_for_display():
    doc = normalise("p\u0430ytm")  # Cyrillic 'а'
    assert doc.folded == "paytm"
    assert doc.cleaned != "paytm"
    assert mixed_script_tokens(doc.cleaned) == ["p\u0430ytm"]


def test_fullwidth_letters_normalised_by_nfkc():
    assert normalise("\uff2b\uff39\uff23").cleaned == "KYC"


def test_devanagari_ratio():
    assert devanagari_ratio("आपका खाता") > 0.9
    assert devanagari_ratio("your account") == 0.0


def test_extract_urls_phones_upi_amounts():
    text = ("Pay Rs. 1,500 to fake.name@ybl or call +91 98765 43210. "
            "Visit http://example-kyc.top/a?b=1. Mail me at someone@gmail.com")
    ex = extract(normalise(text).cleaned)
    assert [s.value for s in ex.urls] == ["http://example-kyc.top/a?b=1"]
    assert [s.value for s in ex.phones] == ["9876543210"]
    assert [s.value for s in ex.upi_ids] == ["fake.name@ybl"]  # email is not a UPI id
    assert ex.amounts and ex.amounts[0].value.startswith("Rs. 1,500")


def test_bare_domain_detected_but_not_email_domain():
    ex = extract("go to sbi-update.xyz now, or write to a@b.com")
    assert [s.value for s in ex.urls] == ["sbi-update.xyz"]


def test_upi_link_parsed():
    link = parse_upi_link("upi://pay?pa=merchant@okbank&pn=Shop&am=499.00&tn=refund")
    assert (link.payee_vpa, link.amount, link.note) == ("merchant@okbank", "499.00", "refund")


def test_extraction_is_fast_on_adversarial_input():
    nasty = ("a." * 2400) + "!"
    start = time.perf_counter()
    extract(nasty)
    assert time.perf_counter() - start < 1.0
