"""PII redaction (milestone 3.7). All examples are SYNTHETIC: invented names and numbers."""

from __future__ import annotations

import pytest

from scamshield.redact import find_pii, redact


@pytest.mark.parametrize(("text", "expected"), [
    ("Call 98765 43210 now", "Call <PHONE> now"),
    ("Call +91-98765-43210 now", "Call <PHONE> now"),
    ("Call 919876543210", "Call <PHONE>"),
    ("Call 09876543210", "Call <PHONE>"),
    ("Office 011-23456789", "Office <PHONE>"),
    ("Your OTP is 482913. Do not share", "Your OTP is <OTP>. Do not share"),
    ("UPI PIN 1234 mat batana", "UPI PIN <OTP> mat batana"),
    ("Aadhaar 2345 6789 0123 linked", "Aadhaar <ID> linked"),
    ("UID: 234567890123", "UID: <ID>"),
    ("PAN ABCDE1234F expired", "PAN <ID> expired"),
    ("Card 4111 1111 1111 1111 blocked", "Card <ACCOUNT> blocked"),
    ("A/c XX4521 debited", "A/c <ACCOUNT> debited"),
    ("card ending in 1111", "card ending in <ACCOUNT>"),
    ("UTR 412345678901 received", "UTR <ACCOUNT> received"),
    ("Pay ravi.kumar@okicici today", "Pay <UPI_ID>@okicici today"),
    ("Mail hr.team@fake-jobs.in", "Mail <EMAIL>@fake-jobs.in"),
    ("Dear Ravi Kumar, your KYC", "Dear <NAME>, your KYC"),
    ("Mr. Sharma will call", "Mr. <NAME> will call"),
])
def test_personal_details_are_replaced(text, expected):
    assert redact(text).text == expected


@pytest.mark.parametrize("text", [
    "Dear Customer, your KYC is pending",             # generic greeting, not a name
    "Hi Sir, please check",
    "Rs 15,00,000 credited",                          # amounts are signals
    "Pay ₹4999 now",
    "Call 1930 or 1800-180-1111",                     # helpline and toll-free
    "Delivery to pin 110001 on 12-05-2024 at 10:30",  # pin code, date, time
    "Update at sbi-kyc-update.top/login",             # scam link is evidence
    "Visit https://bit.ly/3xYz9876543",               # digits inside a link stay
    "Order #45821 shipped",
])
def test_evidence_and_harmless_numbers_are_kept(text):
    r = redact(text)
    assert r.text == text and not r.counts


def test_links_are_never_edited_but_query_strings_are_flagged():
    r = redact("Update at sbi-kyc-update.top/login?mobile=9876543210")
    assert "sbi-kyc-update.top/login?mobile=9876543210" in r.text
    assert any("query string" in w for w in r.warnings)


def test_redaction_is_idempotent_and_counted():
    once = redact("Dear Ravi, OTP 482913, call 98765 43210, pay ravi@ybl")
    assert redact(once.text).text == once.text
    assert once.counts == {"NAME": 1, "OTP": 1, "PHONE": 1, "UPI_ID": 1}
    assert not find_pii(once.text)


def test_hindi_script_gets_a_warning():
    assert any("Hindi script" in w for w in redact("आपका खाता बंद 9876543210").warnings)


# ---- review regressions ----
@pytest.mark.parametrize(("text", "expected"), [
    ("OTP for txn of Rs 5000 at Amazon is 482913", "OTP for txn of Rs 5000 at Amazon is <OTP>"),
    ("OTP valid for 10 mins: 482913", "OTP valid for 10 mins: <OTP>"),
    ("482913 is your OTP for login", "<OTP> is your OTP for login"),
    ("Send 500 rupees 9876543210 pe", "Send 500 rupees <PHONE> pe"),
    ("Pay Rs 500 9876543210 pe bhejo", "Pay Rs 500 <PHONE> pe bhejo"),
    ("Write to rahul.co@gmail.com", "Write to <EMAIL>@gmail.com"),
    ("Pay priya.co@okaxis", "Pay <UPI_ID>@okaxis"),
    ("Card **** **** **** 1234 debited Rs 500", "Card <ACCOUNT> debited Rs 500"),
    ("Debited from a/c **1234", "Debited from a/c <ACCOUNT>"),
    ("A/c X1234 debited", "A/c <ACCOUNT> debited"),
    ("Call 98765 - 43210 now", "Call <PHONE> now"),
    ("Call 98765\u00a043210 now", "Call <PHONE> now"),
    ("Office (011) 23456789", "Office <PHONE>"),
    ("Call \uff19\uff18\uff17\uff16\uff15\uff14\uff13\uff12\uff11\uff10", "Call <PHONE>"),
    ("Dear RAVI, KYC expired", "Dear <NAME>, KYC expired"),
    ("Dear Mr. Sharma, your parcel is held", "Dear Mr. <NAME>, your parcel is held"),
    ("Your pan abcde1234f is blocked", "Your pan <ID> is blocked"),
    ("Vehicle UP14AB1234 challan pending", "Vehicle <ID> challan pending"),
    ("DOB: 14-08-1999", "DOB: <ID>"),
])
def test_review_misses_are_now_redacted(text, expected):
    assert redact(text).text == expected


@pytest.mark.parametrize("text", [
    "OTP bhejo, Rs 5000 refund milega",               # the amount is not an OTP
    "Do not share OTP. Rs 1999 debited",
    "Txn on 12-01-2026 10:45 at Flipkart",            # date + time kept
    "Hearing on 15.01.2026 11:30 AM at CBI office",
    "Dear Paytm User, KYC expired",                   # impersonated brand is evidence
    "Dear Amazon Customer, refund pending",
    "Don't Miss This Offer",
    "Hi URGENT notice",
    "X 2024 model",
])
def test_review_evidence_is_now_kept(text):
    assert redact(text).text == text


def test_second_pass_changes_nothing_after_an_amount():
    once = redact("Dear Ankit,\nYour OTP is 123456 and amount Rs.5000 for INR 15000 payment")
    assert redact(once.text).text == once.text and not find_pii(once.text)


def test_phone_inside_a_link_is_flagged():
    r = redact("Pay at http://kyc-verify.xyz/u/9876543210 now")
    assert "9876543210" in r.text and any("phone- or ID-shaped" in w for w in r.warnings)


def test_long_dotted_text_is_fast():
    import time
    t = time.monotonic()
    redact("a." * 2000)
    assert time.monotonic() - t < 1.0


# ---- verification round ----
@pytest.mark.parametrize(("text", "expected"), [
    ("OTP for order #40551 on Flipkart is 739201", "OTP for order #40551 on Flipkart is <OTP>"),
    ("Your OTP for ITR 2025 refund is 482913", "Your OTP for ITR 2025 refund is <OTP>"),
    ("otp:482913,amt:5000", "otp:<OTP>,amt:5000"),
    ("OTP expires at 2359 hrs. Your OTP is 552211", "OTP expires at 2359 hrs. Your OTP is <OTP>"),
    ("OTP 10 minute tak valid hai: 845512", "OTP 10 minute tak valid hai: <OTP>"),
    ("Your OTP for order 4055 is 7392", "Your OTP for order 4055 is <OTP>"),
    ("Rs 1,500 9876543210 pe bhejo", "Rs 1,500 <PHONE> pe bhejo"),
    ("Call 98765  43210 now", "Call <PHONE> now"),
    ("Call 98765/43210 now", "Call <PHONE> now"),
    ("Namaste Smt. Kamla Devi ji", "Namaste Smt. <NAME> ji"),
    ("Dear Er. Rohit Verma", "Dear Er. <NAME>"),
    ("Dear Mr. O'Brien", "Dear Mr. <NAME>"),
    ("Respected Sir Ramesh", "Respected Sir <NAME>"),
    ("Dear Ravi Kumar Singh Yadav", "Dear <NAME>"),
    ("A/c no. X1234 debited", "A/c no. <ACCOUNT> debited"),
])
def test_verification_misses_are_now_redacted(text, expected):
    r = redact(text)
    assert r.text == expected and redact(r.text).text == r.text  # and stable on a second pass


@pytest.mark.parametrize("text", [
    "*Work from home* Salary *50000* per month",      # WhatsApp bold is not a card mask
    "Call *1930* if you are a victim",
    "Offer ending 2026! Win *5000* cashback",
    "Sale ending 1130 hrs",
    "Do not share OTP with anyone, report to 1930",  # the helpline is not an OTP
    "OTP mat batao kisi ko. Helpline 1930 pe call karo",
    "Interview on 15-01-2026 11 AM",                  # date and hour
    "Txn on 12-01-2026 10.45",
    "Dear Mahindra Finance customer",
    "Dear Students",
    "Hi Mom",
    "Bank IP link: 103.21.45.67/sbi/login update now",  # an IP link is evidence
    "Update KYC at hdfc-reward.loan/claim?id=12345678901 now",
])
def test_verification_evidence_is_now_kept(text):
    assert redact(text).text == text


@pytest.mark.parametrize("text", ["Dear Mr. Kapoor, call DCP Sharma at 022-2345 6789",
                                  "Dear Mrs. Anita Sharma, your KYC", "Namaste Smt. Kamla Devi ji"])
def test_titles_stay_stable_on_a_second_pass(text):
    once = redact(text)
    assert redact(once.text).text == once.text and not find_pii(once.text)


@pytest.mark.parametrize("ch", ["*", "x"])
def test_long_star_or_x_runs_are_fast(ch):
    import time
    t = time.monotonic()
    redact("Alert " + ch * 5000 + " Rs 5000 debited")
    assert time.monotonic() - t < 0.5
