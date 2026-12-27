"""SYNTHETIC FIXTURE GENERATOR: exercises code paths only.

Every row here is machine-generated from a handful of templates. Numbers computed on it
say NOTHING about real performance and must never appear in a report or the viva.
"""

from __future__ import annotations

import random

_SCAM = {
    "internship_fee": [
        "Congratulations {n}, you are selected for the {r} internship. Pay registration fee Rs {a} to confirm.",
        "Work from home job for {n}, earn Rs {a} per day, pay training fee first",
        "Offer letter ready for {r} role, refundable security deposit Rs {a} required today",
    ],
    "bank_kyc": [
        "Dear {n} your KYC is expired, account will be blocked today, update at http://kyc-{w}.top/{a}",
        "{n}, aapka kyc update karein warna account band ho jayega, call {p}",
        "Your bank account is suspended within 24 hours, verify KYC via link http://{w}-verify.xyz",
    ],
    "delivery": [
        "Your parcel is on hold due to incomplete address, pay Rs {s} redelivery fee at http://{w}-post.top",
        "Courier failed to deliver package {a}, update address and pay customs charges now",
    ],
    "upi_collect": [
        "{n}, enter your UPI PIN to receive cashback of Rs {a}",
        "Approve the collect request to claim your refund of Rs {a} now",
    ],
}
_LEGIT = [
    "Your OTP for login is {a}. Do not share it with anyone. - {b}",
    "Rs {a} debited from your account ending {s} on {d}. Not you? Call your bank. - {b}",
    "Hi {n}, your order {a} has been shipped and will arrive on {d}",
    "{n}, are we meeting for lunch at 1 tomorrow?",
    "Your electricity bill of Rs {s} is due on {d}. Pay via the official app.",
    "Interview for the {r} role is scheduled on {d}. No fees are charged at any stage.",
    "Beware: police never arrest anyone over video call. Report fraud at 1930.",
]
_NAMES = ["Ravi", "Asha", "Imran", "Priya", "Karan", "Meena", "Arjun", "Sara"]
_ROLES = ["data analyst", "web developer", "marketing", "HR"]
_WORDS = ["sbi", "secure", "update", "india", "quick", "help"]
_BANKS = ["SBI", "HDFC", "ICICI"]


def _fill(t: str, rng: random.Random) -> str:
    return t.format(n=rng.choice(_NAMES), r=rng.choice(_ROLES), w=rng.choice(_WORDS),
                    a=rng.randint(100, 99999), s=rng.randint(10, 999), p=rng.randint(6000000000, 9999999999),
                    b=rng.choice(_BANKS), d=f"{rng.randint(1, 28)}/{rng.randint(1, 12)}")


def message_rows(n_per_template: int = 6, seed: int = 0) -> list[dict]:
    rng = random.Random(seed)
    rows = []
    for cls, templates in _SCAM.items():
        for ti, t in enumerate(templates):
            for i in range(n_per_template):
                rows.append({"id": f"s-{cls}-{ti}-{i}", "text": _fill(t, rng), "url": "",
                             "label": "scam", "scam_class": cls, "hard_negative": "0",
                             "synthetic": "0"})
    for ti, t in enumerate(_LEGIT):
        for i in range(n_per_template):
            rows.append({"id": f"l-{ti}-{i}", "text": _fill(t, rng), "url": "", "label": "legit",
                         "scam_class": "none", "hard_negative": "1" if ti in (0, 1, 5, 6) else "0",
                         "synthetic": "0"})
    # NOTE: synthetic="0" here only so the split script treats these as ordinary rows; the
    # whole file is synthetic. Tests that check the synthetic guard set "1" explicitly.
    return rows


def url_rows(seed: int = 0) -> list[dict]:
    rng = random.Random(seed)
    rows = []
    for i in range(60):
        w = rng.choice(_WORDS)
        rows.append({"url": f"http://{w}-kyc-{i}.top/login/{rng.randint(1, 999)}?id={i}",
                     "label": "scam", "hard_negative": "0"})
    for i in range(60):
        rows.append({"url": f"https://www.site{i}.com/", "label": "legit",
                     "hard_negative": "1" if i % 4 == 0 else "0"})
    return rows
