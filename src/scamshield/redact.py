"""First-pass PII redaction for collected messages (milestone 3.7).

Follows docs/labelling_guidelines.md section 4: typed placeholders, scam-side links and
amounts KEPT (they are the evidence). This is a FIRST PASS, not a guarantee: a person must
read every row before it is saved to data/labelled/ (the intake script says so and writes
to the git-ignored data/interim/ folder).

Design choice (alternatives considered):
  * a named-entity model (spaCy/transformers) for names: better name recall, but a large
    download, CPU cost, weak on Hinglish and Indian names without fine-tuning;
  * a cloud PII API: sends the very data we must protect to a third party. Rejected;
  * patterns for structured PII + greeting/title-based name detection. CHOSEN: predictable,
    testable, offline. Its known gap (names elsewhere in the text) is stated on every run.

What is replaced:
  * e-mail local parts   -> <EMAIL>@domain    (domain kept: a scam domain is evidence)
  * UPI ID local parts   -> <UPI_ID>@handle   (handle kept: it names the payment app)
  * Aadhaar-like, PAN (any case), vehicle numbers, dates of birth -> <ID>
  * card, account, transaction numbers (9-19 digits), masked "XX1234"/"**** 1234" -> <ACCOUNT>
  * Indian mobile and landline numbers -> <PHONE>  (toll-free 1800/1860 numbers kept)
  * OTPs and PINs next to those words -> <OTP>   (never an amount: "Rs 5000" stays)
  * names after greetings/titles ("Dear Ravi", "Mr. Sharma", "Dear RAVI KUMAR") -> <NAME>
What is kept: URLs (never edited; a query string or a phone/ID-shaped number inside one is
flagged for manual review), amounts with a currency marker, short numbers (dates, times,
pin codes, 1930), brands after greetings ("Dear Paytm User").
Before matching, no-break spaces become spaces, Unicode dashes become "-", and fullwidth or
Devanagari digits become ASCII digits, so "98765<NBSP>43210" cannot slip through.
"""

from __future__ import annotations

import re
from collections import Counter
from dataclasses import dataclass, field

# Bounded label repetition: an unbounded version was quadratic on long dotted text (review).
_URL = re.compile(r"(?i)\b(?:https?://|www\.)[^\s<>\"']+"
                  r"|\b(?:[a-z0-9-]{1,63}\.){1,6}(?:com|in|net|org|xyz|top|info|co|app|link|click|"
                  r"online|site|live|shop|icu|vip|club|cc|me|ly|gl|to|pw|cfd|sbs|io|biz)\b"
                  r"(?:/[^\s<>\"']*)?")
_EMAIL = re.compile(r"(?i)(?<![\w.+-])[\w.+-]{1,64}@((?:[a-z0-9-]+\.)+[a-z]{2,})\b")
_UPI = re.compile(r"(?i)(?<![\w.+-])[a-z0-9][a-z0-9._-]{1,63}@([a-z][a-z0-9]{1,30})\b(?!\.[a-z])")
_PAN = re.compile(r"(?i)\b[a-z]{5}\d{4}[a-z]\b")
_VEHICLE = re.compile(r"(?i)\b[a-z]{2}[ -]?\d{1,2}[ -]?[a-z]{1,3}[ -]?\d{4}\b")
_DOB = re.compile(r"(?i)\b((?:dob|d\.o\.b\.?|date\s+of\s+birth|born\s+on)\s*[:\-]?\s*)"
                  r"(\d{1,2}[-./]\d{1,2}[-./]\d{2,4})")
# Stars or x's (grouped like a card, or glued to the digits), then the visible digits. A
# single x needs account context, so "X 2024" stays.
_MASKED_ACCOUNT = re.compile(r"(?i)(?<![\w*])(?:(?:x{2,}|\*+)[ -]?){1,4}\d{3,6}\b"
                             r"|(?<=a/c )x\d{3,6}\b|(?<=acct )x\d{3,6}\b|(?<=card )x\d{3,6}\b")
_ENDING_DIGITS = re.compile(r"(?i)\b(ending\s+(?:with\s+|in\s+)?)(\d{3,6})\b")
# OTP: the gap may hold words, durations ("valid for 10 mins") and AMOUNTS as whole tokens,
# but never "<" (so a second pass stops at an existing placeholder), and the captured number
# may not follow a currency marker. Review: the first version turned "Rs 5000" into <OTP>.
_AMOUNT_TOKEN = r"(?:₹|rs\.?|inr)\s?\d[\d,]*(?:\.\d+)?"
_OTP = re.compile(
    r"(?i)\b(otp|one[\s-]time\s+password|verification\s+code|security\s+code|"
    r"(?:upi|atm|card|debit\s+card|credit\s+card)\s+pin|mpin|pin\s+(?:is|no\.?|number))\b"
    r"((?:" + _AMOUNT_TOKEN + r"|\d+\s*(?:mins?|minutes|hrs?|hours|secs?|seconds)\b|[^\d\n<])"
    r"{0,40}?)(?<![₹\d])(?<!rs)(?<!rs )(?<!rs\.)(?<!rs\. )(?<!inr)(?<!inr )(\d{4,8})\b")
_OTP_AFTER = re.compile(r"(?i)(?<![\w.,])(\d{4,8})(\s+is\s+(?:your|the)\s+(?:otp|one[\s-]time\s+"
                        r"password|verification\s+code))\b")
# A run of digits with single separators (space, "-", ".", " - ", or a closing bracket after an
# area code), possibly with +91 or an opening bracket in front. Not followed by ":dd", so
# "12-01-2026 10:45" stays a date and a time (review).
_DIGIT_RUN = re.compile(r"(?<![\w₹])(\+?\(?\d(?:(?:[ \-.]|\s-\s|\)\s?)?\d){5,22})(?![\w])(?!:\d)")
_CURRENCY_BEFORE = re.compile(r"(?i)(?:₹|\brs\.?|\binr|\brupees?)\s*$")
_AADHAAR_CONTEXT = re.compile(r"(?i)\b(?:aadhaa?r|uidai|uid)\b")
_NAME_TOKEN = r"(?:[A-Z][a-z]+|[A-Z]{2,})"
_SALUTATION = re.compile(
    r"\b((?:(?:Dear|Hi|Hello|Hey|Namaste)\s+)(?:(?:Mr|Mrs|Ms|Dr|Shri|Smt|Sir|Madam)\.?\s+)*"
    r"|(?:(?:Mr|Mrs|Ms|Dr|Shri|Smt)\.?\s+)+)"
    r"(" + _NAME_TOKEN + r"(?:\s+" + _NAME_TOKEN + r"){0,2})\b")
_GENERIC = {"customer", "customers", "sir", "madam", "user", "users", "member", "candidate",
            "student", "parent", "applicant", "team", "valued", "friend", "friends", "all",
            "everyone", "there", "ji", "beta", "bhai", "bhaiya", "didi", "aunty", "uncle",
            "guest", "subscriber", "shopper", "citizen", "cardholder", "holder", "partner",
            "account", "client", "patron", "winner", "urgent", "alert", "important",
            "attention", "final", "notice", "warning", "congratulations", "greetings",
            "reminder", "kyc", "otp", "upi", "bank"}
# Impersonated brands are evidence: "Dear Paytm User" must keep "Paytm" (review).
_BRANDS = {"paytm", "amazon", "flipkart", "airtel", "jio", "vi", "bsnl", "sbi", "hdfc",
           "icici", "axis", "kotak", "pnb", "phonepe", "gpay", "google", "meesho", "myntra",
           "swiggy", "zomato", "irctc", "npci", "rbi", "uidai", "indiapost", "bluedart",
           "dtdc", "delhivery", "fedex", "dhl", "whatsapp", "telegram", "netflix", "uber", "ola"}
_NEEDS_REVIEW = re.compile(r"(?i)\b(?:passport|voter\s*id|epic|driving\s+licen[cs]e|dl\s*no|"
                           r"h\.?\s*no\.?|house\s+no|flat\s+no|address)\b")
# Same-length character map, so offsets never shift.
_CHAR_MAP = {0x00A0: " ", 0x202F: " ", 0x2007: " ",
             **{c: "-" for c in range(0x2010, 0x2016)},
             **{0xFF10 + i: str(i) for i in range(10)},
             **{0x0966 + i: str(i) for i in range(10)}}

NAME_WARNING = ("Names are only found after greetings or titles (Dear, Hi, Mr, ...). Read each "
                "row for other names before saving it.")


@dataclass
class Redaction:
    text: str
    counts: Counter = field(default_factory=Counter)
    warnings: list[str] = field(default_factory=list)


def _protected_spans(text: str) -> list[tuple[int, int]]:
    """Link spans, which are never edited. An e-mail domain, or a local part that happens to
    end in ".co"/".in", looks like a link too; those are not protected (review)."""
    out = []
    for m in _URL.finditer(text):
        a, b = m.span()
        if (a > 0 and text[a - 1] == "@") or (b < len(text) and text[b] == "@"):
            continue
        out.append((a, b))
    return out


def _inside(pos: int, spans: list[tuple[int, int]]) -> bool:
    return any(a <= pos < b for a, b in spans)


def _classify_digits(run: str, before: str) -> str | None:
    """Placeholder for a digit run, or None to keep it."""
    digits = re.sub(r"\D", "", run)
    if _CURRENCY_BEFORE.search(before):
        # An amount is kept, but only if it LOOKS like one: "rupees 9876543210" is a phone
        # (review). A space-separated tail is classified on its own: "Rs 500 9876543210".
        head, _, tail = run.partition(" ")
        if tail:
            rest = _classify_digits(tail, "")
            return f"{head} {rest}" if rest else None
        if not (len(digits) == 10 and digits[0] in "6789") and len(digits) != 12:
            return None
    if digits.startswith(("1800", "1860")) and len(digits) in (10, 11):
        return None                                   # toll-free business number
    if run.startswith("+") or len(digits) >= 11:
        core = digits[2:] if digits.startswith("91") and len(digits) == 12 else digits
        core = core[1:] if core.startswith("0") and len(core) == 11 else core
        if len(core) == 10 and core[0] in "6789":
            return "<PHONE>"
    if len(digits) == 10 and digits[0] in "6789":
        return "<PHONE>"
    if len(digits) == 11 and digits.startswith("0"):
        return "<PHONE>"                              # landline with STD code
    if len(digits) == 12 and (_AADHAAR_CONTEXT.search(before[-40:])
                              or re.fullmatch(r"\d{4}[ -]\d{4}[ -]\d{4}", run)):
        return "<ID>"
    if 9 <= len(digits) <= 19:
        return "<ACCOUNT>"                            # account, card, UTR/transaction ids
    return None                                       # dates, pin codes, short numbers


def _salutation(m: re.Match[str]) -> str:
    tokens = [t.lower() for t in m.group(2).split()]
    if any(t in _GENERIC or t in _BRANDS for t in tokens):
        return m.group()
    return f"{m.group(1)}<NAME>"


def redact(text: str) -> Redaction:
    out = Redaction(text)
    counts = out.counts
    plain = text.translate(_CHAR_MAP)
    s = plain

    def sub(pattern: re.Pattern[str], repl, s: str) -> str:
        spans = _protected_spans(s)

        def f(m: re.Match[str]) -> str:
            if _inside(m.start(), spans):
                return m.group()
            r = repl(m)
            if r != m.group():  # count only placeholders this match newly inserted
                new = Counter(re.findall(r"<([A-Z_]+)>", r))
                new.subtract(Counter(re.findall(r"<([A-Z_]+)>", m.group())))
                counts.update({k: v for k, v in new.items() if v > 0})
            return r
        return pattern.sub(f, s)

    s = sub(_EMAIL, lambda m: f"<EMAIL>@{m.group(1)}", s)
    s = sub(_UPI, lambda m: f"<UPI_ID>@{m.group(1)}", s)
    s = sub(_OTP, lambda m: f"{m.group(1)}{m.group(2)}<OTP>", s)
    s = sub(_OTP_AFTER, lambda m: f"<OTP>{m.group(2)}", s)
    s = sub(_DOB, lambda m: f"{m.group(1)}<ID>", s)
    s = sub(_PAN, lambda m: "<ID>", s)
    s = sub(_VEHICLE, lambda m: "<ID>", s)
    s = sub(_MASKED_ACCOUNT, lambda m: "<ACCOUNT>", s)
    s = sub(_ENDING_DIGITS, lambda m: f"{m.group(1)}<ACCOUNT>", s)
    s = sub(_DIGIT_RUN, lambda m: _classify_digits(m.group(1), s[max(0, m.start() - 60):m.start()])
            or m.group(), s)
    s = sub(_SALUTATION, _salutation, s)
    out.text = s

    spans = _protected_spans(plain)
    if any("?" in plain[a:b] for a, b in spans):
        out.warnings.append("A link has a query string (?...): check it holds no victim details.")
    if any(_classify_digits(d.group(1), "") for a, b in spans
           for d in _DIGIT_RUN.finditer(plain[a:b])):
        out.warnings.append("A link contains a phone- or ID-shaped number: check it.")
    if re.search(r"[\u0900-\u097f]", text):
        out.warnings.append("Hindi script: numbers were redacted, but names cannot be found.")
    if _NEEDS_REVIEW.search(text):
        out.warnings.append("Mentions an ID document or address: check ID numbers and house "
                            "numbers by hand.")
    if not _only_kept_numbers(s):
        out.warnings.append("Some long numbers were kept (amounts, dates, toll-free): check them.")
    return out


def _only_kept_numbers(s: str) -> bool:
    """True when every remaining 4+ digit number is an amount or inside a link."""
    spans = _protected_spans(s)
    for m in re.finditer(r"\d[\d,]{3,}", s):
        if _inside(m.start(), spans) or _CURRENCY_BEFORE.search(s[max(0, m.start() - 12):m.start()]):
            continue
        return False
    return True


def find_pii(text: str) -> Counter:
    """What redact() would still change: used to check rows that were already saved."""
    return redact(text).counts
