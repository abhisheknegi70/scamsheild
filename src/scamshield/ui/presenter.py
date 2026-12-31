"""Turns an AnalysisResult into plain-language, display-safe view data.

Safety rules for anything derived from user input (excerpts, signals that quote a
domain, entity lists, limitations):
  * it is rendered as PLAIN TEXT by the app (st.text / st.code), never Markdown or
    HTML, so a message containing "[Claim prize](http://evil)" cannot become a
    clickable link inside our own UI;
  * it is DEFANGED by `defang()`, which is deliberately independent of the
    entity-extraction regexes. Extraction is tuned for precision (it only knows ~30
    TLDs); display safety needs recall. An adversarial review showed the first
    version, which reused URL_RE, left .ru/.cn domains, IPs, look-alike hosts,
    app links (tez://) and hosts cut by an excerpt's "..." live and copyable.

Wording rules (Phase 1 hypotheses H1/H3; to be checked in the user study):
  * "low" never reads as "safe", and never says "no warning signs" when one fired;
  * "insufficient_info" says it does not mean safe and shows WHY up front;
  * uncalibrated numbers (score, confidence, scam-type strength) stay in the
    analyst-details section.
"""

from __future__ import annotations

import re
import unicodedata
from dataclasses import dataclass, field

from scamshield.normalise import strip_invisible
from scamshield.schemas import AnalysisResult

SCAM_TYPE_LABELS = {
    "internship_fee": "Fake job / internship asking for a fee",
    "upi_collect": "UPI payment trick (PIN or collect request)",
    "bank_kyc": "Fake bank / KYC message",
    "delivery": "Fake delivery or parcel message",
    "digital_arrest": "Fake police / 'digital arrest' threat",
}

LINK_NOTICE = ("Links are shown with brackets, for example [.] and [:], and with hxxp "
               "instead of http, so they cannot be opened by mistake. The real message has "
               "normal characters there.")


@dataclass(frozen=True)
class LevelView:
    title: str
    icon: str
    message: str
    kind: str  # streamlit status element: "error" | "warning" | "info"


LEVELS = {
    "high": LevelView(
        "High risk", "🚨",
        "This message shows strong signs of a scam. Do not click, pay, call back or share any details.",
        "error"),
    "suspicious": LevelView(
        "Suspicious", "⚠️",
        "This message shows some warning signs. Treat it as unverified until you check it yourself.",
        "warning"),
    "low": LevelView(
        "Low-risk indicators", "ℹ️",
        "No strong scam signs were found and some signs look genuine. This is not a guarantee that "
        "the message is safe.",
        "info"),
    "insufficient_info": LevelView(
        "Not enough information", "❔",
        "We could not find enough to judge this message. That does NOT mean it is safe.",
        "info"),
}

# Used instead of LEVELS["low"] when scam-direction evidence also fired (found in review:
# a scam message that includes one official link could be shown as "no strong scam signs").
LOW_WITH_WARNINGS = LevelView(
    "Mixed signs", "⚠️",
    "Some signs look genuine, but we also found warning signs. Do not act on this message until "
    "you have checked it with the organisation directly.",
    "warning")

EVIDENCE_HEADINGS = {
    "high": "Why we think so",
    "suspicious": "Why we think so",
    "low": "Warning signs we still found",
    "insufficient_info": "Weak warning signs (not enough to decide on their own)",
}


@dataclass(frozen=True)
class EvidenceView:
    signal: str
    excerpt: str


@dataclass
class ResultView:
    level: LevelView
    evidence_heading: str
    scam_types: list[str] = field(default_factory=list)
    scam_evidence: list[EvidenceView] = field(default_factory=list)
    legit_evidence: list[EvidenceView] = field(default_factory=list)
    actions: list[str] = field(default_factory=list)
    limitations: str = ""
    show_limitations_up_front: bool = False
    has_defanged_text: bool = False
    details: dict = field(default_factory=dict)


# --- defanging -------------------------------------------------------------------------
# Design (after three review rounds): do NOT try to recognise URLs. Browsers accept far
# more shapes than any regex we maintain ("http:/host", "https:host", "%2E" for a dot,
# decimal IPs such as "http:3232235786", invisible characters, fullwidth letters).
# Instead: normalise the text the way browsers normalise hosts (NFKC, invisible characters
# and tab/CR/LF removed), then inside every whitespace-separated token break EVERY dot and
# colon that is not part of the token's leading "..." or trailing punctuation, and break
# the separator after a bare numeric host. A token with no live dot/colon cannot be opened.
# Cost: "10:30" -> "10[:]30", "1,500.00" -> "1,500[.]00", "e.g." -> "e[.]g.".
#
# Guarantee (checked by a property test against the WHATWG parser ada-url): no output token
# opens as a website with a dotted host, or as a routable IP address, EXCEPT a token that is
# just a number with ordinary punctuation around it ("3232235786", "Rs.500?" style). Those
# are left readable on purpose: OTPs, account numbers and amounts look exactly like that,
# and opening one requires the user to type "http://" in front of it themselves.
#
# Threat model (stated for the viva): the user already has the live link in their own
# messaging app. Our display must never be MORE dangerous than that: no clickable links
# (plain-text rendering), no one-click copy (copy buttons disabled), and no casually
# pasteable link. Defanging is defence in depth, not the primary control.
_DOTS_COLONS = ".\u3002\uff0e\uff61:\uff1a"
_TOKEN = re.compile(r"\S+")
_LEADING = re.compile("^[.\u2026]*")
_TRAILING = re.compile("[" + _DOTS_COLONS + ",;!?)'\"\u2026]*$")
_SEPARATOR = re.compile(r"(?<!\[)[" + _DOTS_COLONS + r"](?!\])")
_HTTP = re.compile(r"(?i)(?<![a-z])http(s?)(?=[:\uff1a])")
_URL_INVISIBLE_WS = re.compile(r"\t+")  # browsers DELETE tabs inside URLs
# A dot/colon ending a line, glued to a word, when the next line starts in lowercase/digit.
_LINE_START_SEPARATOR = re.compile(
    r"(?<=[^\W_]|-)((?:\r\n|\r|\n)[ ]*)([" + _DOTS_COLONS + r"])(?=[^\W_])")  # any script
_LINE_END_SEPARATOR = re.compile(
    r"(?<=[^\s\[" + _DOTS_COLONS + r"])([" + _DOTS_COLONS + r"])(?=[ ]*(?:\r\n|\r|\n)[ ]*[a-z0-9])")
# %2E = ".", %3A = ":", and UTF-8 percent-encodings of the ideographic/fullwidth dots.
_PCT_SEPARATOR = re.compile(r"(?i)(?<!\[)%(2e|3a|e3%80%82|ef%bc%8e|ef%bd%a1)(?!\])")
# A bare numeric host (decimal/hex IPv4) needs no dot; break what follows it or precedes it.
_NUMERIC_HOST = r"(?:0x[0-9a-f]+|\d{8,})"
_NUMERIC_HOST_END = re.compile(r"(?i)(?<![0-9a-z\[])(" + _NUMERIC_HOST + r")([/\\?#])")
_AT_NUMERIC_HOST = re.compile(r"(?i)@(?=" + _NUMERIC_HOST + r"(?![0-9a-z]))")
_SLASH_NUMERIC_HOST = re.compile(r"(?i)(?<!\[)([/\\])(?=" + _NUMERIC_HOST + r"(?![0-9a-z]))")


# Clock times ("10:42", "9:05pm") cannot open a website: a host of "10" is 0.0.0.10, which
# is not routable. Left readable so chat timestamps do not look broken (review finding).
_CLOCK_TIME = re.compile(r"(?i)^\d{1,2}:\d{2}(?:[ap]m)?$")


def _defang_token(tok: str) -> str:
    tok = _PCT_SEPARATOR.sub(lambda m: f"[%{m.group(1).upper()}]", tok)  # before _HTTP
    tok = _HTTP.sub(lambda m: f"hxxp{m.group(1)}", tok)
    trail = _TRAILING.search(tok).group()
    core = tok[: len(tok) - len(trail)] if trail else tok
    if _CLOCK_TIME.match(core):
        return tok
    lead = _LEADING.match(core).group()  # e.g. the "..." marker of a cut excerpt
    core = core[len(lead):]
    core = _SEPARATOR.sub(lambda m: "[:]" if m.group() in ":\uff1a" else "[.]", core)
    core = _NUMERIC_HOST_END.sub(lambda m: f"{m.group(1)}[{m.group(2)}]", core)
    core = _AT_NUMERIC_HOST.sub("[@]", core)
    core = _SLASH_NUMERIC_HOST.sub(lambda m: f"[{m.group(1)}]", core)
    return lead + core + trail


def defang(text: str) -> str:
    """Make links non-clickable and non-pasteable without needing to recognise them.

    Idempotent (defang(defang(x)) == defang(x)); checked by a randomised test.
    """
    text = strip_invisible(unicodedata.normalize("NFKC", text))
    text = _URL_INVISIBLE_WS.sub("", text)  # tabs first, so every later step sees the same text
    # Line breaks are kept (OCR text is multi-line; deleting them glued lines together,
    # found in live testing). Browsers delete newlines inside a pasted URL, so a separator
    # at the END of a line is broken too when the next line continues a host name in
    # lowercase/digits ("evil." + newline + "top"); "expired." + newline + "Your" stays.
    text = _LINE_END_SEPARATOR.sub(lambda m: "[:]" if m.group(1) in ":\uff1a" else "[.]", text)
    # Mirror case: OCR broke the line just BEFORE the dot ("evil" + newline + ".top").
    text = _LINE_START_SEPARATOR.sub(
        lambda m: m.group(1) + ("[:]" if m.group(2) in ":\uff1a" else "[.]"), text)
    lines = re.split(r"(\r\n|\r|\n)", text)
    out = []
    for part in lines:
        if part in ("\r\n", "\r", "\n"):
            out.append("\n")
        else:
            out.append(_TOKEN.sub(lambda m: _defang_token(m.group()), part))
    return "".join(out)


_DEFANG_MARKERS = ("[.]", "[:]", "hxxp", "[/]", "[@]", "[?]", "[#]", "[\\]", "[%")


def _has_marker(text: str) -> bool:
    return any(mark in text for mark in _DEFANG_MARKERS)


# --- view building -----------------------------------------------------------------------
def build_view(result: AnalysisResult) -> ResultView:
    level = result.risk_level
    has_scam_evidence = any(e.direction == "scam" for e in result.evidence)
    lvl = LOW_WITH_WARNINGS if level == "low" and has_scam_evidence else LEVELS[level]
    view = ResultView(level=lvl, evidence_heading=EVIDENCE_HEADINGS[level])

    if level in ("high", "suspicious") or lvl is LOW_WITH_WARNINGS:
        view.scam_types = [SCAM_TYPE_LABELS.get(s.type, s.type) for s in result.scam_types]
    for e in result.evidence:
        item = EvidenceView(signal=defang(e.signal), excerpt=defang(e.excerpt))
        (view.scam_evidence if e.direction == "scam" else view.legit_evidence).append(item)
    # Actions are fixed text from our own (identity-checked) service's config; they contain
    # official addresses such as cybercrime.gov.in, so they are deliberately not defanged.
    view.actions = list(result.recommended_actions)
    view.limitations = defang(result.limitations)
    view.show_limitations_up_front = level == "insufficient_info"

    ents = result.extracted_entities
    view.details = {
        "risk_score (uncalibrated)": result.risk_score,
        "confidence (uncalibrated)": result.confidence,
        "scam-type strength % (share of matched signs, not a probability)": {
            s.type: round(s.probability * 100) for s in result.scam_types},
        "ruleset_version": result.meta.ruleset_version,
        "fusion": result.meta.fusion,
        "links found": [defang(u) for u in ents.urls],
        "phone numbers found": len(ents.phones),
        "UPI IDs found": len(ents.upi_ids),
        "amounts found": [defang(a) for a in ents.amounts],
    }
    shown = [view.limitations, *view.details["links found"], *view.details["amounts found"]]
    shown += [e.signal + e.excerpt for e in (*view.scam_evidence, *view.legit_evidence)]
    view.has_defanged_text = any(_has_marker(t) for t in shown)
    return view


# --- QR codes (milestone 3.5) ----------------------------------------------------------------
# Titles and explanations are fixed text. Everything decoded from the code (content, payee,
# amount, note, unknown scheme names) is untrusted: defanged and shown as plain text.
QR_STRUCTURED_LABELS = {
    "wifi": "Wi-Fi network details", "tel": "a phone number", "sms": "a text message",
    "smsto": "a text message", "mailto": "an email", "matmsg": "an email",
    "mecard": "a contact card", "begin": "a contact or calendar card", "geo": "a map location",
    "bitcoin": "a cryptocurrency payment", "ethereum": "a cryptocurrency payment",
    "whatsapp": "a WhatsApp link",
    "emvco": "a shop payment code in a format ScamShield cannot read yet",
}
QR_EXPLAIN = {
    "upi_payment": ("Scanning this code starts a payment FROM your account. It cannot send "
                    "money to you."),
    "link": "ScamShield read this address as text and did not open it.",
    "text": "This text was checked together with the message.",
    "other": "ScamShield does not check this kind of content.",
}
QR_TEXT_NOT_CHECKED = ("This text was not checked in full: together with the message it was "
                       "over the length limit.")
QR_EMVCO_EXPLAIN = ("Scanning a shop payment code starts a payment FROM your account. "
                    "ScamShield could not read who it pays.")
QR_UNREADABLE = ("ScamShield saw something that may be a QR code but could not read it, so it "
                 "was not checked. Do not scan a QR code that someone sent you in order to "
                 "receive money.")
QR_FAILED = "QR codes in this screenshot could not be checked."
QR_CONFLICT_LABELS = {"pa": "UPI ID", "pn": "name", "am": "amount", "tn": "note"}


@dataclass
class QrCardView:
    title: str                 # fixed text plus a number; safe for st.text
    content: str               # defanged
    details: list[str] = field(default_factory=list)  # defanged, one line each
    explain: str = ""          # fixed text


def _qr_title(n: int, kind: str, scheme: str | None) -> str:
    if kind == "upi_payment":
        return f"QR code {n}: UPI payment request"
    if kind == "link":
        return f"QR code {n}: link to a website"
    if kind == "text":
        return f"QR code {n}: text"
    label = QR_STRUCTURED_LABELS.get(scheme or "")
    return f"QR code {n}: {label}" if label else f"QR code {n}: an app link or other content"


def _one_line(value: str) -> str:
    """Collapse line breaks and runs of spaces: a payee name with %0A in it could otherwise
    add lines that look like ScamShield's own labels (QR review)."""
    return " ".join(value.split())


def qr_cards(qr) -> list[QrCardView]:
    """`qr` is a schemas.QrInfo (or the same shape from the HTTP client)."""
    cards = []
    for n, code in enumerate(qr.codes, start=1):
        details = []
        if code.kind == "upi_payment":
            for label, value in (("Pays to UPI ID", code.payee_vpa),
                                 ("Name in the code", code.payee_name),
                                 ("Amount in the code", code.amount),
                                 ("Payment note", code.note)):
                if value:
                    details.append(defang(f"{label}: {_one_line(value)}"))
            if not code.payee_vpa:
                details.append("No UPI ID was found in this code.")
            if code.conflicting:
                fields = ", ".join(QR_CONFLICT_LABELS[k] for k in code.conflicting
                                   if k in QR_CONFLICT_LABELS)
                details.append(f"Warning: this code lists more than one {fields}. Your UPI "
                               "app may show a different one.")
        if code.truncated:
            details.append("This code holds unusually long content; only the first part is "
                           "shown and was checked.")
        if code.kind == "text" and not code.checked:
            explain = QR_TEXT_NOT_CHECKED
        elif code.kind == "other" and code.scheme == "emvco":
            explain = QR_EMVCO_EXPLAIN
        else:
            explain = QR_EXPLAIN[code.kind]
        cards.append(QrCardView(title=_qr_title(n, code.kind, code.scheme),
                                content=defang(code.content), details=details,
                                explain=explain))
    return cards


def qr_has_defanged_text(cards: list[QrCardView]) -> bool:
    return any(_has_marker(c.content) or any(_has_marker(d) for d in c.details) for c in cards)


def qr_not_checked_message(n: int) -> str:
    return (f"{n} more QR code{'s' if n != 1 else ''} in this screenshot "
            f"{'were' if n != 1 else 'was'} not checked.")


def service_is_older(schema_version: str, ours: str) -> bool:
    """True when the API answered with an older response schema than this UI expects (for
    example an API process started before an update): QR results would silently be missing."""
    def parts(v: str) -> tuple[int, ...]:
        try:
            return tuple(int(x) for x in v.split("."))
        except ValueError:
            return (0,)
    return parts(schema_version) < parts(ours)
