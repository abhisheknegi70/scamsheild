"""Deterministic entity extraction: URLs, Indian mobile numbers, UPI IDs, amounts, UPI links.

Regexes are deliberately simple (no nested unbounded quantifiers over the same
characters) to avoid catastrophic backtracking; input is capped at 5,000 chars
upstream. Spans refer to the `cleaned` text from normalise.py.

UPI deep-link parameter names (pa, pn, am, tn, cu) follow common usage.
TO VERIFY against NPCI's official UPI linking specification before relying on them.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from urllib.parse import parse_qs, urlsplit

_TLDS = (
    "com|in|net|org|xyz|top|info|co|app|link|click|online|site|live|shop|icu|vip|club|"
    "cc|me|ly|gl|to|pw|cfd|sbs|io|biz|gov\\.in|co\\.in|org\\.in|nic\\.in"
)
URL_RE = re.compile(
    r"(?i)\b(?:https?://|www\.)[^\s<>\"'()]+"
    r"|(?<![@\w.-])(?:[a-z0-9-]{1,63}\.){1,6}(?:" + _TLDS + r")\b(?:/[^\s<>\"'()]*)?"
)
UPI_LINK_RE = re.compile(r"(?i)\bupi://[^\s<>\"']+")
PHONE_RE = re.compile(r"(?<!\d)(?:\+?91[\s-]?|0)?([6-9]\d{4})[\s-]?(\d{5})(?!\d)")
UPI_ID_RE = re.compile(r"(?i)(?<![\w.+-])[a-z0-9][a-z0-9._-]{1,63}@[a-z][a-z0-9]{1,30}\b(?!\.[a-z])")
AMOUNT_RE = re.compile(
    r"(?i)(?:₹|\brs\.?|\binr)\s?\d[\d,]*(?:\.\d{1,2})?"
    r"|\b\d[\d,]*(?:\.\d{1,2})?\s?(?:rupees|/-)"
)
_TRAILING_PUNCT = ".,;:!?)]}'\""


@dataclass(frozen=True)
class Span:
    value: str
    start: int
    end: int


@dataclass(frozen=True)
class UpiLink:
    raw: str
    payee_vpa: str | None
    payee_name: str | None
    amount: str | None
    note: str | None


@dataclass
class Extracted:
    urls: list[Span] = field(default_factory=list)
    phones: list[Span] = field(default_factory=list)
    upi_ids: list[Span] = field(default_factory=list)
    amounts: list[Span] = field(default_factory=list)
    upi_links: list[UpiLink] = field(default_factory=list)

    @property
    def is_empty(self) -> bool:
        return not (self.urls or self.phones or self.upi_ids or self.amounts or self.upi_links)


def _strip_trailing(value: str, start: int) -> Span:
    stripped = value.rstrip(_TRAILING_PUNCT)
    return Span(stripped, start, start + len(stripped))


def parse_upi_link(raw: str) -> UpiLink:
    parts = urlsplit(raw)
    q = {k.lower(): v[0] for k, v in parse_qs(parts.query).items() if v}
    return UpiLink(raw=raw, payee_vpa=q.get("pa"), payee_name=q.get("pn"),
                   amount=q.get("am"), note=q.get("tn"))


def extract(cleaned: str) -> Extracted:
    out = Extracted()
    for m in UPI_LINK_RE.finditer(cleaned):
        out.upi_links.append(parse_upi_link(m.group().rstrip(_TRAILING_PUNCT)))
    for m in URL_RE.finditer(cleaned):
        out.urls.append(_strip_trailing(m.group(), m.start()))
    for m in PHONE_RE.finditer(cleaned):
        out.phones.append(Span(m.group(1) + m.group(2), m.start(), m.end()))
    for m in UPI_ID_RE.finditer(cleaned):
        out.upi_ids.append(Span(m.group(), m.start(), m.end()))
    for m in AMOUNT_RE.finditer(cleaned):
        out.amounts.append(Span(m.group().strip(), m.start(), m.end()))
    return out
