"""Explainable rule engine (versioned YAML rules, see rules/ruleset.yaml).

Design choice (alternatives considered):
  * Hard-coded if/else in Python: fast to write, but rules are not versioned data
    and are hard to review or count. Rejected.
  * A full rules engine library: overkill for ~20 rules. Rejected.
  * YAML rules = AND across groups, OR within a group, plus optional negation guard.
    Chosen: easy to read in a viva, every hit maps to one rule id and one excerpt.

Known weakness: groups may match far apart in a long text (no proximity window),
and Hinglish negation ("share mat karein") is not detected. Both are failure-analysis
items for Phase 4.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from functools import lru_cache

from scamshield.config import load_yaml
from scamshield.entities import Extracted, UpiLink
from scamshield.normalise import NormalisedText
from scamshield.schemas import MAX_EXCERPT_CHARS, Evidence

_NEGATION = re.compile(r"(?i)(?:\bdo\s+not|\bdon.t|\bdont|\bnever|\bnot\s+to|\bwithout)\s+(?:\S+\s+){0,3}$")
_FLAGS = re.IGNORECASE | re.UNICODE


@dataclass(frozen=True)
class Rule:
    id: str
    scam_class: str
    weight: float
    explain: str
    groups: tuple[tuple[re.Pattern[str], ...], ...]
    negatable: bool = False
    direction: str = "scam"


@dataclass(frozen=True)
class RuleSet:
    version: str
    rules: tuple[Rule, ...]


@dataclass(frozen=True)
class RuleHit:
    rule: Rule
    excerpt: str


def _compile(raw: dict) -> Rule:
    groups = tuple(tuple(re.compile(p, _FLAGS) for p in g) for g in raw["groups"])
    weight = float(raw["weight"])
    if not 0.0 <= weight <= 1.0:
        raise ValueError(f"Rule {raw['id']}: weight must be in [0, 1]")
    return Rule(id=raw["id"], scam_class=raw["scam_class"], weight=weight,
                explain=raw["explain"], groups=groups,
                negatable=bool(raw.get("negatable", False)),
                direction=raw.get("direction", "scam"))


@lru_cache(maxsize=1)
def load_ruleset(relative: str = "rules/ruleset.yaml") -> RuleSet:
    data = load_yaml(relative)
    rules = tuple(_compile(r) for r in data["rules"])
    ids = [r.id for r in rules]
    if len(ids) != len(set(ids)):
        raise ValueError("Duplicate rule ids in ruleset")
    return RuleSet(version=str(data["version"]), rules=rules)


def _negated(folded: str, start: int) -> bool:
    return bool(_NEGATION.search(folded[max(0, start - 40):start]))


def _first_match(pattern: re.Pattern[str], folded: str, negatable: bool) -> re.Match[str] | None:
    for m in pattern.finditer(folded):
        if negatable and _negated(folded, m.start()):
            continue
        return m
    return None


def _excerpt(cleaned: str, start: int, end: int, pad: int = 30) -> str:
    s, e = max(0, start - pad), min(len(cleaned), end + pad)
    text = ("..." if s > 0 else "") + cleaned[s:e] + ("..." if e < len(cleaned) else "")
    return text[:MAX_EXCERPT_CHARS]


def match_rules(doc: NormalisedText, ruleset: RuleSet) -> list[RuleHit]:
    hits: list[RuleHit] = []
    for rule in ruleset.rules:
        first: re.Match[str] | None = None
        fired = True
        for group in rule.groups:
            m = next((m for p in group if (m := _first_match(p, doc.folded, rule.negatable))), None)
            if m is None:
                fired = False
                break
            first = first or m
        if fired and first is not None:
            hits.append(RuleHit(rule, _excerpt(doc.cleaned, first.start(), first.end())))
    return hits


def hits_to_evidence(hits: list[RuleHit]) -> list[Evidence]:
    return [Evidence(signal=h.rule.explain, source="rule", excerpt=h.excerpt,
                     weight=h.rule.weight, direction=h.rule.direction, rule_id=h.rule.id)
            for h in hits]


def upi_link_evidence(extracted: Extracted) -> list[Evidence]:
    """A upi:// link with an amount is a request for YOU to pay, whatever the message claims."""
    out = []
    for link in extracted.upi_links:
        if link.amount:
            out.append(Evidence(
                signal="Contains a UPI payment link with a preset amount. Opening it asks you to "
                       "pay this amount; it cannot send money to you.",
                source="rule", excerpt=link.raw[:MAX_EXCERPT_CHARS], weight=0.5,
                rule_id="UP-LINK-001"))
    return out


# --- "you will receive money" claims (UP-RECV-001, UP-RECV-002, UP-003) -----------------------
# REWRITTEN after the QR review. The first version matched "receive" + a money word whoever
# received it, plus bare words such as "prize", so genuine pay-me messages ("once I receive
# the payment I will ship"), shop names ("Lucky Prize Gift Centre") and bills became High.
# Now a claim must say that the READER gets money, and sentence-level checks drop negated,
# reported (awareness), merchant-side and promotion sentences. Regexes cannot parse
# grammar: these are UNVALIDATED hypotheses with known gaps, to be measured in Phase 4.
_DET = r"(?:(?:this|the|my|that|our|attached|above|below|given|shared|sent)\s+){0,2}"
_SCAN_QR = r"\bscan\w*\s+" + _DET + r"(?:qr|code|barcode|it|this)\b(?:\s+code)?"
_GAP_NO_PAY = r"(?:\s+(?!pay\w*\b)[\w'’]+){0,5}?"   # "scan the QR to PAY ..." is not a claim
_PAYMENT = r"payment\b(?!\s+(?:receipt|confirmation|details|status|summary|link|request))"
# Bare digit runs are anchored at their start ((?<![\d,])): unanchored, every digit of a
# 5,000-digit run was a new starting point and one check took 1.5 s (fix verification).
_AMOUNT = r"(?:₹|rs\.?|inr)\s?\d[\d,]*(?:\.\d+)?|(?<![\d,])\d[\d,]*\s?(?:rs\b|rupees|/-)"
_MONEY = (r"(?:" + _AMOUNT + r"|money|amount|funds|refund|advance|paise|paisa|rupees|cash\b"
          r"|winnings|" + _PAYMENT + ")")
_GET = r"(?:receiv\w*|reciev\w*|claim\w*|get)"
_W = r"(?:[\w'’]+\s+)"
# No bare numbers: "2 kg aloo le lo" is shopping, not money (fix verification).
_H_MONEY = (r"(?:paise|paisa|pese|rupaye|rupay|rupees|(?:₹|rs\.?)\s?\d[\d,]*"
            r"|(?<![\d,])\d[\d,]*\s?(?:rupaye|rupay|rupees|rs\b)"
            r"|refund|amount|payment|prize|inaam|cashback)")
_H_GET = (r"(?:milenge|milega|milegi|mil\s+jaa?yenge|mil\s+jaa?yega|mil\s+jaenge"
          r"|aa\s+jaa?yenge|aa\s+jaa?yega|aa\s+jaenge|aayenge|aayega"
          r"|credit\s+ho\s+jaa?yenge|credit\s+ho\s+jaa?yega|jama\s+ho\s+jaa?yenge)")
_H_TAKE = (r"(?:receive\s+(?:karo|karein|karen|kar\s+lo|kar\s+lijiye|kijiye)"
           r"|le\s+lo|lelo|le\s+lijiye)")
_H_SCAN_DO = r"scan\s+(?:karo|karein|karen|kijiye|kare|kar\s+do|kar\s+lo)\b"

# (form id, the form itself mentions scanning, pattern). Order = preference for the excerpt.
_CLAIM_FORMS = tuple((fid, scan, re.compile(pat, _FLAGS)) for fid, scan, pat in (
    ("scan_to_receive", True, _SCAN_QR + _GAP_NO_PAY + r"\s+(?:to|for|and)\s+(?:\w+\s+)?"
     + _GET + r"\s+" + _W + r"{0,3}?" + _MONEY),
    ("scan_to_claim", True, _SCAN_QR + _GAP_NO_PAY
     + r"\s+to\s+claim\w*(?:\s+(?:it|now))?\s*(?:[.!]|$)"),
    ("scan_for_refund", True, _SCAN_QR + _GAP_NO_PAY
     + r"\s+for\s+(?:your\s+|the\s+)?(?:refund|prize|lottery|winnings|reward\s+money)\b"),
    ("receive_then_scan", True, r"\b(?:to|for)\s+" + _GET + r"\s+" + _W + r"{0,3}?" + _MONEY
     + r"[^.\n]{0,60}?" + _SCAN_QR),
    ("h_scan_get", True, r"\b(?:qr|code)\b(?:\s+code)?\s+(?:\w+\s+){0,2}?scan\s+"
     r"(?:kar\w*|kare\w*|kijiye)\b(?:[\s,]+\w+){0,6}?[\s,]+" + _H_MONEY + r"\s+(?:\w+\s+){0,4}?(?:"
     + _H_GET + "|" + _H_TAKE + r")"),
    ("h_receive_then_scan", True, r"\b" + _H_MONEY + r"\s+(?:receive|lene|paane|pane|claim)\s+"
     r"(?:karne\s+)?(?:ke\s+liye|keliye)\b(?:\s+\w+){0,4}?\s+(?:qr|code)\b(?:\s+code)?"
     r"(?:\s+\w+){0,2}?\s+" + _H_SCAN_DO),
    ("h_refund_then_scan", True, r"\b(?:refund|prize|inaam|lottery|cashback)\s+(?:ke\s+liye|keliye)"
     r"\b(?:\s+\w+){0,4}?\s+(?:qr|code)\b(?:\s+code)?(?:\s+\w+){0,2}?\s+" + _H_SCAN_DO),
    # Present/future only ("you received ₹500" is payment-app history), and only a few
    # determiners between verb and money ("you will get a receipt after payment" is not
    # money; fix verification).
    ("you_receive", False, r"\b(?:you|u)(?:['’](?:ll|d))?\s+(?:(?!never\b|not\b|won['’]?t\b)"
     r"[\w'’]+\s+){0,3}?(?:receive|receiving|recieve|get|getting|be\s+paid|be\s+credited)\s+"
     r"(?:(?:the|your|ur|a|an|this|that|full|total|extra|entire|whole)\s+){0,2}" + _MONEY),
    ("your_money", False, r"\b" + _GET + r"\s+(?:your|ur)\s+(?:\w+\s+){0,2}?"
     r"(?:money|amount|refund|prize|reward|winnings|cash|funds|advance|" + _PAYMENT + r")\b"),
    ("credited_to_you", False, _MONEY + r"\s+" + _W + r"{0,4}?(?:will\s+be|shall\s+be|gets?|is|"
     r"are|has\s+been|have\s+been|will)\s+(?:\w+\s+)?(?:credited|transferred|sent|deposited|"
     r"added|refunded|come|reach|arrive)\s+(?:to|in|into)\s+(?:your|ur)\s+(?:bank\s+)?"
     r"(?:account|a/c|acc|acct)\b"),
    ("you_won", False, (r"\byou\s+(?:have\s+|['’]ve\s+|has\s+)?(?:just\s+)?won\b(?!['’]t)"
                        r"|\byou\s+are\s+(?:the\s+|a\s+|our\s+)?(?:lucky\s+)?winner\b"
                        r"|\b(?:aapne|apne|aap\s+ne)\s+(?:[\w,.'’₹]+\s+){0,4}?"
                        r"(?:jeeta|jeeti|jeete|jita|jite)\b")),
    ("h_you_get", False, r"\b(?:aapko|apko|aapke|apke|tumhe|tumko)\s+(?:\w+\s+){0,5}?"
     + _H_MONEY + r"\s+(?:\w+\s+){0,4}?" + _H_GET),
    ("h_your_account", False, (r"\b(?:aapke|apke|tumhare)\s+(?:bank\s+)?(?:account|khate"
                               r"|khaate|a/c)\s+(?:me|mein|main|par)\s+(?:\w+\s+){0,4}?"
                               r"(?:aa\s+ja\w+|aayenge|aayega|credit|jama|transfer)")),
    ("h_take", False, _H_MONEY + r"\s+(?:\w+\s+){0,3}?" + _H_TAKE + r"\b"),
))

_SENTENCE_END = re.compile(r"[.!?\n;]")   # normalise() keeps line breaks for this
_NEG_WORDS = (r"(?:do\s+not|don['’]?t|dont|never|no\s+need|not\s+need|need\s+not|needn['’]?t|"
             r"nobody|no\s+one|not\s+required|mat|nahi|nahin|na\s+kare\w*)")
# A negation governs the claim only when it is just before it (at most 3 words, no comma):
# "Don't worry sir, scan this QR to receive..." is a scam, not a warning (fix verification).
_NEGATED_BEFORE = re.compile(r"\b" + _NEG_WORDS + r"(?:\s+[\w'’]+){0,3}\s*$", _FLAGS)
_NEGATION_IN = re.compile(r"\b" + _NEG_WORDS + r"\b", _FLAGS)
_REASSURANCE = re.compile(r"\b(?:don['’]?t\s+(?:worry|panic)|never\s+mind|no\s+tension|"
                          r"tension\s+mat\s+\w+|chinta\s+mat\s+\w+|ghabra\w*\s+(?:mat|nahi)\w*)\b",
                          _FLAGS)
_REPORTED = re.compile(  # awareness posts quote or describe the scam
    r"\b(?:saying|claiming\s+(?:that|to\s+be)|pretend\w*|posing\s+as|scammers?|fraudsters?|"
    r"beware|stay\s+safe|be\s+careful|if\s+(?:anyone|someone|somebody)|koi\s+bhi\s+bole|"
    r"messages?\s+like|asking\s+you\s+to)\b", _FLAGS)
_CALLED_FAKE = re.compile(  # "... it is a scam." anywhere in the sentence ("not a scam" is not)
    r"(?<!not\s)(?<!no\s)\b(?:is|are|it['’]s)\s+(?:a\s+|all\s+)?(?:fake|fraud|scam)\b"
    r"|\b(?:fraud|scam)\s+hai\b", _FLAGS)
_MERCHANT = re.compile(  # the reader is the shop: customers pay THEM
    r"\b(?:your|aapka|apka|apna)\s+(?:own\s+)?(?:qr|shop|store|business|outlet|counter|dukaan|"
    r"dukan)\b|\bscan\s+your\b|\b(?:customers|buyers)\s+(?:can|will|may|to)\s+(?:\w+\s+)?scan",
    _FLAGS)
_PROMO = re.compile(  # genuine offers; "cashback" is a deliberate known gap
    r"\b(?:cash\s?back|rebate|discount|reward\s+points?|coins|scratch\s+card)\b", _FLAGS)
_FIRST_PERSON = re.compile(r"\b(?:i|we|i['’]ll|we['’]ll|i['’]m|we['’]re|main|maine|mai|hum|"
                           r"humne|mujhe|hume|humein|hamein)\b", _FLAGS)
_SECOND_PERSON = re.compile(r"\b(?:you|u|aap|aapko|aapke|apko|apke|tum|tumhe|tumko)\b", _FLAGS)
_MENTIONS_SCAN = re.compile(r"\bscan|\bqr\b", _FLAGS)
# Quotation marks, but not apostrophes inside words ("don't" is not an opening quote).
_QUOTE_MARK = re.compile(r"[\"“”]|(?<!\w)['‘’]|['‘’](?!\w)")


@dataclass(frozen=True)
class Claim:
    form: str
    start: int
    end: int
    mentions_scan: bool   # this sentence or the one before/after is about a QR code


def _sentence_bounds(text: str, start: int, end: int) -> tuple[int, int]:
    before = [m.end() for m in _SENTENCE_END.finditer(text, 0, start)]
    after = _SENTENCE_END.search(text, end)
    return (before[-1] if before else 0), (after.start() if after else len(text))


def _claim_ok(text: str, form: str, m: re.Match[str]) -> bool:
    s0, s1 = _sentence_bounds(text, m.start(), m.end())
    prefix, sentence = text[s0:m.start()], text[s0:s1]
    if text[s1:s1 + 1] == "?":  # a question ("have you received the payment?") is no claim
        return False
    if (_NEGATED_BEFORE.search(_REASSURANCE.sub(",", prefix))
            or _NEGATION_IN.search(m.group())):
        return False
    if (_REPORTED.search(prefix) or _CALLED_FAKE.search(sentence)
            or len(_QUOTE_MARK.findall(prefix)) % 2):  # inside a quotation
        return False
    if _MERCHANT.search(sentence):
        return False
    if form != "you_won" and _PROMO.search(sentence):
        return False
    if form == "your_money":  # "once I receive your payment" is the seller speaking
        people = [(p.start(), "1") for p in _FIRST_PERSON.finditer(prefix)]
        people += [(p.start(), "2") for p in _SECOND_PERSON.finditer(prefix)]
        if people and max(people)[1] == "1":
            return False
    return True


def _near_scan(text: str, start: int, end: int) -> bool:
    """Scanning or a QR code is mentioned in the claim's sentence or the one before/after."""
    s0, s1 = _sentence_bounds(text, start, end)
    p0 = _sentence_bounds(text, max(0, s0 - 2), max(0, s0 - 1))[0] if s0 else 0
    n1 = _sentence_bounds(text, s1 + 1, s1 + 1)[1] if s1 < len(text) else s1
    return bool(_MENTIONS_SCAN.search(text[p0:n1]))


def find_receive_claim(doc: NormalisedText) -> Claim | None:
    """The first sentence saying the READER will receive money, or None."""
    text = doc.folded
    for form, scan_form, pattern in _CLAIM_FORMS:
        for m in pattern.finditer(text):
            if _claim_ok(text, form, m):
                return Claim(form, m.start(), m.end(),
                             scan_form or _near_scan(text, m.start(), m.end()))
    return None


# The payment notes of the request itself. A request to PAY noted "Refund" or "Prize"
# contradicts itself. Word-bounded; "refundable" (deposits) and "cashback"/"reward" (offers)
# are excluded. The payee NAME is not used: real shops are called "Reward Mart".
_NOTE_CLAIM = re.compile(r"\b(?:refunds?|prize|lottery|winnings?)\b", _FLAGS)
RECEIVE_CLAIM_WEIGHT = 0.85  # a message claim next to a payment request
# Only the request's own note: one word, no context, and genuine notes exist ("Kerala
# lottery ticket", "Refund of extra amount you sent"). Below the "suspicious" threshold on
# its own, so a payment QR alone still abstains (fix verification); adds to other signs.
NOTE_CLAIM_WEIGHT = 0.3
SCAN_CLAIM_WEIGHT = 0.65     # "scan this QR to receive money" without a decoded request


def upi_receive_evidence(doc: NormalisedText, links: list[UpiLink],
                         qr_raws: frozenset[str] = frozenset(),
                         claim: Claim | None = None) -> list[Evidence]:
    """A UPI payment request next to a claim that YOU will receive money (the classic QR and
    collect-request trick). Fires at most once per message.

    `qr_raws` = the raw content of links that came from a QR code, only to word the signal.
    """
    if not links:
        return []
    where = " in a QR code" if any(link.raw in qr_raws for link in links) else ""
    # The claim must be about scanning/QR codes nearby, or a "you won" claim: a refund notice
    # elsewhere in a screenshot that happens to hold a payment QR is not the trick.
    if claim is not None and (claim.mentions_scan or claim.form == "you_won"):
        return [Evidence(
            signal=("Says you will receive money, but it contains a UPI payment request" + where
                    + ". A payment request can only take money from your account; it cannot "
                    "send money to you."),
            source="rule", excerpt=_excerpt(doc.cleaned, claim.start, claim.end),
            weight=RECEIVE_CLAIM_WEIGHT, rule_id="UP-RECV-001")]
    for link in links:
        for note in link.notes or ((link.note,) if link.note else ()):
            if _NOTE_CLAIM.search(note):
                return [Evidence(
                    signal=("A UPI payment request" + where + " has a note suggesting you would "
                            "receive money. A payment request can only take money from your "
                            "account."),
                    source="rule", excerpt=f"Payment note: {note}"[:MAX_EXCERPT_CHARS],
                    weight=NOTE_CLAIM_WEIGHT, rule_id="UP-RECV-002")]
    return []


def scan_to_receive_evidence(doc: NormalisedText, claim: Claim | None) -> list[Evidence]:
    """UP-003: the text asks you to scan a QR code to receive money. Used when no payment
    request was decoded (code missing, unreadable, or only described in pasted text); when
    one was, UP-RECV-001 already covers the same sentence."""
    if claim is None or not claim.mentions_scan:
        return []
    return [Evidence(
        signal=("Asks you to scan a QR code to receive money. Scanning a payment QR code can only "
                "send money from your account."),
        source="rule", excerpt=_excerpt(doc.cleaned, claim.start, claim.end),
        weight=SCAN_CLAIM_WEIGHT, rule_id="UP-003")]


# Which scam class each code-defined rule belongs to.
CODE_RULE_CLASSES = {"UP-LINK-001": "upi_collect", "UP-RECV-001": "upi_collect",
                     "UP-RECV-002": "upi_collect", "UP-003": "upi_collect"}
