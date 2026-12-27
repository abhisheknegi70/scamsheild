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
from scamshield.entities import Extracted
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


# Which scam class each code-defined rule belongs to.
CODE_RULE_CLASSES = {"UP-LINK-001": "upi_collect"}
