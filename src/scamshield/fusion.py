"""Fusion v0: rules-only baseline (noisy-OR), with explicit abstention.

This is BASELINE (1) from the brief, not the final fusion. Phase 2 decision D5
replaces it with a calibrated logistic model once labelled data exists.

Noisy-OR: score = 1 - prod(1 - w_i) over scam-direction evidence. It assumes the
signals are independent, which is false (e.g. DL-001 and DL-002 overlap), so the
score is over-confident when correlated rules co-fire. That is a known, reportable
weakness of this baseline.

Abstention: rules only know the patterns they encode. "No rule matched" therefore
does NOT mean "low risk"; it returns insufficient_info. "low" requires positive
legit evidence (e.g. official domain) and a low scam score.

`confidence` in v0 is an UNCALIBRATED strength-of-evidence number, documented as
such in the output limitations. Calibration is a Phase 4 task.
"""

from __future__ import annotations

import math
from collections import defaultdict
from dataclasses import dataclass

from scamshield.analysers.rules import CODE_RULE_CLASSES
from scamshield.schemas import Evidence, RiskLevel, ScamTypeScore

FUSION_NAME = "rules_noisy_or_v0"


@dataclass(frozen=True)
class Thresholds:
    suspicious_min: float
    high_min: float
    weak_signal_max: float
    min_text_chars: int
    legit_discount_cap: float


@dataclass(frozen=True)
class FusionResult:
    risk_level: RiskLevel
    risk_score: float
    confidence: float
    scam_types: list[ScamTypeScore]
    reason: str


def noisy_or(weights: list[float]) -> float:
    return 1.0 - math.prod(1.0 - w for w in weights)


def class_scores(evidence: list[Evidence], rule_classes: dict[str, str]) -> list[ScamTypeScore]:
    per_class: dict[str, list[float]] = defaultdict(list)
    for e in evidence:
        if e.direction != "scam" or not e.rule_id:
            continue
        cls = rule_classes.get(e.rule_id) or CODE_RULE_CLASSES.get(e.rule_id)
        if cls and cls != "*":
            per_class[cls].append(e.weight)
    raw = {c: noisy_or(ws) for c, ws in per_class.items()}
    total = sum(raw.values())
    if not total:
        return []
    # Share of rule strength, NOT a calibrated probability (stated in limitations).
    scored = [ScamTypeScore(type=c, probability=round(v / total, 3)) for c, v in raw.items()]
    return sorted(scored, key=lambda s: s.probability, reverse=True)[:3]


def fuse(evidence: list[Evidence], rule_classes: dict[str, str], t: Thresholds,
         content_chars: int, has_url: bool) -> FusionResult:
    scam_w = [e.weight for e in evidence if e.direction == "scam"]
    legit_w = [e.weight for e in evidence if e.direction == "legit"]
    scam_score = noisy_or(scam_w)
    discount = min(t.legit_discount_cap, max(legit_w, default=0.0))
    score = round(scam_score * (1.0 - discount), 4)
    types = class_scores(evidence, rule_classes)

    if content_chars < t.min_text_chars and not has_url:
        return FusionResult("insufficient_info", score, 0.0, types, "too_little_content")
    if not evidence:
        return FusionResult("insufficient_info", score, 0.0, types, "no_known_pattern")
    if score >= t.high_min:
        return FusionResult("high", score, round(score, 3), types, "score_above_high")
    if score >= t.suspicious_min:
        return FusionResult("suspicious", score, round(score, 3), types, "score_above_suspicious")
    if legit_w:
        return FusionResult("low", score, round(1.0 - score, 3), types, "legit_evidence_low_score")
    if score <= t.weak_signal_max:
        return FusionResult("insufficient_info", score, 0.0, types, "only_weak_signals")
    return FusionResult("insufficient_info", score, 0.0, types, "below_threshold_no_legit")
