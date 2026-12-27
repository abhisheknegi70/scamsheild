"""End-to-end analysis pipeline (library entry point; no web code here)."""

from __future__ import annotations

from functools import lru_cache

from scamshield.actions import recommend
from scamshield.analysers.rules import (
    hits_to_evidence,
    load_ruleset,
    match_rules,
    upi_link_evidence,
)
from scamshield.analysers.url_features import analyse_url, load_url_config
from scamshield.config import load_yaml
from scamshield.entities import _TRAILING_PUNCT, UPI_LINK_RE, Extracted, extract, parse_upi_link
from scamshield.fusion import FUSION_NAME, Thresholds, fuse
from scamshield.normalise import devanagari_ratio, mixed_script_tokens, normalise
from scamshield.ocr import load_ocr_config, read_image
from scamshield.schemas import (
    MAX_TEXT_CHARS,
    AnalysisResult,
    AnalysisWithOcr,
    AnalyzeRequest,
    Evidence,
    ExtractedEntities,
    Meta,
    OcrInfo,
)

# Plain language: this text is shown to non-technical users. Technical detail (ruleset
# version, fusion method, uncalibrated numbers) is in `meta` and the analyst view.
BASE_LIMITATIONS = [
    ("This check only looks for known scam patterns, so a message with no matches is not "
     "proven safe."),
    "Links were not opened or checked against scam blocklists.",
    "Any numbers shown in the analyst details are rough estimates.",
]


@lru_cache(maxsize=1)
def _thresholds() -> Thresholds:
    return Thresholds(**load_yaml("config/thresholds.yaml"))


def analyze(req: AnalyzeRequest) -> AnalysisResult:
    ruleset = load_ruleset()
    url_cfg = load_url_config()
    rule_classes = {r.id: r.scam_class for r in ruleset.rules}
    limitations = list(BASE_LIMITATIONS)

    doc = normalise(req.text or "")
    extracted = extract(doc.cleaned)

    evidence: list[Evidence] = []
    evidence += hits_to_evidence(match_rules(doc, ruleset))
    evidence += upi_link_evidence(extracted)

    mixed = mixed_script_tokens(doc.cleaned)
    if mixed:
        evidence.append(Evidence(
            signal="Some words mix look-alike letters from different alphabets, a common trick "
                   "to dodge filters.", source="rule", excerpt=", ".join(mixed)[:200],
            weight=0.5, rule_id="CM-MIX-001"))

    urls = [s.value for s in extracted.urls]
    if req.url and req.url.strip():
        # Same trailing-punctuation rule as links extracted from text, so a link copied with
        # the sentence's full stop is not analysed (and counted) twice. Review round 3.
        link = req.url.strip().rstrip(_TRAILING_PUNCT)
        if UPI_LINK_RE.fullmatch(link):
            # A UPI app link pasted into the link box gets the same check as one in the text,
            # but only once if the same link is also in the text (review: double counting).
            parsed = parse_upi_link(link)
            if all(u.raw != parsed.raw for u in extracted.upi_links):
                extracted.upi_links.append(parsed)
                evidence += upi_link_evidence(Extracted(upi_links=[parsed]))
        else:
            urls.insert(0, link)
    urls = list(dict.fromkeys(urls))
    max_urls = url_cfg.limits["max_urls_analysed"]
    if len(urls) > max_urls:
        limitations.append(f"Only the first {max_urls} links were checked.")
    for u in urls[:max_urls]:
        ua = analyse_url(u, url_cfg)
        evidence += ua.evidence
        limitations += ua.limitations

    if devanagari_ratio(doc.cleaned) > 0.3:
        limitations.append("Messages in Hindi (Devanagari script) are not checked yet. "
                           "Hinglish written in English letters is partly checked.")
    if req.response_language != "en":
        limitations.append("Results in Hinglish are not available yet, so they are shown in "
                           "English.")

    fused = fuse(evidence, rule_classes, _thresholds(), content_chars=len(doc.cleaned),
                 has_url=bool(urls) or bool(extracted.upi_links))
    if fused.reason in ("only_weak_signals", "below_threshold_no_legit"):
        limitations.append("We found only weak warning signs, not enough to decide either way.")
    if fused.reason == "too_little_content":
        limitations.append("The message is too short to judge. Paste the full message.")
    if fused.reason == "no_known_pattern":
        limitations.append("None of the scam patterns we know about matched this message.")

    evidence.sort(key=lambda e: (e.direction != "scam", -e.weight))
    return AnalysisResult(
        risk_level=fused.risk_level,
        risk_score=fused.risk_score,
        confidence=fused.confidence,
        scam_types=fused.scam_types,
        evidence=evidence,
        extracted_entities=ExtractedEntities(
            urls=urls,
            phones=[s.value for s in extracted.phones],
            upi_ids=[s.value for s in extracted.upi_ids]
            + [link.payee_vpa for link in extracted.upi_links if link.payee_vpa],
            amounts=[s.value for s in extracted.amounts],
        ),
        recommended_actions=recommend(fused.risk_level, fused.scam_types),
        limitations=" ".join(dict.fromkeys(limitations)),
        meta=Meta(ruleset_version=ruleset.version, fusion=FUSION_NAME),
    )


# --- screenshots (milestone 3.4) -----------------------------------------------------------
OCR_READ_NOTE = ("The text was read from your screenshot by the computer and may contain "
                 "mistakes. Check \"Text we read from your screenshot\" below the result.")
NO_TEXT_REASONS = ("Common reasons: the screenshot is blurry or cut off, the message is in "
                   "Hindi script (not supported yet), or the text is very small.")


def _no_text_result(response_language: str) -> AnalysisResult:
    from scamshield.actions import recommend

    return AnalysisResult(
        risk_level="insufficient_info", risk_score=0.0, confidence=0.0, scam_types=[],
        evidence=[], extracted_entities=ExtractedEntities(),
        recommended_actions=recommend("insufficient_info", []),
        limitations=("No readable text was found in the screenshot. " + NO_TEXT_REASONS
                     + " You can also paste the message text instead."),
        meta=Meta(ruleset_version=load_ruleset().version, fusion=FUSION_NAME))


def analyze_image(image: bytes, text: str | None = None, url: str | None = None,
                  response_language: str = "en") -> AnalysisWithOcr:
    """Decode + OCR the screenshot (inside the bounded OCR worker), then analyse the OCR
    text together with any pasted text and link."""
    cfg = load_ocr_config()
    ocr = read_image(image, cfg)
    ocr_text, pasted = ocr.text.strip(), (text or "").strip()
    notes: list[str] = []
    if ocr_text:
        notes.append(OCR_READ_NOTE)
    else:
        notes.append("No text could be read from your screenshot, so only what you pasted was "
                     "checked. " + NO_TEXT_REASONS)
    if ocr.mean_confidence is not None and ocr.mean_confidence < cfg.low_confidence_warning:
        notes.append("Parts of the screenshot were hard to read, so some words may be wrong. "
                     "(Messages in Hindi script cannot be read yet.)")
    if ocr.dropped_lines:
        notes.append(f"{ocr.dropped_lines} line(s) in the screenshot could not be read.")
    if ocr.run_together:
        notes.append("Some words in the screenshot ran together, which can hide warning signs.")
    if ocr.partial:
        notes.append("This is a very long screenshot; only the top part was read.")
    # Screenshot text first, so a long paste can never silently cut it off.
    combined = "\n".join(t for t in (ocr_text, pasted) if t)
    if len(combined) > MAX_TEXT_CHARS:
        notes.append(f"Only the first {MAX_TEXT_CHARS:,} characters were checked.")
        combined = combined[:MAX_TEXT_CHARS]
    link = (url or "").strip() or None
    if combined or link:
        result = analyze(AnalyzeRequest(text=combined or None, url=link,
                                        response_language=response_language))
        result.limitations = " ".join([*notes, result.limitations])
    else:
        result = _no_text_result(response_language)
    return AnalysisWithOcr(
        **result.model_dump(),
        ocr=OcrInfo(text=ocr.text, mean_confidence=ocr.mean_confidence, n_lines=len(ocr.lines),
                    engine=ocr.engine, seconds=round(ocr.seconds, 3),
                    dropped_lines=ocr.dropped_lines, partial=ocr.partial,
                    run_together=ocr.run_together))
