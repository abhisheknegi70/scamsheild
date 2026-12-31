"""End-to-end analysis pipeline (library entry point; no web code here)."""

from __future__ import annotations

import re
from collections.abc import Sequence
from functools import lru_cache

from scamshield.actions import recommend
from scamshield.analysers.rules import (
    find_receive_claim,
    hits_to_evidence,
    load_ruleset,
    match_rules,
    scan_to_receive_evidence,
    upi_link_evidence,
    upi_receive_evidence,
)
from scamshield.analysers.url_features import analyse_url, load_url_config
from scamshield.config import load_yaml
from scamshield.entities import (
    _TRAILING_PUNCT,
    UPI_LINK_RE,
    Extracted,
    UpiLink,
    extract,
    parse_upi_link,
)
from scamshield.fusion import FUSION_NAME, Thresholds, fuse
from scamshield.normalise import devanagari_ratio, mixed_script_tokens, normalise
from scamshield.ocr import load_ocr_config, read_image
from scamshield.qr import EMVCO_SCHEME, QrCode, QrScan, load_qr_config
from scamshield.schemas import (
    MAX_TEXT_CHARS,
    QR_CONTENT_CHARS,
    QR_FIELD_CHARS,
    AnalysisResult,
    AnalysisWithOcr,
    AnalyzeRequest,
    Evidence,
    ExtractedEntities,
    Meta,
    OcrInfo,
    QrCodeInfo,
    QrInfo,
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


QR_SIGNAL_PREFIX = "In the QR code: "
_SCHEME_PREFIX = re.compile(r"^[a-z][a-z0-9+.\-]*://", re.IGNORECASE)


def url_key(u: str) -> str:
    """Canonical form used ONLY to find duplicates: no scheme, lower-case host without
    "www.", no trailing "/" or punctuation. The analysed link keeps its own form (http://
    carries its own signal, and path case matters)."""
    rest = _SCHEME_PREFIX.sub("", u.strip().rstrip(_TRAILING_PUNCT))
    rest = rest.partition("#")[0].partition("?")[0]  # tracking queries (?utm_...) too
    host, sep, path = rest.partition("/")
    host = host.lower().removeprefix("www.")
    return host + (sep + path).rstrip("/")


def analyze(req: AnalyzeRequest) -> AnalysisResult:
    return _analyze(req.text, req.url, req.response_language)


def _analyze(text: str | None, url: str | None, response_language: str = "en",
             qr_codes: Sequence[QrCode] = ()) -> AnalysisResult:
    """Shared by text, link and screenshot checks. `qr_codes` come from a screenshot; their
    content is analysed like a pasted link, never opened."""
    ruleset = load_ruleset()
    url_cfg = load_url_config()
    rule_classes = {r.id: r.scam_class for r in ruleset.rules}
    limitations = list(BASE_LIMITATIONS)

    doc = normalise(text or "")
    extracted = extract(doc.cleaned)

    evidence: list[Evidence] = []
    evidence += hits_to_evidence(match_rules(doc, ruleset))
    # A preset amount in a payment link inside a MESSAGE is unusual, so it is a signal; in a
    # QR code it is normal (shop checkout codes), so QR links are added only after this.
    evidence += upi_link_evidence(extracted)

    mixed = mixed_script_tokens(doc.cleaned)
    if mixed:
        evidence.append(Evidence(
            signal="Some words mix look-alike letters from different alphabets, a common trick "
                   "to dodge filters.", source="rule", excerpt=", ".join(mixed)[:200],
            weight=0.5, rule_id="CM-MIX-001"))

    # Payment links: those in the text (above), the link box, then QR codes. A preset amount
    # (UP-LINK-001) counts for message and link-box links, not for QR codes, where it is
    # normal (shop checkout codes).
    link_box = url.strip().rstrip(_TRAILING_PUNCT) if url and url.strip() else None
    box_url = None
    if link_box and UPI_LINK_RE.fullmatch(link_box):
        # A UPI app link pasted into the link box gets the same check as one in the text,
        # but only once if the same link is also in the text (review: double counting).
        parsed = parse_upi_link(link_box)
        if all(u.raw != parsed.raw for u in extracted.upi_links):
            extracted.upi_links.append(parsed)
            evidence += upi_link_evidence(Extracted(upi_links=[parsed]))
    elif link_box:
        box_url = link_box
    qr_upi = [c.upi for c in qr_codes if c.kind == "upi_payment" and c.upi is not None]
    # Shop codes in EMVCo format are payment requests too, though not parsed.
    qr_upi += [UpiLink(raw=c.content, payee_vpa=None, payee_name=None, amount=None, note=None)
               for c in qr_codes if c.scheme == EMVCO_SCHEME]
    for qlink in qr_upi:
        if all(u.raw != qlink.raw for u in extracted.upi_links):
            extracted.upi_links.append(qlink)

    # Links. QR links have their OWN budget (at most max_codes of them), so attacker-made QR
    # codes cannot crowd the message's links out of the check (QR review). Duplicates are
    # found on a canonical form ("https://www.x.in/" = "x.in"), so a link printed under its
    # QR code is checked once, in its exactly decoded QR form.
    seen: set[str] = set()

    def first_time(u: str) -> bool:
        key = url_key(u)
        if key in seen:
            return False
        seen.add(key)
        return True

    box_list = [box_url] if box_url and first_time(box_url) else []
    qr_candidates = [c.content for c in qr_codes if c.kind == "link"]
    for c in qr_codes:  # links inside plain-text codes get the QR budget too
        if c.kind == "text":
            qr_candidates += [sp.value for sp in extract(c.content).urls]
    qr_list = [u for u in qr_candidates if first_time(u)][:load_qr_config().max_codes]
    text_candidates = [sp.value for sp in extracted.urls if first_time(sp.value)]
    max_urls = url_cfg.limits["max_urls_analysed"]
    room = max(0, max_urls - len(box_list))
    if len(text_candidates) > room:
        limitations.append(f"Only the first {max_urls} links were checked.")
    urls = box_list + qr_list + text_candidates[:room]
    qr_url_set = set(qr_list)
    for u in urls:
        ua = analyse_url(u, url_cfg)
        if u in qr_url_set:
            evidence += [e.model_copy(update={"signal": QR_SIGNAL_PREFIX + e.signal})
                         for e in ua.evidence]
        else:
            evidence += ua.evidence
        limitations += ua.limitations

    claim = find_receive_claim(doc)
    receive = upi_receive_evidence(doc, extracted.upi_links, frozenset(q.raw for q in qr_upi),
                                   claim)
    evidence += receive
    if not any(e.rule_id == "UP-RECV-001" for e in receive):  # same sentence: count it once
        evidence += scan_to_receive_evidence(doc, claim)

    if devanagari_ratio(doc.cleaned) > 0.3:
        limitations.append("Messages in Hindi (Devanagari script) are not checked yet. "
                           "Hinglish written in English letters is partly checked.")
    if response_language != "en":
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
            + [vpa for link in extracted.upi_links
               for vpa in (link.payees or ((link.payee_vpa,) if link.payee_vpa else ()))],
            amounts=[s.value for s in extracted.amounts],
        ),
        recommended_actions=recommend(fused.risk_level, fused.scam_types,
                                      payment_qr=any(c.is_payment for c in qr_codes)),
        limitations=" ".join(dict.fromkeys(limitations)),
        meta=Meta(ruleset_version=ruleset.version, fusion=FUSION_NAME),
    )


# --- screenshots (milestone 3.4) -----------------------------------------------------------
OCR_READ_NOTE = ("The text was read from your screenshot by the computer and may contain "
                 "mistakes. Check \"Text we read from your screenshot\" below the result.")
NO_TEXT_REASONS = ("Common reasons: the screenshot is blurry or cut off, the message is in "
                   "Hindi script (not supported yet), or the text is very small.")


def _no_text_result(response_language: str, payment_qr: bool = False) -> AnalysisResult:
    from scamshield.actions import recommend

    return AnalysisResult(
        risk_level="insufficient_info", risk_score=0.0, confidence=0.0, scam_types=[],
        evidence=[], extracted_entities=ExtractedEntities(),
        recommended_actions=recommend("insufficient_info", [], payment_qr=payment_qr),
        limitations=("No readable text was found in the screenshot. " + NO_TEXT_REASONS
                     + " You can also paste the message text instead."),
        meta=Meta(ruleset_version=load_ruleset().version, fusion=FUSION_NAME))


QR_ALONE_NOTE = ("A payment QR code on its own is normal (shops use them), so ScamShield "
                 "cannot tell whether this one is a scam without the message that came with it.")


def _qr_notes(scan: QrScan, max_codes: int) -> list[str]:
    notes = []
    if scan.failed:
        notes.append("QR codes in the screenshot could not be checked.")
    if scan.unreadable:
        notes.append("ScamShield saw something that may be a QR code but could not read it, so "
                     "it was not checked.")
    if scan.not_checked:
        notes.append(f"Only the first {max_codes} QR codes in the screenshot were checked.")
    if any(c.truncated for c in scan.codes):
        notes.append("A QR code holds unusually long content; only the first part was checked.")
    if any(c.kind == "other" for c in scan.codes):
        notes.append("A QR code in the screenshot holds content that ScamShield does not check "
                     "(shown with the result).")
    if any(c.upi is not None and c.upi.conflicting for c in scan.codes):
        notes.append("A payment QR code lists more than one payee, amount or note; your UPI app "
                     "may show a different one than ScamShield.")
    return notes


def _qr_info(scan: QrScan, text_checked: dict[int, bool]) -> QrInfo:
    def cut(value: str | None) -> str | None:
        return value[:QR_FIELD_CHARS] if value else None

    return QrInfo(
        codes=[QrCodeInfo(kind=c.kind, content=c.content[:QR_CONTENT_CHARS],
                          truncated=c.truncated or len(c.content) > QR_CONTENT_CHARS,
                          scheme=c.scheme[:32] if c.scheme else None,
                          payee_vpa=cut(c.upi.payee_vpa) if c.upi else None,
                          payee_name=cut(c.upi.payee_name) if c.upi else None,
                          amount=cut(c.upi.amount) if c.upi else None,
                          note=cut(c.upi.note) if c.upi else None,
                          checked=text_checked.get(i, c.kind in ("upi_payment", "link")),
                          conflicting=list(c.upi.conflicting) if c.upi else [])
               for i, c in enumerate(scan.codes)],
        unreadable=scan.unreadable, not_checked=scan.not_checked, failed=scan.failed)


def analyze_image(image: bytes, text: str | None = None, url: str | None = None,
                  response_language: str = "en") -> AnalysisWithOcr:
    """Decode the screenshot, read its QR codes and OCR it (all inside the bounded OCR
    worker), then analyse the OCR text, pasted text, link and QR content together."""
    cfg = load_ocr_config()
    ocr = read_image(image, cfg)
    scan = ocr.qr or QrScan()
    ocr_text, pasted = ocr.text.strip(), (text or "").strip()
    link = (url or "").strip() or None
    payment_qr = any(c.is_payment for c in scan.codes)

    # Text budget: the screenshot's own text first (a long paste can never silently cut it
    # off), then the user's paste, then plain text from QR codes. QR text comes LAST so a
    # long code cannot push the user's paste out of the check (QR review); a code whose text
    # did not fit completely is marked as not checked.
    combined = "\n".join(t for t in (ocr_text, pasted) if t)
    text_checked: dict[int, bool] = {}
    text_included: set[int] = set()
    for i, code in enumerate(scan.codes):
        if code.kind == "text":
            if len(combined) + (1 if combined else 0) < MAX_TEXT_CHARS:
                text_included.add(i)  # at least part of it is inside the analysed window
            combined = f"{combined}\n{code.content}" if combined else code.content
            text_checked[i] = len(combined) <= MAX_TEXT_CHARS
    cut = len(combined) > MAX_TEXT_CHARS
    combined = combined[:MAX_TEXT_CHARS]
    checkable = [c for i, c in enumerate(scan.codes)
                 if c.kind in ("upi_payment", "link") or i in text_included]

    notes: list[str] = []
    if ocr_text:
        notes.append(OCR_READ_NOTE)
    elif checkable:
        notes.append("No message text could be read from your screenshot, so its QR code and "
                     "anything you pasted were checked.")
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
    qr_notes = _qr_notes(scan, load_qr_config().max_codes)
    notes += qr_notes
    if cut:
        notes.append(f"Only the first {MAX_TEXT_CHARS:,} characters were checked.")

    alone = not (ocr_text or pasted or link or text_included)
    if combined or link or checkable:
        result = _analyze(combined or None, link, response_language, scan.codes)
        if alone and payment_qr and result.risk_level == "insufficient_info":
            notes.append(QR_ALONE_NOTE)
        result.limitations = " ".join([*notes, result.limitations])
    else:  # nothing that ScamShield can analyse: no text, no link, no checkable QR code
        result = _no_text_result(response_language, payment_qr=payment_qr)
        lead = [*qr_notes, *([QR_ALONE_NOTE] if payment_qr else [])]
        if lead:
            result.limitations = " ".join([*lead, result.limitations])
    return AnalysisWithOcr(
        **result.model_dump(),
        ocr=OcrInfo(text=ocr.text, mean_confidence=ocr.mean_confidence, n_lines=len(ocr.lines),
                    engine=ocr.engine, seconds=round(ocr.seconds, 3),
                    dropped_lines=ocr.dropped_lines, partial=ocr.partial,
                    run_together=ocr.run_together),
        qr=_qr_info(scan, text_checked))
