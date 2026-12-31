"""Pydantic models: the API/output contract.

Follows the contract in the project brief. Two backwards-compatible extensions,
flagged for the student's approval (see docs/phase3_notes.md):
  * Evidence.direction  -- "scam" (default) or "legit", so counter-evidence such as
    "link goes to the bank's official domain" can be shown instead of hidden.
  * Evidence.rule_id    -- traceability from every explanation line to a versioned rule.
"""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, model_validator

SCHEMA_VERSION = "0.2.0"

RiskLevel = Literal["low", "suspicious", "high", "insufficient_info"]
EvidenceSource = Literal["rule", "model", "url", "threat_intel"]
Direction = Literal["scam", "legit"]

MAX_TEXT_CHARS = 5000
MAX_URL_CHARS = 2048
MAX_EXCERPT_CHARS = 200


class AnalyzeRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    text: str | None = Field(default=None, max_length=MAX_TEXT_CHARS)
    url: str | None = Field(default=None, max_length=MAX_URL_CHARS)
    language_hint: Literal["en", "hi", "hinglish"] | None = None
    response_language: Literal["en", "hinglish"] = "en"

    @model_validator(mode="after")
    def _needs_content(self) -> AnalyzeRequest:
        has_text = bool(self.text and self.text.strip())
        has_url = bool(self.url and self.url.strip())
        if not (has_text or has_url):
            raise ValueError("Provide at least one of 'text' or 'url'.")
        return self


class ScamTypeScore(BaseModel):
    type: str
    probability: float = Field(ge=0.0, le=1.0)


class Evidence(BaseModel):
    signal: str
    source: EvidenceSource
    excerpt: str = Field(max_length=MAX_EXCERPT_CHARS)
    weight: float = Field(ge=0.0, le=1.0)
    direction: Direction = "scam"
    rule_id: str | None = None


class ExtractedEntities(BaseModel):
    urls: list[str] = Field(default_factory=list)
    phones: list[str] = Field(default_factory=list)
    upi_ids: list[str] = Field(default_factory=list)
    amounts: list[str] = Field(default_factory=list)


class Meta(BaseModel):
    schema_version: str = SCHEMA_VERSION
    ruleset_version: str
    fusion: str


class AnalysisResult(BaseModel):
    risk_level: RiskLevel
    risk_score: float = Field(ge=0.0, le=1.0)
    confidence: float = Field(ge=0.0, le=1.0)
    scam_types: list[ScamTypeScore]
    evidence: list[Evidence]
    extracted_entities: ExtractedEntities
    recommended_actions: list[str]
    limitations: str
    meta: Meta


# --- screenshot input (milestone 3.4) ------------------------------------------------------
# JSON + base64 instead of multipart: Starlette spools multipart files over 1 MB to a temp
# file on disk, which would break "screenshots are not stored". Base64 costs +33% size.
# Comfortably above base64 of the 5 MB decoded cap (6,666,668 chars) plus a data-URL prefix,
# so the decoded-size check (HTTP 413 with a friendly message) always decides, never this.
MAX_IMAGE_BASE64_CHARS = 7_100_000  # base64 of 5 MiB = 6,990,508 chars, plus a prefix


class AnalyzeImageRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    image_base64: str = Field(min_length=1, max_length=MAX_IMAGE_BASE64_CHARS)
    text: str | None = Field(default=None, max_length=MAX_TEXT_CHARS)
    url: str | None = Field(default=None, max_length=MAX_URL_CHARS)  # a link typed alongside
    response_language: Literal["en", "hinglish"] = "en"


class OcrInfo(BaseModel):
    text: str
    mean_confidence: float | None = Field(default=None, ge=0.0, le=1.0)
    n_lines: int = Field(ge=0)
    engine: str
    seconds: float = Field(ge=0.0)
    dropped_lines: int = Field(default=0, ge=0)
    partial: bool = False
    run_together: bool = False


QR_FIELD_CHARS = 256       # payee, name, amount and note fields shown back to the user
QR_CONTENT_CHARS = 8192    # backstop; config/qr.yaml's max_payload_chars is the real cut


class QrCodeInfo(BaseModel):
    """One decoded QR code. Every field is untrusted text from whoever made the code."""

    kind: Literal["upi_payment", "link", "text", "other"]
    content: str = Field(max_length=QR_CONTENT_CHARS)
    truncated: bool = False
    scheme: str | None = Field(default=None, max_length=32)
    payee_vpa: str | None = Field(default=None, max_length=QR_FIELD_CHARS)
    payee_name: str | None = Field(default=None, max_length=QR_FIELD_CHARS)
    amount: str | None = Field(default=None, max_length=QR_FIELD_CHARS)
    note: str | None = Field(default=None, max_length=QR_FIELD_CHARS)
    # False when the content was not (fully) analysed: unsupported kinds, or plain text cut
    # off by the message length limit.
    checked: bool = True
    # UPI fields (pa, pn, am, tn) given more than once with different values.
    conflicting: list[Literal["pa", "pn", "am", "tn"]] = Field(default_factory=list)


class QrInfo(BaseModel):
    codes: list[QrCodeInfo] = Field(default_factory=list)
    unreadable: bool = False                    # something QR-like could not be decoded
    not_checked: int = Field(default=0, ge=0)  # readable codes beyond the per-image cap
    failed: bool = False                        # the QR decoder itself failed


class AnalysisWithOcr(AnalysisResult):
    """AnalysisResult plus what the OCR read (so the user can check it for misreadings) and
    the QR codes found in the screenshot."""

    ocr: OcrInfo
    qr: QrInfo = Field(default_factory=QrInfo)
