"""FastAPI wrapper. Thin by design: all logic lives in scamshield.pipeline.

Privacy: no request bodies are logged, and validation errors never echo the submitted
content (FastAPI's default 422 response includes the input; we strip it).

Body limits: every POST must carry an honest Content-Length (chunked uploads get 411), so
the per-path cap is applied before anything is read. Screenshot uploads have their own,
larger cap. Not implemented (Phase 5 hardening): rate limiting and authentication.
"""

from __future__ import annotations

import base64
import binascii
import re

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse

from scamshield import __version__
from scamshield.actions import reporting_channels
from scamshield.analysers.rules import load_ruleset
from scamshield.config import config_fingerprint
from scamshield.fusion import FUSION_NAME
from scamshield.ocr import ImageRejected, ImageTooLarge, OcrUnavailable
from scamshield.pipeline import analyze, analyze_image
from scamshield.schemas import (
    MAX_IMAGE_BASE64_CHARS,
    MAX_TEXT_CHARS,
    MAX_URL_CHARS,
    SCHEMA_VERSION,
    AnalysisResult,
    AnalysisWithOcr,
    AnalyzeImageRequest,
    AnalyzeRequest,
)

# Derived from the field limits, not a guess. Worst case per character: an emoji outside the
# Basic Multilingual Plane is one character to the schema but a 12-byte surrogate-pair escape
# for encoders using ensure_ascii=True (Python's json module, requests).
# Review findings: 16 KB rejected valid Hindi; a 6-bytes/char cap still rejected emoji.
MAX_BODY_BYTES = 12 * (MAX_TEXT_CHARS + MAX_URL_CHARS) + 2048
# The screenshot endpoint alone accepts a larger body: base64 of a 5 MB image plus text.
IMAGE_PATH = "/v1/analyze/image"
IMAGE_MAX_BODY_BYTES = MAX_IMAGE_BASE64_CHARS + 12 * (MAX_TEXT_CHARS + MAX_URL_CHARS) + 4096
IMAGE_TOO_LARGE = "The screenshot is too large (limit 5 MB). Please crop it or use a smaller image."
SERVICE_ID = "scamshield"  # the UI checks this before sending any user text

app = FastAPI(title="ScamShield AI", version=__version__,
              description="Academic prototype. Not a substitute for your bank or the police.")


@app.middleware("http")
async def limit_body_size(request: Request, call_next):
    is_image = request.url.path.rstrip("/") == IMAGE_PATH
    if "transfer-encoding" in request.headers:
        # Verification round: with BOTH a fake Content-Length and Transfer-Encoding: chunked,
        # uvicorn's h11 parser reads the whole chunked body while this check trusted the
        # declared length. Chunked uploads are simply not accepted.
        return JSONResponse(status_code=411, content={"detail": "Content-Length required."})
    length = request.headers.get("content-length")
    if length is None:
        if request.method in ("POST", "PUT", "PATCH"):
            # Without Content-Length (chunked upload) the body would be read in full before
            # any limit applied (review finding). Normal clients always send it.
            return JSONResponse(status_code=411, content={"detail": "Content-Length required."})
        return await call_next(request)
    try:
        too_big = int(length) > (IMAGE_MAX_BODY_BYTES if is_image else MAX_BODY_BYTES)
    except ValueError:
        return JSONResponse(status_code=400, content={"detail": "Invalid Content-Length."})
    if too_big:
        return JSONResponse(status_code=413, content={"detail": IMAGE_TOO_LARGE if is_image
                                                      else "Request too large."})
    return await call_next(request)


@app.exception_handler(RequestValidationError)
async def validation_handler(request: Request, exc: RequestValidationError) -> JSONResponse:
    errors = exc.errors()
    if request.url.path.rstrip("/") == IMAGE_PATH and any(
            e.get("type") == "string_too_long" and list(e.get("loc", []))[-1:] == ["image_base64"]
            for e in errors):
        return JSONResponse(status_code=413, content={"detail": IMAGE_TOO_LARGE})
    safe = [{"loc": list(e.get("loc", [])), "msg": e.get("msg", ""), "type": e.get("type", "")}
            for e in errors]
    return JSONResponse(status_code=422, content={"detail": safe})


@app.get("/healthz")
def healthz() -> dict:
    return {"status": "ok", "service": SERVICE_ID}


@app.get("/v1/meta")
def meta() -> dict:
    channels = reporting_channels()
    return {
        "version": __version__,
        "schema_version": SCHEMA_VERSION,
        "ruleset_version": load_ruleset().version,
        "fusion": FUSION_NAME,
        "config_fingerprint": config_fingerprint(),
        "reporting_channels_last_verified": channels["last_verified"],
        "reporting_channels_verification": channels["verification_level"],
    }


@app.post("/v1/analyze", response_model=AnalysisResult)
def analyze_endpoint(req: AnalyzeRequest) -> AnalysisResult:
    return analyze(req)


_B64_PREFIX = re.compile(r"^data:image/[a-z0-9.+-]+;base64,", re.IGNORECASE)


def _decode_base64_image(value: str) -> bytes:
    payload = _B64_PREFIX.sub("", value.strip(), count=1)
    try:
        return base64.b64decode(payload, validate=True)
    except (binascii.Error, ValueError):
        raise ImageRejected("The image data is not valid base64.") from None


@app.post(IMAGE_PATH, response_model=AnalysisWithOcr)
def analyze_image_endpoint(req: AnalyzeImageRequest):
    """Screenshot in, verdict out. The image is processed in memory and never stored."""
    try:
        return analyze_image(_decode_base64_image(req.image_base64), req.text, req.url,
                             req.response_language)
    except ImageTooLarge as exc:
        return JSONResponse(status_code=413, content={"detail": str(exc)})
    except ImageRejected as exc:
        return JSONResponse(status_code=422, content={"detail": str(exc)})
    except OcrUnavailable as exc:
        return JSONResponse(status_code=503, content={"detail": str(exc)})
