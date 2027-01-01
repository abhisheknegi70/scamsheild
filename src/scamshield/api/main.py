"""FastAPI wrapper. Thin by design: all logic lives in scamshield.pipeline.

Privacy: no request bodies are logged, and validation errors never echo the submitted
content (FastAPI's default 422 response includes the input; we strip it).

Body limits: every POST must carry an honest Content-Length (chunked uploads get 411), so
the per-path cap is applied before anything is read. Screenshot uploads have their own,
larger cap.

Request guard (milestone 3.6, runs before everything else): Host allowlist (DNS rebinding),
Origin allowlist and JSON-only bodies on the analysis endpoints, then per-client and global
rate limits; see scamshield.api.ratelimit and docs/threat_model.md. Not implemented:
authentication (the server binds to 127.0.0.1 for the local demo). The interactive /docs
page is off unless SCAMSHIELD_DEV=1: it loads JavaScript from a third-party CDN.
"""

from __future__ import annotations

import base64
import binascii
import os
import re

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse

from scamshield import __version__
from scamshield.actions import reporting_channels
from scamshield.analysers.rules import load_ruleset
from scamshield.api.ratelimit import TOO_MANY, RateLimiter, client_key, load_rate_limit_config
from scamshield.config import config_fingerprint, load_yaml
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

_DEV = os.environ.get("SCAMSHIELD_DEV") == "1"
app = FastAPI(title="ScamShield AI", version=__version__,
              description="Academic prototype. Not a substitute for your bank or the police.",
              docs_url="/docs" if _DEV else None, redoc_url="/redoc" if _DEV else None,
              openapi_url="/openapi.json" if _DEV else None)

_API_CFG = load_yaml("config/api.yaml")
ALLOWED_HOSTS = {h.lower() for h in _API_CFG["allowed_hosts"]}
ALLOWED_ORIGINS = {o.lower().rstrip("/") for o in _API_CFG["allowed_origins"]}


def route_path(request: Request) -> str:
    """The path the router matches: without the --root-path prefix, without a trailing "/".
    (Comparing request.url.path switched the limits off under a root path; review.)"""
    path, root = request.scope.get("path", ""), request.scope.get("root_path", "")
    if root and path.startswith(root):
        path = path[len(root):]
    return path.rstrip("/") or "/"


def _host_of(header: str) -> str:
    header = header.strip().lower()
    if header.startswith("["):  # [::1]:8765
        return header[: header.find("]") + 1] if "]" in header else header
    return header.rsplit(":", 1)[0] if header.count(":") == 1 else header


@app.middleware("http")
async def limit_body_size(request: Request, call_next):
    is_image = route_path(request) == IMAGE_PATH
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


_LIMITED = {"/v1/analyze": "text", IMAGE_PATH: "image"}
_NO_WORK_DONE = {400, 411, 413, 415, 422}  # refused before analysis: refund the global token
app.state.rate_limiter = RateLimiter(load_rate_limit_config())


@app.middleware("http")  # registered last, so it runs FIRST: refused requests cost nothing
async def guard(request: Request, call_next):
    host = _host_of(request.headers.get("host", ""))
    if host not in ALLOWED_HOSTS:
        return JSONResponse(status_code=400, content={"detail": "Invalid host."})
    endpoint = _LIMITED.get(route_path(request))
    if not (endpoint and request.method == "POST"):
        return await call_next(request)
    origin = request.headers.get("origin")
    if origin is not None and origin.lower().rstrip("/") not in ALLOWED_ORIGINS:
        # A web page the user happens to have open is not allowed to use the API (and to
        # use up its budget).
        return JSONResponse(status_code=403, content={"detail": "Origin not allowed."})
    ctype = request.headers.get("content-type", "").split(";")[0].strip().lower()
    if ctype != "application/json":
        return JSONResponse(status_code=415, content={"detail": "Send JSON."})
    limiter: RateLimiter = request.app.state.rate_limiter
    wait = limiter.check(endpoint, client_key(request.client.host if request.client else None))
    if wait:
        return JSONResponse(status_code=429, content={"detail": TOO_MANY},
                            headers={"Retry-After": str(wait)})
    response = await call_next(request)
    if response.status_code in _NO_WORK_DONE:
        limiter.refund_global(endpoint)
    return response


_KNOWN_LOC = {"body", "query", "path", "header", *AnalyzeRequest.model_fields,
              *AnalyzeImageRequest.model_fields}


@app.exception_handler(RequestValidationError)
async def validation_handler(request: Request, exc: RequestValidationError) -> JSONResponse:
    errors = exc.errors()
    if route_path(request) == IMAGE_PATH and any(
            e.get("type") == "string_too_long" and list(e.get("loc", []))[-1:] == ["image_base64"]
            for e in errors):
        return JSONResponse(status_code=413, content={"detail": IMAGE_TOO_LARGE})
    def safe_loc(e: dict) -> list:
        # Field names we define are fine to name; an UNEXPECTED key is user text (it could
        # hold an OTP), so it is replaced (security review).
        loc = list(e.get("loc", []))
        if e.get("type") == "extra_forbidden" and loc:
            loc[-1] = "<unexpected field>"
        return [x if isinstance(x, int) or x in _KNOWN_LOC else "<unexpected field>"
                for x in loc]
    safe = [{"loc": safe_loc(e), "msg": e.get("msg", ""), "type": e.get("type", "")}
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
