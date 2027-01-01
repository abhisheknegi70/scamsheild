"""How the UI reaches the analysis backend.

Two modes, chosen by environment variable only (never from the web page, so a user
cannot point the server at an arbitrary address):
  * SCAMSHIELD_BACKEND=http  (default) -> POST to SCAMSHIELD_API_URL (default
    http://127.0.0.1:8765). This is decision D3: the UI exercises the real API.
  * SCAMSHIELD_BACKEND=local -> call the library in-process. For headless tests and
    as an offline fallback during a demo if the API is not running.

Identity check: before EVERY analysis request, the client calls GET /healthz on the
same connection and requires a JSON object with {"service": "scamshield"}. Found
during live testing: port 8000 on the developer's machine was held by an unrelated
service (splunkd), so a wrong or default port would have sent pasted messages to
another program. Checking the response is not enough (the text is already sent),
and a one-time check is not enough either (the API can stop and another program can
take the port while the UI keeps running), so the check is not cached.

The HTTP client ignores proxy environment variables / system proxy (trust_env=False),
so only SCAMSHIELD_API_URL decides where user text goes.
"""

from __future__ import annotations

import base64
import json
import logging
import os

import httpx
from pydantic import ValidationError

from scamshield.schemas import AnalysisResult, AnalysisWithOcr, AnalyzeRequest

DEFAULT_API_URL = "http://127.0.0.1:8765"
SERVICE_ID = "scamshield"
TIMEOUT_S = 10.0

# User-facing messages are plain language. Operator hints go to the server console only
# (never including user text).
log = logging.getLogger(__name__)
_MISCONFIGURED = "ScamShield is not set up correctly, so your text was not sent."
_UNREACHABLE = "ScamShield could not be reached right now. Please try again in a minute."


class BackendError(Exception):
    """Carries a message that is safe and useful to show to a non-technical user."""


def backend_mode() -> str:
    mode = os.environ.get("SCAMSHIELD_BACKEND", "http").strip().lower()
    return mode if mode in ("http", "local") else "http"


def _make_client() -> httpx.Client:
    return httpx.Client(timeout=TIMEOUT_S, follow_redirects=False, trust_env=False)


def analyze_local(payload: dict) -> AnalysisResult:
    from scamshield.pipeline import analyze

    try:
        return analyze(AnalyzeRequest(**payload))
    except ValidationError as exc:
        raise BackendError("Please paste a message or a link (message up to 5,000 characters, "
                           "link up to 2,048).") from exc


def _is_scamshield(health: httpx.Response) -> bool:
    if health.status_code != 200:
        return False
    try:
        body = health.json()
    except (ValueError, RecursionError):  # not JSON, or hostile deeply nested JSON
        return False
    return isinstance(body, dict) and body.get("service") == SERVICE_ID


_TEXT_MESSAGES = {
    413: "That is too much text. Please paste only the suspicious message.",
    422: "Please paste a message or a link (message up to 5,000 characters, link up to 2,048).",
    429: "Too many checks in a short time. Please wait a minute and try again.",
}
_IMAGE_MESSAGES = {
    413: "The screenshot is too large (limit 5 MB). Please crop it or use a smaller image.",
    422: "This file is not a supported screenshot (PNG, JPEG or WebP).",
    503: "Reading the screenshot took too long. Please try again or paste the text instead.",
    429: "Too many checks in a short time. Please wait a minute and try again.",
}
IMAGE_TIMEOUT_S = 60.0  # OCR (plus first-time engine load) can take longer than text analysis


def _server_detail(resp: httpx.Response) -> str | None:
    """Our own (identity-checked) server's short, fixed error message, if present."""
    try:
        detail = resp.json().get("detail")
    except (ValueError, AttributeError, RecursionError):
        return None
    return detail if isinstance(detail, str) and 0 < len(detail) <= 200 else None


def _send(path: str, payload: dict, model, messages: dict[int, str], timeout: float,
          base_url: str | None, client: httpx.Client | None, use_detail: bool = False):
    try:  # check before touching the network, so encoding errors are not blamed on the URL
        json.dumps(payload, ensure_ascii=False).encode("utf-8")
    except (UnicodeEncodeError, TypeError, ValueError) as exc:
        raise BackendError("Some characters in your text could not be read. Please copy the "
                           "message again and paste it.") from exc
    base = (base_url or os.environ.get("SCAMSHIELD_API_URL", "").strip() or DEFAULT_API_URL)
    base = base.rstrip("/")
    own = client is None
    client = client or _make_client()
    try:
        if not _is_scamshield(client.get(f"{base}/healthz")):
            log.warning("Address %s did not identify as ScamShield on /healthz; nothing sent. "
                        "Check SCAMSHIELD_API_URL.", base)
            raise BackendError(_MISCONFIGURED)
        resp = client.post(f"{base}{path}", json=payload, timeout=timeout)
    except httpx.TimeoutException as exc:
        raise BackendError("ScamShield took too long to respond. Please try again.") from exc
    except (httpx.InvalidURL, ValueError) as exc:  # ValueError: e.g. idna errors in the address
        log.warning("SCAMSHIELD_API_URL is not a valid address: %s", type(exc).__name__)
        raise BackendError(_MISCONFIGURED) from exc
    except httpx.HTTPError as exc:
        log.warning("ScamShield API at %s not reachable (%s). Is it running? See README.",
                    base, type(exc).__name__)
        raise BackendError(_UNREACHABLE) from exc
    finally:
        if own:
            client.close()
    if resp.status_code in messages:
        detail = _server_detail(resp) if use_detail else None
        raise BackendError(detail or messages[resp.status_code])
    if resp.status_code != 200:
        log.warning("ScamShield API returned HTTP %s", resp.status_code)
        raise BackendError("Something went wrong while checking. Please try again.")
    try:
        return model.model_validate(resp.json())
    except (ValueError, RecursionError) as exc:  # pydantic/JSON errors, hostile nesting
        log.warning("ScamShield API sent a response that does not match the contract.")
        raise BackendError("Something went wrong while checking. Please try again.") from exc


def analyze_http(payload: dict, base_url: str | None = None,
                 client: httpx.Client | None = None) -> AnalysisResult:
    return _send("/v1/analyze", payload, AnalysisResult, _TEXT_MESSAGES, TIMEOUT_S,
                 base_url, client)


def analyze_image_http(image: bytes, text: str | None = None, base_url: str | None = None,
                       client: httpx.Client | None = None, *,
                       url: str | None = None) -> AnalysisWithOcr:
    payload: dict = {"image_base64": base64.b64encode(image).decode("ascii")}
    if text and text.strip():
        payload["text"] = text
    if url and url.strip():
        payload["url"] = url.strip()
    return _send("/v1/analyze/image", payload, AnalysisWithOcr, _IMAGE_MESSAGES,
                 IMAGE_TIMEOUT_S, base_url, client, use_detail=True)


def analyze_image_local(image: bytes, text: str | None = None, *,
                        url: str | None = None) -> AnalysisWithOcr:
    from scamshield.ocr import ImageRejected, OcrUnavailable
    from scamshield.pipeline import analyze_image

    try:
        return analyze_image(image, text, url)
    except (ImageRejected, OcrUnavailable) as exc:
        raise BackendError(str(exc)) from exc


def analyze(payload: dict) -> AnalysisResult:
    if backend_mode() == "local":
        return analyze_local(payload)
    return analyze_http(payload)


def analyze_image(image: bytes, text: str | None = None, url: str | None = None) -> AnalysisWithOcr:
    if backend_mode() == "local":
        return analyze_image_local(image, text, url=url)
    return analyze_image_http(image, text, url=url)
