"""UI presenter (display safety, wording) and HTTP client behaviour.

Many cases are regressions for findings from the two adversarial review rounds of the
UI (see docs/phase3_notes.md, milestone 3.3).
"""

import random
import re

import httpx
import pytest

from scamshield.pipeline import analyze
from scamshield.schemas import (
    AnalysisResult,
    AnalyzeRequest,
    Evidence,
    ExtractedEntities,
    Meta,
    ScamTypeScore,
)
from scamshield.ui import client
from scamshield.ui.presenter import LEVELS, build_view, defang


@pytest.mark.parametrize("raw, expected", [
    ("go to http://evil.top/x now", "go to hxxp[:]//evil[.]top/x now"),
    ("HTTPS://Evil.top", "hxxpS[:]//Evil[.]top"),
    ("visit www.sbi-kyc.xyz", "visit www[.]sbi-kyc[.]xyz"),
    ("pay upi://pay?pa=x@ybl&am=10", "pay upi[:]//pay?pa=x@ybl&am=10"),
    # Ordinary text: sentence ends, decimals after a space, leading ellipsis are left alone.
    ("blocked today. Update now", "blocked today. Update now"),
    ("Note: pay Rs. 500 only!", "Note: pay Rs. 500 only!"),
    ("Hello...", "Hello..."),
    ("at http://sbi-kyc-update.top/...", "at hxxp[:]//sbi-kyc-update[.]top/..."),
    ("...sbi-kyc.top/login your account", "...sbi-kyc[.]top/login your account"),
    ("see evil.top.", "see evil[.]top."),
    # Round 1: TLDs outside the extraction list, IPs, look-alikes, app links.
    ("sbi-kyc-update.ru/login", "sbi-kyc-update[.]ru/login"),
    ("192.168.1.10/login", "192[.]168[.]1[.]10/login"),
    ("p\u0430ytm-kyc.com/login", "p\u0430ytm-kyc[.]com/login"),
    ("evil\u3002top/login", "evil[.]top/login"),
    ("tez://upi/pay?pa=refund@okaxis&am=4999", "tez[:]//upi/pay?pa=refund@okaxis&am=4999"),
    ("httpsecure-sbi.top/a", "httpsecure-sbi[.]top/a"),
    # Round 2: browser-accepted shapes that a URL regex misses.
    ("http:3232235786/login", "hxxp[:]3232235786[/]login"),
    ("https:sbi-kyc%2Etop/login", "hxxps[:]sbi-kyc[%2E]top/login"),
    ("http:/sbi-kyc.top/login", "hxxp[:]/sbi-kyc[.]top/login"),
    ("sbi-kyc-update.\ufe0ftop", "sbi-kyc-update[.]top"),  # invisible char removed
    ("1.2.3.41.2.3.4", "1[.]2[.]3[.]41[.]2[.]3[.]4"),
    ("valid till 10:30", "valid till 10:30"),  # clock times stay readable (cannot be links)
    ("port 10:3000", "port 10[:]3000"),
    # Round 3: tab inside a link (browsers delete it), percent-encoded dots, numeric hosts.
    ("sbi-kyc-update.\ttop/login", "sbi-kyc-update[.]top/login"),
    ("sbi-kyc%2Etop/login", "sbi-kyc[%2E]top/login"),
    ("sbi-kyc%2etop%3A8080", "sbi-kyc[%2E]top[%3A]8080"),
    ("3232235786/login", "3232235786[/]login"),
    ("0xC0A8010A/x", "0xC0A8010A[/]x"),
    # Round 3 (final): numeric host after @ or //, other separators, encoded dots,
    # superscript digits, NFKC, our own fixed sentences, UPI IDs untouched.
    ("www.onlinesbi.sbi@3232235786/login", "www[.]onlinesbi[.]sbi[@]3232235786[/]login"),
    ("//3232235786/login", "/[/]3232235786[/]login"),
    ("3232235786?login", "3232235786[?]login"),
    ("sbi-kyc%E3%80%82top/login", "sbi-kyc[%E3%80%82]top/login"),
    ("\u00b3\u00b2\u00b3\u00b2\u00b2\u00b3\u2075\u2077\u2078\u2076/login", "3232235786[/]login"),
    ("\uff53\uff42\uff49.top", "sbi[.]top"),
    ("(Our list is still being checked.)", "(Our list is still being checked.)"),
    ("(see evil.top)", "(see evil[.]top)"),
    ("pay to refund@ybl now", "pay to refund@ybl now"),
    ("sbi%2Ehttp:", "sbi[%2E]hxxp:"),
])
def test_defang(raw, expected):
    assert defang(raw) == expected


def test_defang_is_idempotent_and_leaves_no_live_separator_randomised():
    rng = random.Random(1234)
    alphabet = "ab1.:/[]-\u3002\uff0e \t\n\u2026xyz9htps%2eE3A@?\\()0123456789"
    for _ in range(5000):
        s = "".join(rng.choice(alphabet) for _ in range(rng.randint(1, 24)))
        once = defang(s)
        assert defang(once) == once, repr(s)
        for tok in once.split():
            core = tok.rstrip(".:\u3002\uff0e,;!?)'\"\u2026").lstrip(".\u2026")
            if re.fullmatch(r"(?i)\d{1,2}:\d{2}(?:[ap]m)?", core):
                continue  # clock time: deliberately readable, cannot be a website
            stripped = core.replace("[.]", "").replace("[:]", "")
            # Any remaining separator must touch a bracket (so it cannot be a usable host dot).
            for i, ch in enumerate(stripped):
                if ch in ".:\u3002\uff0e":
                    neighbours = stripped[max(0, i - 1): i + 2]
                    assert "[" in neighbours or "]" in neighbours, (s, once)


def test_markdown_link_in_message_is_defanged_and_kept_literal():
    assert defang("[Claim prize](http://evil.top/win)") == "[Claim prize](hxxp[:]//evil[.]top/win)"


def test_low_and_unknown_are_never_presented_as_safe():
    assert LEVELS["low"].kind != "success"
    assert "not a guarantee" in LEVELS["low"].message
    assert "NOT mean it is safe" in LEVELS["insufficient_info"].message


def test_signals_entities_and_limitations_are_defanged():
    res = analyze(AnalyzeRequest(
        text="Your KYC is expired, account will be blocked today. Update at http://hdfc-kyc.top/a"))
    view = build_view(res)
    assert view.level.title == "High risk"
    assert view.scam_types[0].startswith("Fake bank")
    sigs = [e.signal for e in view.scam_evidence]
    assert any("hdfc-kyc[.]top" in s for s in sigs)
    assert not any("hdfc-kyc.top" in s for s in sigs)
    assert all("http://" not in e.excerpt for e in view.scam_evidence)
    assert view.details["links found"] == ["hxxp[:]//hdfc-kyc[.]top/a"]
    assert view.has_defanged_text


@pytest.mark.parametrize("url", [
    "sbi-kyc-update.ru/login", "http:3232235786/login", "https:sbi-kyc%2Etop/login",
    "https:\\\\sbi-kyc-update.top\\login", "192.168.1.10/sbi/login",
    "sbi-kyc-update.\ttop/login", "sbi-kyc%2Etop/login"])
def test_url_box_inputs_never_reach_the_view_live(url):
    view = build_view(analyze(AnalyzeRequest(url=url)))
    shown = [view.limitations, *view.details["links found"]]
    shown += [e.signal + " " + e.excerpt for e in (*view.scam_evidence, *view.legit_evidence)]
    for text in shown:
        for tok in text.split():
            core = tok.rstrip(".:,;!?)'\"").lstrip(".(")
            assert "://" not in core and not core.lower().startswith(("http:", "https:")), tok
            assert not any(ch in core.replace("[.]", "").replace("[:]", "") for ch in ".:"), tok


def test_limitations_are_defanged():
    view = build_view(analyze(AnalyzeRequest(url="http://[sbi-kyc-update.top/login")))
    assert "sbi-kyc-update.top" not in view.limitations
    assert "sbi-kyc-update[.]top" in view.limitations


def test_main_view_has_no_percentages_and_numbers_are_in_details():
    view = build_view(analyze(AnalyzeRequest(text="Enter your UPI PIN to receive Rs 500 cashback")))
    assert view.scam_types and all("%" not in t for t in view.scam_types)
    assert any("not a probability" in k for k in view.details)


def _result(level, evidence, scam_types=()):
    return AnalysisResult(
        risk_level=level, risk_score=0.2, confidence=0.8,
        scam_types=[ScamTypeScore(type=t, probability=1.0) for t in scam_types],
        evidence=evidence, extracted_entities=ExtractedEntities(), recommended_actions=["a"],
        limitations="l", meta=Meta(ruleset_version="t", fusion="t"))


def test_low_with_warning_signs_is_mixed_and_shows_type():
    scam = Evidence(signal="Says a parcel is held", source="rule", excerpt="parcel held",
                    weight=0.55, rule_id="DL-001")
    legit = Evidence(signal="Official site", source="url", excerpt="amazon.in", weight=0.4,
                     direction="legit")
    view = build_view(_result("low", [scam, legit], ["delivery"]))
    assert view.level.title == "Mixed signs" and view.level.kind == "warning"
    assert "No strong scam signs" not in view.level.message
    assert view.evidence_heading == "Warning signs we still found"
    assert view.scam_types == ["Fake delivery or parcel message"]
    assert build_view(_result("low", [legit])).level.title == "Low-risk indicators"


def test_mixed_signs_keeps_reporting_channel_in_actions():
    res = analyze(AnalyzeRequest(
        text="Your parcel is on hold, pay customs fee at the link https://www.amazon.in/x"))
    assert res.risk_level == "low"  # documents current fusion v0 behaviour (see phase3 notes)
    assert any("Chakshu" in a for a in res.recommended_actions)
    assert any("Track parcels" in a for a in res.recommended_actions)


def test_evidence_heading_depends_on_level():
    view = build_view(analyze(AnalyzeRequest(text="Contact our HR on WhatsApp for the interview")))
    assert view.level.title == "Not enough information"
    assert view.evidence_heading != "Why we think so"
    assert view.show_limitations_up_front


# ---------------------------------------------------------------- HTTP client -------------
def _mock(status: int, body=None, exc: Exception | None = None, health=None,
          health_status: int = 200, health_raw: bytes | None = None,
          seen: list | None = None) -> httpx.Client:
    state = {"health": {"status": "ok", "service": "scamshield"} if health is None else health}

    def handler(request: httpx.Request) -> httpx.Response:
        if seen is not None:
            seen.append(request.url.path)
        if exc:
            raise exc
        if request.url.path == "/healthz":
            if health_raw is not None:
                return httpx.Response(health_status, content=health_raw)
            return httpx.Response(health_status, json=state["health"])
        return httpx.Response(status, json=body if body is not None else {})

    c = httpx.Client(transport=httpx.MockTransport(handler))
    c.state = state
    return c


@pytest.mark.parametrize("status, needle", [
    (413, "too much text"), (422, "Please paste"), (500, "went wrong"), (200, "went wrong")])
def test_http_client_maps_errors_to_friendly_messages(status, needle):
    with pytest.raises(client.BackendError, match=needle):
        client.analyze_http({"text": "x"}, base_url="http://api.test", client=_mock(status))


@pytest.mark.parametrize("kwargs", [
    {"health": {"status": "ok", "service": "splunkd"}}, {"health": {}},
    {"health": {"service": None}}, {"health": []}, {"health": "ok"}, {"health": 1},
    {"health_status": 404}, {"health_status": 500},
    {"health_raw": b"<html>Splunk</html>"},
    {"health_raw": b"[" * 100000 + b"]" * 100000},   # hostile deep nesting
])
def test_wrong_or_odd_service_never_receives_user_text(kwargs):
    seen: list = []
    with pytest.raises(client.BackendError, match="your text was not sent"):
        client.analyze_http({"text": "my secret message"}, "http://api.test",
                            _mock(200, seen=seen, **kwargs))
    assert seen == ["/healthz"]


def test_identity_is_checked_before_every_request_even_after_success():
    seen: list = []
    body = analyze(AnalyzeRequest(text="Enter your UPI PIN to receive Rs 500")).model_dump()
    c = _mock(200, body, seen=seen)
    client.analyze_http({"text": "a"}, "http://api.test", c)
    c.state["health"] = {"status": "ok", "service": "splunkd"}
    with pytest.raises(client.BackendError, match="not sent"):
        client.analyze_http({"text": "b"}, "http://api.test", c)
    assert seen == ["/healthz", "/v1/analyze", "/healthz"]


def test_http_client_unreachable_and_timeout_messages_are_plain():
    with pytest.raises(client.BackendError, match="could not be reached") as e1:
        client.analyze_http({"text": "x"}, "http://api.test",
                            _mock(0, exc=httpx.ConnectError("refused")))
    with pytest.raises(client.BackendError, match="too long"):
        client.analyze_http({"text": "x"}, "http://api.test",
                            _mock(0, exc=httpx.ReadTimeout("slow")))
    assert "README" not in str(e1.value) and "SCAMSHIELD" not in str(e1.value)


@pytest.mark.parametrize("bad", ["http://[::1", "http://xn--a.com"])
def test_malformed_api_url_gives_config_message(monkeypatch, bad):
    monkeypatch.setenv("SCAMSHIELD_API_URL", bad)
    with pytest.raises(client.BackendError, match="not set up correctly"):
        client.analyze_http({"text": "x"})


def test_trailing_crlf_in_api_url_is_tolerated(monkeypatch):
    seen: list = []
    body = analyze(AnalyzeRequest(text="Enter your UPI PIN to receive Rs 500")).model_dump()
    monkeypatch.setenv("SCAMSHIELD_API_URL", "http://127.0.0.1:8765\r\n")
    monkeypatch.setattr(client, "_make_client", lambda: _mock(200, body, seen=seen))
    assert client.analyze_http({"text": "x"}).risk_level == "high"
    assert seen == ["/healthz", "/v1/analyze"]


def test_http_client_success_round_trip():
    body = analyze(AnalyzeRequest(text="Enter your UPI PIN to receive Rs 500")).model_dump()
    assert client.analyze_http({"text": "x"}, "http://api.test", _mock(200, body)).risk_level == "high"


def test_client_ignores_proxy_environment():
    assert client._make_client()._trust_env is False


def test_local_mode_validation_error_is_friendly():
    with pytest.raises(client.BackendError, match="Please paste"):
        client.analyze_local({"text": "x" * 6000})


def test_backend_mode_ignores_unknown_values(monkeypatch):
    monkeypatch.setenv("SCAMSHIELD_BACKEND", "something-else")
    assert client.backend_mode() == "http"



_BARE_NUMBER = re.compile(
    r"(?i)[(\[\"']?(?:0x[0-9a-f]+|\d+)[.,;:!?)\]'\"\u2026\u3002\uff0e\uff61\uff1a]*")


def test_no_defanged_token_opens_as_a_real_host_in_a_whatwg_parser():
    """Property check with the browser's own URL parser (ada-url, used by Node.js)."""
    import ipaddress

    from ada_url import URL

    rng = random.Random(99)
    pieces = ["http", "https", ":", "//", "/", "\\", ".", "\u3002", "%2E", "%E3%80%82", "@",
              "sbi-kyc", "top", "co", "in", "3232235786", "0xC0A8010A", "192", "168", "1",
              "?", "#", "\t", "\u00ad", "\uff0e", "www", "login", " ", "(", ")", "[", "]",
              "...", "\u2026", "%3A", "\uff1a", "\u206a", "\uff53\uff42\uff49"]
    for _ in range(20000):
        s = "".join(rng.choice(pieces) for _ in range(rng.randint(1, 10)))
        for tok in defang(s).split():
            for cand in (tok, "http://" + tok):
                try:
                    host = URL(cand).hostname or ""
                except ValueError:
                    continue
                labels = host.rstrip(".").split(".")
                if len(labels) < 2 or "" in labels:  # one label, or empty labels: not a website
                    continue
                if not re.fullmatch(r"[a-z0-9-]*[a-z0-9]", labels[-1]):
                    continue  # last label like ")" cannot be a real top-level domain
                try:
                    ip = ipaddress.ip_address(host)
                except ValueError:
                    raise AssertionError(("live host", s, tok, host)) from None
                if ip.version == 4 and ip.packed[0] == 0:
                    continue  # short numbers -> 0.x.x.x, not a routable website
                # Documented exception: a token that is just a number with ordinary
                # punctuation around it (OTPs, account numbers, amounts).
                assert _BARE_NUMBER.fullmatch(tok), ("live IP", s, tok, str(ip))


# ---- screenshot calls (milestone 3.4) ----
def _image_mock(status: int, body=None, seen=None):
    def handler(request: httpx.Request) -> httpx.Response:
        if seen is not None:
            seen.append((request.url.path, request.read()[:40]))
        if request.url.path == "/healthz":
            return httpx.Response(200, json={"status": "ok", "service": "scamshield"})
        return httpx.Response(status, json=body if body is not None else {})
    return httpx.Client(transport=httpx.MockTransport(handler))


def test_image_client_sends_base64_json_after_identity_check():
    from scamshield.pipeline import analyze_image
    from tests.fixtures_images import render_text
    body = analyze_image(render_text()).model_dump()
    seen: list = []
    res = client.analyze_image_http(b"\x89PNG fake", "pasted", "http://api.test",
                                    _image_mock(200, body, seen))
    assert res.risk_level == "high" and res.ocr.text
    assert [p for p, _ in seen] == ["/healthz", "/v1/analyze/image"]
    assert seen[1][1].startswith(b'{"image_base64"')  # JSON body, not multipart


@pytest.mark.parametrize("status, body, needle", [
    (413, {"detail": "x"}, "x"),                                   # our server's message
    (422, {"detail": "The image dimensions are too large."}, "dimensions"),
    (422, {"detail": ["not", "a", "string"]}, "not a supported screenshot"),  # fallback
    (503, {}, "took too long"),
])
def test_image_client_error_messages(status, body, needle):
    with pytest.raises(client.BackendError, match=needle):
        client.analyze_image_http(b"img", None, "http://api.test", _image_mock(status, body))


def test_image_local_mode_wraps_rejections():
    with pytest.raises(client.BackendError, match="not a supported image"):
        client.analyze_image_local(b"not an image")


# ---- found in the live screenshot test: defang glued OCR lines together ----
def test_defang_keeps_line_breaks_of_multiline_ocr_text():
    text = "Dear customer, your KYC has\nexpired. Your account\nhttp://sbi-kyc-update.top/login"
    out = defang(text)
    assert out.split("\n")[:2] == ["Dear customer, your KYC has", "expired. Your account"]
    assert out.split("\n")[2] == "hxxp[:]//sbi-kyc-update[.]top/login"


def test_defang_breaks_a_host_split_across_lines():
    assert defang("go to evil.\ntop/x") == "go to evil[.]\ntop/x"
    assert defang("It has expired.\nYour account") == "It has expired.\nYour account"


def test_image_client_payload_matches_the_api_contract():
    import base64 as _b64
    import json as _json

    from scamshield.pipeline import analyze_image
    from scamshield.schemas import AnalyzeImageRequest
    from tests.fixtures_images import render_text
    body = analyze_image(render_text()).model_dump()
    captured: dict = {}

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/healthz":
            return httpx.Response(200, json={"status": "ok", "service": "scamshield"})
        captured["body"] = request.read()
        return httpx.Response(200, json=body)

    c = httpx.Client(transport=httpx.MockTransport(handler))
    img = b"\x89PNG\r\n\x1a\n fake image bytes"
    client.analyze_image_http(img, "pasted text", "http://api.test", c, url="http://x.top/a")
    req = AnalyzeImageRequest.model_validate_json(captured["body"])  # the server would accept it
    assert _b64.b64decode(req.image_base64) == img
    assert (req.text, req.url) == ("pasted text", "http://x.top/a")
    assert set(_json.loads(captured["body"])) == {"image_base64", "text", "url"}


def test_defang_breaks_a_non_ascii_host_split_before_the_dot():
    assert "[.]top" in defang("sb\u0456\n.top/login")


def test_image_requests_use_the_long_timeout():
    from scamshield.pipeline import analyze_image
    from tests.fixtures_images import render_text
    body = analyze_image(render_text()).model_dump()
    seen: dict = {}

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/healthz":
            return httpx.Response(200, json={"status": "ok", "service": "scamshield"})
        seen["timeout"] = request.extensions.get("timeout", {})
        return httpx.Response(200, json=body)

    client.analyze_image_http(b"img", None, "http://api.test",
                              httpx.Client(transport=httpx.MockTransport(handler)))
    assert seen["timeout"]["read"] >= 60  # OCR can take far longer than 10 s on a laptop


def test_image_client_accepts_old_and_new_response_shapes():
    """A response without "qr" (an API from before milestone 3.5) still parses; the UI then
    explains that QR codes were not checked (see test_ui_app)."""
    from scamshield.pipeline import analyze_image
    from tests.fixtures_images import render_text
    new_body = analyze_image(render_text()).model_dump()
    old_body = {k: v for k, v in new_body.items() if k != "qr"}
    old_body["meta"] = {**old_body["meta"], "schema_version": "0.1.0"}
    new = client.analyze_image_http(b"x", None, "http://api.test", _image_mock(200, new_body))
    old = client.analyze_image_http(b"x", None, "http://api.test", _image_mock(200, old_body))
    assert new.qr is not None and old.qr.codes == [] and old.meta.schema_version == "0.1.0"


def test_http_client_explains_rate_limiting():
    for call in (lambda c: client.analyze_http({"text": "hello there"}, "http://api.test", c),
                 lambda c: client.analyze_image_http(b"x", None, "http://api.test", c)):
        with pytest.raises(client.BackendError, match="Too many checks"):
            call(_image_mock(429, {}))  # no server message: the fixed text is used
