"""Rate limiting (milestone 3.6): token buckets, client identity and memory bounds."""

from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

from scamshield.api.main import app
from scamshield.api.ratelimit import (
    TOO_MANY,
    ConfigError,
    Limit,
    RateLimitConfig,
    RateLimiter,
    client_key,
    load_rate_limit_config,
    parse_rate_limit_config,
)


class Clock:
    def __init__(self) -> None:
        self.t = 1000.0

    def __call__(self) -> float:
        return self.t


_BURST3 = Limit(3, 60)          # burst 3, refill 1 per second
_WIDE_GLOBAL = Limit(100, 6000)


def _limiter(per_client=_BURST3, global_=_WIDE_GLOBAL, max_clients=100):
    cfg = RateLimitConfig(enabled=True, limits={"text": per_client},
                          global_limits={"text": global_}, max_clients=max_clients)
    clock = Clock()
    return RateLimiter(cfg, clock), clock


def test_burst_then_refill():
    rl, clock = _limiter()  # burst 3, refill 1 per second
    assert [rl.check("text", "a") for _ in range(3)] == [0, 0, 0]
    assert rl.check("text", "a") == 1          # wait about a second
    clock.t += 1.0
    assert rl.check("text", "a") == 0
    assert rl.check("text", "a") >= 1


def test_clients_are_independent():
    rl, _ = _limiter()
    for _ in range(3):
        rl.check("text", "a")
    assert rl.check("text", "a") > 0 and rl.check("text", "b") == 0


def test_global_cap_limits_everyone_and_does_not_charge_refused_clients():
    rl, _ = _limiter(per_client=Limit(5, 60), global_=Limit(4, 60))
    assert [rl.check("text", f"c{i}") for i in range(4)] == [0, 0, 0, 0]
    assert rl.check("text", "c9") > 0          # global budget used up
    # the refused client got its token back: it is not ALSO penalised per client
    assert rl._buckets[("text", "c9")].tokens == pytest.approx(5.0)


def test_memory_is_bounded_and_oldest_clients_are_evicted():
    rl, _ = _limiter(max_clients=50)
    for i in range(1000):
        rl.check("text", f"10.0.{i // 256}.{i % 256}")
    assert rl.tracked_clients() == 50


def test_disabled_or_unknown_endpoint_is_never_limited():
    rl, _ = _limiter(per_client=Limit(1, 1))
    assert rl.check("other", "a") == 0 and rl.check("other", "a") == 0
    rl.enabled = False
    assert all(rl.check("text", "a") == 0 for _ in range(10))


@pytest.mark.parametrize(("peer", "key"), [
    ("203.0.113.7", "203.0.113.7"),
    ("2001:db8:1:2:aaaa::1", "2001:db8:1:2::/64"),
    ("2001:db8:1:2:bbbb::9", "2001:db8:1:2::/64"),   # same /64, same bucket
    ("fe80::1%eth0", "fe80::/64"),                   # zone id
    ("::ffff:198.51.100.4", "198.51.100.4"),          # IPv4-mapped IPv6
    (None, "unknown"),
    ("testclient", "testclient"),
])
def test_client_key(peer, key):
    assert client_key(peer) == key


def test_forwarded_for_header_is_never_read():
    """Identity comes only from the TCP peer (run uvicorn with --no-proxy-headers)."""
    import inspect
    assert list(inspect.signature(client_key).parameters) == ["peer"]


def test_shipped_config_loads_and_is_on():
    cfg = load_rate_limit_config()
    assert cfg.enabled
    assert cfg.limits["image"].capacity < cfg.limits["text"].capacity


GOOD = {"enabled": True, "max_clients": 10,
        "per_client": {"text": {"capacity": 2, "per_minute": 2},
                       "image": {"capacity": 1, "per_minute": 1}},
        "global": {"text": {"capacity": 5, "per_minute": 5},
                   "image": {"capacity": 2, "per_minute": 2}}}


@pytest.mark.parametrize("change", [
    {"enabled": "false"},                  # quoted: would silently read as True
    {"max_clients": 0},                    # would switch per-client limits off
    {"max_clients": True},
    {"per_client": {**GOOD["per_client"], "text": {"capacity": 0.5, "per_minute": 2}}},
    {"per_client": {**GOOD["per_client"], "text": {"capacity": 2, "per_minute": 0}}},
    {"per_client": {"text": GOOD["per_client"]["text"]}},          # a class missing
    {"global": {**GOOD["global"], "screenshot": {"capacity": 1, "per_minute": 1}}},
    {"per_client": {**GOOD["per_client"], "text": {"capacity": "20", "per_minute": 2}}},
])
def test_bad_config_fails_at_start_up(change):
    parse_rate_limit_config(GOOD)  # the baseline is valid
    with pytest.raises(ConfigError):
        parse_rate_limit_config({**GOOD, **change})


def test_clock_going_backwards_adds_no_tokens():
    rl, clock = _limiter()
    for _ in range(3):
        rl.check("text", "a")
    clock.t -= 500
    assert rl.check("text", "a") > 0
    clock.t += 500
    assert rl.check("text", "a") > 0  # no double refill after the clock recovers


def test_refund_returns_only_the_global_token():
    rl, _ = _limiter(per_client=Limit(5, 60), global_=Limit(2, 60))
    assert rl.check("text", "a") == 0 and rl.check("text", "a") == 0
    assert rl.check("text", "b") > 0       # global used up
    rl.refund_global("text")
    assert rl.check("text", "b") == 0


# ---- through the real API ----
TEXT = {"text": "Dear customer, your KYC is expired. Update now."}


@pytest.mark.rate_limit
def test_text_endpoint_returns_429_with_retry_after():
    c = TestClient(app, client=("198.51.100.10", 5000))
    burst = int(load_rate_limit_config().limits["text"].capacity)
    assert all(c.post("/v1/analyze", json=TEXT).status_code == 200 for _ in range(burst))
    r = c.post("/v1/analyze", json=TEXT)
    assert r.status_code == 429 and r.json() == {"detail": TOO_MANY}
    assert int(r.headers["retry-after"]) >= 1
    assert TOO_MANY not in str(TEXT)  # the refusal never echoes the request
    other = TestClient(app, client=("198.51.100.11", 5000))
    assert other.post("/v1/analyze", json=TEXT).status_code == 200
    assert c.get("/healthz").status_code == 200  # the UI's identity check is never limited


@pytest.mark.rate_limit
def test_image_endpoint_is_limited_before_the_body_is_touched():
    c = TestClient(app, client=("198.51.100.20", 5000))
    burst = int(load_rate_limit_config().limits["image"].capacity)
    for _ in range(burst):
        assert c.post("/v1/analyze/image", json={"image_base64": "!!"}).status_code == 422
    assert c.post("/v1/analyze/image", json={"image_base64": "!!"}).status_code == 429

    def chunked():
        yield b'{"image_base64": "'
        yield b'"}'
    r = c.post("/v1/analyze/image", content=chunked(), headers={"content-type": "application/json"})
    assert r.status_code == 429  # refused before the chunked-body check even runs


@pytest.mark.rate_limit
def test_trailing_slash_does_not_bypass_the_limit():
    c = TestClient(app, client=("198.51.100.30", 5000), follow_redirects=False)
    burst = int(load_rate_limit_config().limits["text"].capacity)
    for _ in range(burst):
        c.post("/v1/analyze", json=TEXT)
    assert c.post("/v1/analyze/", json=TEXT).status_code == 429


def test_suite_default_is_off():
    """Guard for tests/conftest.py: unmarked tests run with the limiter off."""
    assert app.state.rate_limiter.enabled is False


@pytest.mark.rate_limit
def test_root_path_does_not_switch_limits_off():
    c = TestClient(app, client=("198.51.100.40", 5000), root_path="/api")
    burst = int(load_rate_limit_config().limits["text"].capacity)
    codes = [c.post("/api/v1/analyze", json=TEXT).status_code for _ in range(burst + 1)]
    assert codes[:burst] == [200] * burst and codes[-1] == 429


@pytest.mark.rate_limit
def test_junk_requests_do_not_drain_the_shared_budget():
    """Review: oversized or invalid requests used up the global budget, so the real UI was
    refused. They now count only against the sender's own bucket."""
    glimit = int(load_rate_limit_config().global_limits["text"].capacity)
    for i in range(glimit + 10):
        junk = TestClient(app, client=(f"10.9.{i // 200}.{i % 200}", 5000))
        assert junk.post("/v1/analyze", json={"nope": 1}).status_code == 422
    ui = TestClient(app, client=("127.0.0.1", 5000))
    assert ui.post("/v1/analyze", json=TEXT).status_code == 200


@pytest.mark.rate_limit
def test_other_origins_and_non_json_bodies_are_refused_before_counting():
    c = TestClient(app, client=("198.51.100.50", 5000))
    burst = int(load_rate_limit_config().limits["text"].capacity)
    for _ in range(burst + 5):
        assert c.post("/v1/analyze", json=TEXT,
                      headers={"origin": "https://evil.example"}).status_code == 403
        assert c.post("/v1/analyze", content=b"text=hi",
                      headers={"content-type": "text/plain"}).status_code == 415
    assert c.post("/v1/analyze", json=TEXT).status_code == 200  # bucket untouched
    assert c.post("/v1/analyze", json=TEXT,
                  headers={"origin": "http://127.0.0.1:8765"}).status_code == 200


def test_foreign_host_header_is_refused():
    """DNS rebinding: a page on attacker.example resolving to 127.0.0.1 sends its own Host."""
    c = TestClient(app, base_url="http://attacker.example:8765")
    assert c.get("/healthz").status_code == 400
    assert c.post("/v1/analyze", json=TEXT).status_code == 400
    assert TestClient(app, base_url="http://127.0.0.1:8765").get("/healthz").status_code == 200
    assert TestClient(app, base_url="http://localhost:8765").get("/healthz").status_code == 200


def test_interactive_docs_are_off_by_default():
    c = TestClient(app)
    assert c.get("/docs").status_code == 404 and c.get("/openapi.json").status_code == 404


def test_unexpected_field_names_are_not_echoed():
    r = TestClient(app).post("/v1/analyze", json={"text": "hi there", "OTP 482913": 1})
    assert r.status_code == 422 and "482913" not in r.text
