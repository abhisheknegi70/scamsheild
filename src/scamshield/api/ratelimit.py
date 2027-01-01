"""Per-client rate limiting for the analysis endpoints (milestone 3.6).

Design choice (alternatives considered):
  * slowapi / limits: a maintained library with decorators and Redis support, but one more
    dependency and more wiring than a two-endpoint prototype needs;
  * a reverse proxy (nginx limit_req, Caddy): the right tool for a real deployment, but it
    cannot be exercised by the test suite and the demo runs without one;
  * a small token bucket in this process. CHOSEN for the single-process local demo.

Limits of the choice (stated, not hidden; see docs/threat_model.md, D6):
  * buckets live in one process's memory, so several uvicorn workers would each have their
    own;
  * ON A LOCALHOST DEMO THE PER-CLIENT LIMIT CANNOT TELL LOCAL CALLERS APART: any local
    process can use another 127.x.y.z source address and get a fresh bucket (security
    review). Only the GLOBAL cap then bounds local traffic;
  * client identity is the TCP peer address that uvicorn reports. Run uvicorn with
    --no-proxy-headers (README): by default it believes X-Forwarded-For from 127.0.0.1, so a
    local caller could choose its own identity. This module does no header parsing of its
    own (the first version did, and took the forgeable leftmost entry).

IPv6 addresses are grouped by /64, because one home connection usually owns a whole /64.
Memory: at most `max_clients` buckets (least recently seen evicted first). A flood of new
addresses can evict other buckets, i.e. reset their limits; the global cap still holds.
The global token is refunded for requests that never reach analysis (411/413/415/422), so
junk requests cannot use up the shared budget (security review); they still count against
the sender's own bucket.
"""

from __future__ import annotations

import ipaddress
import math
import threading
import time
from collections import OrderedDict
from collections.abc import Callable
from dataclasses import dataclass
from functools import lru_cache

from scamshield.config import load_yaml

TOO_MANY = "Too many checks in a short time. Please wait a minute and try again."
ENDPOINT_CLASSES = frozenset({"text", "image"})


class ConfigError(ValueError):
    """config/api.yaml is invalid. Raised at start-up, never per request."""


@dataclass(frozen=True)
class Limit:
    capacity: float        # burst size
    per_minute: float      # refill rate

    @property
    def per_second(self) -> float:
        return self.per_minute / 60.0


@dataclass(frozen=True)
class RateLimitConfig:
    enabled: bool
    limits: dict[str, Limit]          # per-client limit for each endpoint class
    global_limits: dict[str, Limit]   # all clients together, per endpoint class
    max_clients: int


def _strict_bool(value, name: str) -> bool:
    if not isinstance(value, bool):  # a quoted "false" is a non-empty string, i.e. True
        raise ConfigError(f"{name} must be true or false without quotes, got {value!r}")
    return value


def _number(value, name: str, minimum: float) -> float:
    if isinstance(value, bool) or not isinstance(value, int | float) or value < minimum:
        raise ConfigError(f"{name} must be a number >= {minimum}, got {value!r}")
    return float(value)


def parse_rate_limit_config(c: dict) -> RateLimitConfig:
    """Validate strictly: a plausible typo must fail at start-up, not switch limiting off,
    lock everyone out, or crash requests (security review)."""
    def limits(block, name: str) -> dict[str, Limit]:
        if not isinstance(block, dict) or set(block) != ENDPOINT_CLASSES:
            raise ConfigError(f"{name} must have exactly the entries {sorted(ENDPOINT_CLASSES)}")
        out = {}
        for cls, v in block.items():
            if not isinstance(v, dict):
                raise ConfigError(f"{name}.{cls} must be a mapping")
            out[cls] = Limit(_number(v.get("capacity"), f"{name}.{cls}.capacity", 1),
                             _number(v.get("per_minute"), f"{name}.{cls}.per_minute", 0.001))
        return out

    max_clients = c.get("max_clients")
    if isinstance(max_clients, bool) or not isinstance(max_clients, int) or max_clients < 1:
        raise ConfigError(f"max_clients must be a whole number >= 1, got {max_clients!r}")
    return RateLimitConfig(enabled=_strict_bool(c.get("enabled"), "enabled"),
                           limits=limits(c.get("per_client"), "per_client"),
                           global_limits=limits(c.get("global"), "global"),
                           max_clients=max_clients)


@lru_cache(maxsize=1)
def load_rate_limit_config() -> RateLimitConfig:
    return parse_rate_limit_config(load_yaml("config/api.yaml")["rate_limit"])


@dataclass
class _Bucket:
    tokens: float
    updated: float


def client_key(peer: str | None) -> str:
    """Who is asking: the peer address, with IPv6 grouped by /64."""
    raw = peer or "unknown"
    try:
        ip = ipaddress.ip_address(raw.split("%")[0])
    except ValueError:
        return raw[:100]  # e.g. the test client's "testclient"
    if ip.version == 6:
        if ip.ipv4_mapped is not None:
            return str(ip.ipv4_mapped)
        return str(ipaddress.ip_network(f"{ip}/64", strict=False))
    return str(ip)


class RateLimiter:
    """Token buckets per (endpoint class, client) plus one global bucket per class."""

    def __init__(self, cfg: RateLimitConfig, clock: Callable[[], float] = time.monotonic):
        self.cfg = cfg
        self.enabled = cfg.enabled
        self._clock = clock
        self._buckets: OrderedDict[tuple[str, str], _Bucket] = OrderedDict()
        self._global: dict[str, _Bucket] = {}
        self._lock = threading.Lock()

    def _take(self, bucket: _Bucket, limit: Limit, now: float) -> float:
        """Refill, then take one token. Returns 0 if allowed, else seconds to wait."""
        elapsed = max(0.0, now - bucket.updated)  # a clock step backwards adds nothing
        bucket.tokens = min(limit.capacity, bucket.tokens + elapsed * limit.per_second)
        bucket.updated = max(bucket.updated, now)
        if bucket.tokens >= 1.0:
            bucket.tokens -= 1.0
            return 0.0
        return (1.0 - bucket.tokens) / limit.per_second

    def check(self, endpoint: str, client: str) -> int:
        """0 = allowed (one per-client and one global token taken); otherwise the whole
        number of seconds to wait (Retry-After)."""
        if not self.enabled or endpoint not in self.cfg.limits:
            return 0
        limit = self.cfg.limits[endpoint]
        with self._lock:
            now = self._clock()
            key = (endpoint, client)
            bucket = self._buckets.get(key)
            if bucket is None:
                bucket = _Bucket(limit.capacity, now)
                self._buckets[key] = bucket
                while len(self._buckets) > self.cfg.max_clients:
                    self._buckets.popitem(last=False)
            else:
                self._buckets.move_to_end(key)
            # The per-client bucket first, so a client already over its own limit does not
            # also use up the global budget that others share.
            wait = self._take(bucket, limit, now)
            if wait:
                return max(1, math.ceil(wait))
            glimit = self.cfg.global_limits[endpoint]
            g = self._global.setdefault(endpoint, _Bucket(glimit.capacity, now))
            wait = self._take(g, glimit, now)
            if wait:
                bucket.tokens = min(limit.capacity, bucket.tokens + 1.0)  # give it back
                return max(1, math.ceil(wait))
            return 0

    def refund_global(self, endpoint: str) -> None:
        """The request was refused before analysis (411/413/415/422): it did no work, so it
        must not use up the budget that everyone shares."""
        if not self.enabled or endpoint not in self.cfg.global_limits:
            return
        with self._lock:
            g = self._global.get(endpoint)
            if g is not None:
                g.tokens = min(self.cfg.global_limits[endpoint].capacity, g.tokens + 1.0)

    def reset(self) -> None:
        with self._lock:
            self._buckets.clear()
            self._global.clear()

    def tracked_clients(self) -> int:
        return len(self._buckets)
