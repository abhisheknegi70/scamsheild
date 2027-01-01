"""Baseline (3): lexical URL features + gradient boosting.

Purely lexical on purpose (no brand list, no threat intel, no network), so it is a clean
baseline to compare with the rule-based URL analyser. The host is taken from the WHATWG
parser (same as the analyser), so both see the website a browser would open.

Known bias to report: if negatives come from a "popular domains" list and positives from
malware/phishing feeds, the model can learn "popular vs obscure" instead of "benign vs
malicious". Hard-negative URLs (long genuine URLs, real shorteners, bank login paths) are
needed in the data to measure this. Split by REGISTERED DOMAIN, never by row.
"""

from __future__ import annotations

import math
import re
from collections import Counter
from collections.abc import Sequence

import numpy as np
from ada_url import URL as WhatwgURL
from sklearn.ensemble import HistGradientBoostingClassifier

FEATURE_NAMES = [
    "url_len", "host_len", "path_len", "query_len", "n_dots_host", "n_hyphens_host",
    "n_digits_host", "digit_ratio_url", "n_subdomain_labels", "has_ip_host", "has_userinfo",
    "has_punycode", "explicit_http", "n_special_url", "host_entropy", "path_depth",
    "n_query_params", "has_port", "parse_failed",
]
_IPV4 = re.compile(r"^\d{1,3}(\.\d{1,3}){3}$")


def _entropy(s: str) -> float:
    if not s:
        return 0.0
    counts = Counter(s)
    return -sum(c / len(s) * math.log2(c / len(s)) for c in counts.values())


_SCHEME = re.compile(r"^([a-zA-Z][a-zA-Z0-9+\-.]*):")
# Scheme without dots: "sbi-kyc.top:8080/x" is host:port, not scheme "sbi-kyc.top".
_LENIENT_HOST = re.compile(r"^(?:[a-zA-Z][a-zA-Z0-9+\-]*:)?[/\\]*([^/?#\s\\]+)")


_DEFANG_FORMS = (("[://]", "://"), ("[:]//", "://"), ("[:]", ":"), ("[.]", "."), ("(.)", "."),
                 ("[dot]", "."), ("(dot)", "."), ("{.}", "."))


def refang(url: str) -> str:
    """Undo common defanging in datasets (hxxp, [.], [:], [://], [dot]) before ANY use, so
    the feed's defang style cannot become a feature (review: phishing feeds are defanged,
    benign lists are not, which would hand the model a source shortcut)."""
    url = re.sub(r"(?i)^hxxp", "http", url.strip())
    for src, dst in _DEFANG_FORMS:
        url = url.replace(src, dst)
    return url


_MALFORMED_WEB_SCHEME = re.compile(r"(?i)^(https?)[:;]?/{1,3}(?=[^/])")
NON_WEB_SCHEMES = ("mailto", "tel", "sms", "upi", "javascript", "data", "intent", "file")


def to_parsable(url: str) -> str:
    """Prepend http:// only when the text has no scheme at all (review correctness-6).
    Repairs "http//x", "https;//x", "http:/x" (missing/garbled colon) to a real scheme."""
    raw = _MALFORMED_WEB_SCHEME.sub(lambda m: m.group(1).lower() + "://", refang(url))
    m = _SCHEME.match(raw)
    # A real scheme has no dot and is followed by "//" (or is http/https). This keeps
    # "user:pass@evil.com/x" and "host:8080/x" as host forms, not schemes.
    if m and "." not in m.group(1) and (raw[m.end():].startswith("//")
                                        or m.group(1).lower() in ("http", "https")):
        return raw
    return ("http:" + raw) if raw.startswith("//") else ("http://" + raw)


def lenient_host(url: str) -> str:
    """Host guess for URLs a browser would reject, so they can still be grouped."""
    m = _LENIENT_HOST.match(to_parsable(url))
    if not m:
        return ""
    host = m.group(1).rsplit("@", 1)[-1].split(":")[0].lower()
    return host_prefix(host)


def host_prefix(host: str) -> str:
    """The part of a host up to the first character a host name cannot contain, which is
    what a human reads as the website ("site1.com|/x" -> site1.com; "sbi-kyc.top|.sbi.co.in"
    -> sbi-kyc.top, NOT the bank's sbi.co.in). Review round 3."""
    m = re.match(r"[a-z0-9.\-_]*", host.lower().strip())
    return m.group(0).strip(".") if m else ""


def url_features(url: str) -> list[float]:
    raw = refang(url)  # every feature is computed on the refanged URL
    candidate = to_parsable(raw)
    try:
        u = WhatwgURL(candidate)
        host, path, query = (u.hostname or ""), (u.pathname or ""), (u.search or "")
        userinfo, port, failed = bool(u.username or u.password), bool(u.port), 0.0
    except ValueError:
        host, path, query, userinfo, port, failed = "", "", "", False, False, 1.0
    labels = [lab for lab in host.split(".") if lab]
    return [
        len(raw), len(host), len(path), len(query), host.count("."), host.count("-"),
        sum(c.isdigit() for c in host), sum(c.isdigit() for c in raw) / max(1, len(raw)),
        max(0, len(labels) - 2), float(bool(_IPV4.match(host)) or host.startswith("[")),
        float(userinfo), float("xn--" in host), float(raw.lower().startswith("http://")),
        sum(not c.isalnum() for c in raw), _entropy(host), path.count("/"),
        query.count("&") + (1 if query else 0), float(port), failed,
    ]


def featurise(urls: Sequence[str]) -> np.ndarray:
    return np.array([url_features(u) for u in urls], dtype=float)


def fit_url_model(urls: Sequence[str], y: Sequence[int], seed: int = 42):
    model = HistGradientBoostingClassifier(max_iter=300, learning_rate=0.05,
                                           class_weight="balanced", random_state=seed)
    return model.fit(featurise(urls), np.asarray(y, dtype=int))
