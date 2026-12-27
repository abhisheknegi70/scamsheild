"""Offline URL analysis: lexical features and brand look-alike checks.

SECURITY: this module NEVER opens, resolves or fetches the URL. It only parses the
string. (A server that fetches attacker-chosen URLs is an SSRF risk; see Phase 2 doc.)

Which host does the link really go to? (decision, after three review rounds)
  * Python's urllib.parse is NOT how browsers read links. Review rounds found that
    differences let scam links look official or escape analysis: backslash tricks
    ("https://sbi-kyc.top\\@sbi.co.in/"), "https:host", %2E dots, invisible characters,
    fullwidth or mathematical letters, decimal IPs, and hosts browsers reject outright.
  * Alternatives: (a) keep emulating browsers by hand: three rounds showed we keep
    missing cases; (b) call Node.js: adds a runtime and process start-up latency;
    (c) ada-url, the WHATWG URL parser used by Node.js, with Python bindings. Chosen:
    the analyser now asks "what would a browser open?" with the browser's own rules.
  * Python's reading is still computed, but only to detect deception: if a human-style
    reading of the text (the part after the last '@') points at a different website than
    the browser would open, that difference is itself a scam signal.

Design choice for brand look-alikes (alternatives considered):
  * Edit distance of the whole domain to each official domain: misses
    "hdfc-kyc-update.top" (far in edit distance, obviously abusive). Rejected alone.
  * Visual-similarity models: heavy, needs data. Deferred.
  * Chosen: tokenise the non-suffix part of the (Unicode, homoglyph-folded) host; exact
    brand keyword in an unofficial domain, or a 1-edit typo of a long brand key.
    Cheap and explainable; false positives on sub-brands (e.g. a bank's insurance arm)
    are expected and must be measured with hard negatives.
"""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass, field
from functools import lru_cache
from urllib.parse import urlsplit

import tldextract
from ada_url import URL as WhatwgURL
from rapidfuzz.distance import Levenshtein

from scamshield.config import load_yaml
from scamshield.normalise import fold_homoglyphs, mixed_script_tokens
from scamshield.schemas import MAX_EXCERPT_CHARS, Evidence

# suffix_list_urls=() -> use the bundled public-suffix snapshot; never download at runtime.
_EXTRACT = tldextract.TLDExtract(suffix_list_urls=())
_SEP_SPLIT = re.compile(r"[.\-_]+")
_DIGIT_SPLIT = re.compile(r"[.\-_0-9]+")
# Visual "skeleton" for look-alike comparison: multi-character and digit tricks that a
# 1-edit check misses ("paytrn" -> "paytm", "amaz0n" -> "amazon"). Small, hand-picked.
_SKELETON = (("rn", "m"), ("vv", "w"), ("0", "o"), ("1", "l"))
_SCHEME = re.compile(r"^([a-zA-Z][a-zA-Z0-9+\-.]*):")
_LEADING_JUNK = re.compile(r"^[\x00-\x20]+")


def skeleton(token: str) -> str:
    for src, dst in _SKELETON:
        token = token.replace(src, dst)
    return token


@dataclass(frozen=True)
class Brand:
    name: str
    official: frozenset[str]
    keywords: frozenset[str]
    lookalike_keys: frozenset[str]


@dataclass(frozen=True)
class UrlConfig:
    shorteners: frozenset[str]
    weights: dict
    limits: dict
    brands: tuple[Brand, ...]


@dataclass
class UrlAnalysis:
    url: str
    host: str | None
    registered_domain: str | None
    evidence: list[Evidence] = field(default_factory=list)
    limitations: list[str] = field(default_factory=list)


@lru_cache(maxsize=1)
def load_url_config() -> UrlConfig:
    cfg = load_yaml("config/url_config.yaml")
    brands = tuple(
        Brand(b["name"], frozenset(b["official"]), frozenset(b["keywords"]),
              frozenset(b.get("lookalike_keys", [])))
        for b in load_yaml("config/brands.yaml")["brands"]
    )
    return UrlConfig(frozenset(cfg["shorteners"]), cfg["weights"], cfg["limits"], brands)


def _ev(signal: str, url: str, weight: float, direction: str = "scam") -> Evidence:
    return Evidence(signal=signal, source="url", excerpt=url[:MAX_EXCERPT_CHARS],
                    weight=weight, direction=direction)


def _idna_to_unicode(host: str) -> str:
    """xn--dfcbank-tch.com -> its Unicode form, so look-alikes can be folded and compared."""
    if "xn--" not in host:
        return host
    try:
        return host.encode("ascii").decode("idna")
    except (UnicodeError, ValueError):
        return host


def _whatwg_host(host: str) -> str | None:
    """Normalise a host the browser's way (NFKC/IDNA mapping, invisible chars dropped)."""
    try:
        return (WhatwgURL("http://" + host).hostname or "").lower() or None
    except ValueError:
        return None


def _registered(host: str) -> str:
    ext = _EXTRACT(host)
    return (ext.top_domain_under_public_suffix if hasattr(ext, "top_domain_under_public_suffix")
            else ext.registered_domain) or ""


@dataclass(frozen=True)
class _Parsed:
    scheme: str             # "http" / "https"
    explicit_scheme: bool   # the text named a scheme (vs a bare "example.com/x")
    host: str               # browser (WHATWG) host: ASCII, punycode for non-ASCII names
    has_userinfo: bool
    naive_host: str | None  # Python's reading, only used to detect deception


def _parse_like_browser(url: str) -> _Parsed | str:
    """Return the browser's reading of `url`, or a user-facing limitation string."""
    text = _LEADING_JUNK.sub("", url)  # browsers strip leading C0 controls and spaces
    m = _SCHEME.match(text)
    explicit = bool(m) and "." not in m.group(1)  # "example.com:8080/x" is host:port
    if text.startswith("//"):
        text = "http:" + text
    elif not explicit:
        text = "http://" + text
    scheme = _SCHEME.match(text).group(1).lower()
    if scheme not in ("http", "https"):
        return f"Links starting with '{scheme}:' are not checked yet."
    try:
        parsed = WhatwgURL(text)
    except ValueError:
        return ("A web browser would refuse to open this link, so it was not checked further: "
                f"{url[:80]}")
    host = parsed.hostname
    if not host:
        return f"Could not find a website name in this link: {url[:80]}"
    try:
        naive = urlsplit(text).hostname
    except ValueError:
        naive = None
    return _Parsed(scheme=scheme, explicit_scheme=explicit, host=host.lower(),
                   has_userinfo=bool(parsed.username or parsed.password), naive_host=naive)


def analyse_url(url: str, cfg: UrlConfig | None = None) -> UrlAnalysis:
    cfg = cfg or load_url_config()
    w, lim = cfg.weights, cfg.limits
    p = _parse_like_browser(url)
    if isinstance(p, str):
        return UrlAnalysis(url, None, None, limitations=[p])

    result = UrlAnalysis(url=url, host=p.host, registered_domain=None)
    ev = result.evidence

    if p.has_userinfo:
        ev.append(_ev("The link hides its real destination after an '@' sign.", url,
                      w["userinfo_at"]))
    # Deception check: a human (and Python) reading the text sees one website, the browser
    # opens another. Covers the backslash trick without penalising genuine URLs whose
    # path happens to contain a backslash (same registered domain either way).
    browser_registered = _registered(p.host)
    if p.naive_host and not p.has_userinfo:
        naive_registered = _registered(_whatwg_host(p.naive_host) or "")
        if naive_registered and browser_registered and naive_registered != browser_registered:
            ev.append(_ev(f"The link is written to look like it goes to {naive_registered}, "
                          f"but a web browser would open {browser_registered}.", url,
                          w["userinfo_at"]))

    try:
        ipaddress.ip_address(p.host.strip("[]"))  # browsers turn decimal/hex hosts into IPv4
        ev.append(_ev("The link uses a raw IP address (a number) instead of a website name.",
                      url, w["ip_host"]))
        return result
    except ValueError:
        pass

    unicode_host = _idna_to_unicode(p.host)
    if mixed_script_tokens(unicode_host):
        ev.append(_ev("The web address mixes look-alike letters from different alphabets.",
                      url, w["mixed_script_host"]))
    if any(label.startswith("xn--") for label in p.host.split(".")):
        ev.append(_ev("The web address uses encoded international characters (punycode), "
                      "which can imitate familiar names.", url, w["punycode"]))

    folded_host = fold_homoglyphs(unicode_host).lower()
    ext = _EXTRACT(folded_host)
    registered = _registered(folded_host)
    result.registered_domain = registered or None
    if not registered:
        result.limitations.append("Could not work out which website this link belongs to: "
                                  f"{p.host}")
        return result

    if browser_registered in cfg.shorteners:
        ev.append(_ev("The link uses a URL shortener, which hides where it really goes.",
                      url, w["shortener"]))
    if p.explicit_scheme and p.scheme == "http":  # not for links typed without http
        ev.append(_ev("The link is not encrypted (http, not https).", url, w["no_https"]))
    if ext.domain.count("-") >= lim["many_hyphens"]:
        ev.append(_ev("The domain name contains many hyphens.", url, w["many_hyphens"]))
    if ext.subdomain and len(ext.subdomain.split(".")) >= lim["many_subdomains"]:
        ev.append(_ev("The address has an unusually long chain of sub-domains.", url,
                      w["many_subdomains"]))

    deceptive = any(e.direction == "scam" and e.weight >= w["userinfo_at"] for e in ev)
    official = next((b for b in cfg.brands if registered in b.official), None)
    if official is not None:
        if browser_registered != registered:
            # Folded look-alike of an official domain: the browser opens a different site.
            ev.append(_ev(f"The web address imitates the official {official.name} website using "
                          "look-alike letters. It is a different website.", url,
                          w["brand_lookalike"]))
        elif not deceptive:
            ev.append(_ev(f"The link goes to the official {official.name} website ({registered}). "
                          "(Our list of official websites is still being checked.)",
                          url, w["official_domain_legit"], direction="legit"))
        return result

    name_part = f"{ext.subdomain}.{ext.domain}".lower()
    sep_tokens = {t for t in _SEP_SPLIT.split(name_part) if t}
    tokens = sep_tokens | {t for t in _DIGIT_SPLIT.split(name_part) if t}
    for brand in cfg.brands:
        if tokens & brand.keywords:
            ev.append(_ev(f"Uses the name '{brand.name}' in a domain that is not its official "
                          f"website ({registered}).", url, w["brand_keyword_unofficial"]))
            break
        near = [t for t in sep_tokens for k in brand.lookalike_keys
                if len(k) >= 5 and len(skeleton(t)) >= 5
                and Levenshtein.distance(skeleton(t), skeleton(k)) <= 1]
        if near:
            ev.append(_ev(f"The domain '{registered}' looks like a misspelling of {brand.name}.",
                          url, w["brand_lookalike"]))
            break
    return result
