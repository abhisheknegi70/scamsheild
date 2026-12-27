"""Rule engine and URL analyser behaviour (fixtures only, not evaluation data)."""

import pytest

from scamshield.analysers.rules import load_ruleset, match_rules
from scamshield.analysers.url_features import analyse_url
from scamshield.normalise import normalise


def fired(text: str) -> set[str]:
    return {h.rule.id for h in match_rules(normalise(text), load_ruleset())}


def test_ruleset_loads_with_unique_ids_and_valid_weights():
    rs = load_ruleset()
    assert rs.version
    assert all(0 <= r.weight <= 1 for r in rs.rules)


@pytest.mark.parametrize("text, rule_id", [
    ("You are selected for the internship. Pay registration fee Rs 999 today.", "IF-001"),
    ("Enter your UPI PIN to receive the cashback", "UP-001"),
    ("Approve the collect request to claim your refund", "UP-002"),
    ("Your KYC is expired, click the link to update", "BK-001"),
    ("Aapka kyc update karein warna account band ho jayega", "BK-003"),
    ("Your parcel is on hold, pay customs fee via link", "DL-001"),
    ("This is CBI. A case has been registered against your Aadhaar", "DA-001"),
    ("You are under digital arrest. Stay on the video call", "DA-002"),
    ("Please share the OTP you received", "CM-002"),
])
def test_rule_fires(text, rule_id):
    assert rule_id in fired(text)


def test_negation_guard_on_genuine_otp_notice():
    hits = fired("Your OTP is 482913. Do not share it with anyone.")
    assert "CM-002" not in hits
    assert "LG-001" in hits


def test_homoglyph_obfuscation_still_matches():
    assert "BK-001" in fired("Your K\u0423C is exp\u0456red, click here")  # Cyrillic Y and i


def test_known_gap_awareness_message_fires_digital_arrest():
    """Documents a KNOWN false positive: scam-awareness posts contain scam phrases.
    Kept as a test so a future fix is noticed. Hard negatives will measure the rate."""
    assert "DA-002" in fired("Beware: digital arrest is a scam, police never do this")


def test_lookalike_and_keyword_domains_flagged():
    kw = analyse_url("http://hdfc-kyc-update.top/login")
    assert any("not its official website" in e.signal for e in kw.evidence)
    for typo_url in ("https://paytrn.com/offer", "https://amaz0n-deals.top", "https://flipkrt.com"):
        typo = analyse_url(typo_url)
        assert any("misspelling" in e.signal for e in typo.evidence), typo_url


def test_ordinary_domains_not_flagged_as_brand_lookalikes():
    for u in ("https://www.wikipedia.org", "https://amazing-recipes.com", "https://paytime.in"):
        assert not any(("misspelling" in e.signal or "official website" in e.signal)
                       for e in analyse_url(u).evidence), u


def test_official_domain_is_legit_evidence_and_suffix_trick_is_not():
    ok = analyse_url("https://www.hdfcbank.com/personal")
    assert [e.direction for e in ok.evidence] == ["legit"]
    trick = analyse_url("https://hdfcbank.com.verify-now.top/")
    assert trick.registered_domain == "verify-now.top"
    assert all(e.direction == "scam" for e in trick.evidence)


def test_ip_userinfo_shortener_and_punycode():
    assert analyse_url("http://192.168.1.10/pay").evidence
    assert any("'@'" in e.signal for e in analyse_url("https://bank.com@evil.top/").evidence)
    assert any("shortener" in e.signal for e in analyse_url("https://bit.ly/abc").evidence)
    assert any("punycode" in e.signal for e in analyse_url("https://xn--pypal-4ve.com").evidence)


def test_unparseable_url_reports_limitation_not_crash():
    res = analyse_url("http://[::1")
    assert res.limitations


# ---- regressions from the milestone 3.3 adversarial review ----
def test_backslash_trick_is_parsed_like_a_browser_and_never_called_official():
    res = analyse_url("https://sbi-kyc.top\\@sbi.co.in/")
    assert res.registered_domain == "sbi-kyc.top"
    assert all(e.direction == "scam" for e in res.evidence)
    assert any("a web browser would open sbi-kyc.top" in e.signal for e in res.evidence)


def test_userinfo_before_official_host_is_not_legit_evidence():
    res = analyse_url("https://verify-account@sbi.co.in/")
    assert not any(e.direction == "legit" for e in res.evidence)
    assert any("'@'" in e.signal for e in res.evidence)


def test_tabs_and_newlines_are_ignored_like_browsers_do():
    assert analyse_url("https://hdfc-kyc.\ttop/x").registered_domain == "hdfc-kyc.top"


@pytest.mark.parametrize("u", ["bit.ly/abc123", "www.example.com", "https://bit.ly/abc123"])
def test_no_false_not_encrypted_claim_without_explicit_http(u):
    assert not any("not encrypted" in e.signal for e in analyse_url(u).evidence)


def test_explicit_http_is_flagged():
    assert any("not encrypted" in e.signal for e in analyse_url("http://bit.ly/abc").evidence)


# ---- regressions from the second review round ----
@pytest.mark.parametrize("u", [
    "https:/sbi-kyc-update.top/login", "https:sbi-kyc-update.top/login",
    "https:\\\\sbi-kyc-update.top\\login", "https://sbi-kyc-update%2Etop/login",
    "https://sbi-kyc-update.\ufe0ftop/login"])
def test_browser_accepted_shapes_are_analysed_as_the_real_host(u):
    res = analyse_url(u)
    assert res.registered_domain == "sbi-kyc-update.top", u
    assert any("not its official website" in e.signal for e in res.evidence), u


@pytest.mark.parametrize("u", ["http:3232235786/login", "http://0xC0A8010A/x", "http://10.1.266/x"])
def test_numeric_hosts_are_ip_addresses(u):
    assert any("IP address" in e.signal for e in analyse_url(u).evidence), u


@pytest.mark.parametrize("u", ["https://\u04bbdfcbank.com/login", "https://\u0455bi.co.in/login",
                               "https://xn--dfcbank-tch.com/login"])
def test_lookalike_of_official_domain_is_never_called_official(u):
    res = analyse_url(u)
    assert not any(e.direction == "legit" for e in res.evidence), u
    assert any("imitates the official" in e.signal for e in res.evidence), u


def test_backslash_in_path_of_genuine_url_is_not_a_trick():
    res = analyse_url("https://www.onlinesbi.sbi/personal\\login")
    assert not any("would open" in e.signal for e in res.evidence)
    assert any(e.direction == "legit" for e in res.evidence)



# ---- round 3: the analyser asks a WHATWG (browser) parser which host a link opens ----
@pytest.mark.parametrize("u", [
    "https://\uff53\uff42\uff49-kyc-update.top/login",        # fullwidth letters
    "https://\U0001d42c\U0001d41b\U0001d422-kyc-update.top/x",  # mathematical bold
    "https://sb\u206ai-kyc-update.top/login",                 # invisible format character
    "\x01https://sbi-kyc-update.top/login",                    # leading control character
])
def test_browser_normalised_hosts_are_analysed_as_the_real_host(u):
    res = analyse_url(u)
    assert res.registered_domain == "sbi-kyc-update.top", u
    assert any("not its official website" in e.signal for e in res.evidence), u
    assert not any("would open" in e.signal for e in res.evidence), u  # same site to a human


@pytest.mark.parametrize("u", ["https://sbi-kyc.top|.sbi.co.in/login",
                               "https://sbi-kyc.top%20.sbi.co.in/login",
                               "https://sbi.co.in:443:sbi-kyc.top/login"])
def test_hosts_a_browser_rejects_are_never_called_official(u):
    res = analyse_url(u)
    assert not any(e.direction == "legit" for e in res.evidence), u
    assert res.limitations and "refuse to open" in res.limitations[0]


def test_genuine_official_domain_with_fullwidth_dot_is_official():
    res = analyse_url("https://www.hdfcbank\uff0ecom/")
    assert [e.direction for e in res.evidence] == ["legit"]


def test_backslash_then_at_inside_the_same_official_site_is_not_a_trick():
    res = analyse_url("https://www.hdfcbank.com\\contact@hdfcbank.com")
    assert [e.direction for e in res.evidence] == ["legit"]


def test_ada_parser_is_the_source_of_truth_for_ip_hosts():
    for u in ("//3232235786/login", "http://0x/login", "http:3232235786/login"):
        assert any("IP address" in e.signal for e in analyse_url(u).evidence), u
