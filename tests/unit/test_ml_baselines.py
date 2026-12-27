"""Mechanics of the ML baselines (synthetic fixture only; no performance claims)."""

import numpy as np
import pytest

from scamshield.evaluation.thresholds import choose_threshold
from scamshield.models.text_baseline import fit_calibrated, scam_probability
from scamshield.models.url_lexical import FEATURE_NAMES, url_features
from tests.fixtures_synthetic import message_rows


def test_threshold_minimises_expected_cost():
    y = [0, 0, 0, 1, 1, 1]
    s = [0.1, 0.4, 0.6, 0.5, 0.7, 0.9]
    # FN cost 5, FP cost 1: catching the 0.5 scam is worth one false alarm at 0.6.
    r = choose_threshold(y, s, c_fn=5, c_fp=1)
    assert r["threshold"] == 0.5 and (r["fn"], r["fp"]) == (0, 1) and r["feasible"]
    # Equal costs: threshold 0.7 gives 1 FN + 0 FP = 1; 0.5 gives 0 + 1 = 1; tie -> lower.
    assert choose_threshold(y, s, c_fn=1, c_fp=1)["threshold"] == 0.5


def test_threshold_ceiling_uses_upper_bound_and_can_be_infeasible():
    # 40 hard negatives, 1 false positive: point estimate 2.5% but upper bound ~11% > 3%.
    y = [0] * 40 + [1] * 5
    s = [0.9] + [0.1] * 39 + [0.95] * 5
    hn = [True] * 40 + [False] * 5
    r = choose_threshold(y, s, 5, 1, hn, max_hard_negative_fpr=0.03)
    # Only "flag nothing above 0.95" avoids the FP, but 0 errors in 40 still has an upper
    # bound of ~7.2% > 3%, so the ceiling cannot be proven: infeasible, not silently met.
    assert r["feasible"] is False and r["n_hard_negatives"] == 40


def test_threshold_says_ceiling_unchecked_without_hard_negatives():
    r = choose_threshold([0, 1], [0.2, 0.8], 5, 1, [False, False], max_hard_negative_fpr=0.03)
    assert r["feasible"] is None and "NOT checked" in r["note"]


def test_obfuscated_copies_share_a_group():
    from scamshield.evaluation.splits import near_duplicate_groups
    plain = "Your KYC is expired, update now or your account will be blocked today"
    zw = plain.replace("KYC", "K\u200bY\u200bC")
    cyr = plain.replace("a", "\u0430").replace("o", "\u043e")
    g = near_duplicate_groups([plain, zw, cyr, "Lunch at 1 tomorrow?"])
    assert g[0] == g[1] == g[2] != g[3]


def test_url_features_are_fixed_length_and_parse_like_a_browser():
    f = dict(zip(FEATURE_NAMES, url_features("http://user@192.168.1.10:8080/a/b?x=1&y=2"),
                 strict=True))
    assert f["has_ip_host"] == 1 and f["has_userinfo"] == 1 and f["has_port"] == 1
    assert f["explicit_http"] == 1 and f["n_query_params"] == 2 and f["path_depth"] == 2
    bad = dict(zip(FEATURE_NAMES, url_features("http://a|b.com/"), strict=True))
    assert bad["parse_failed"] == 1
    assert len(url_features("https://\uff53\uff42\uff49.top")) == len(FEATURE_NAMES)


def test_text_baseline_fits_and_outputs_probabilities():
    rows = message_rows(n_per_template=5)
    texts = [r["text"] for r in rows]
    y = np.array([r["label"] == "scam" for r in rows], dtype=int)
    groups = np.arange(len(rows)) // 5  # one group per template
    for kw in ({"kind": "logreg"}, {"kind": "linsvm"}, {"masked": True}):
        model = fit_calibrated(texts, y, groups, **kw)
        p = scam_probability(model, ["Pay registration fee Rs 500 for internship", "lunch at 1?"])
        assert p.shape == (2,) and ((p >= 0) & (p <= 1)).all()


def test_single_class_training_is_rejected():
    with pytest.raises(ValueError, match="both classes"):
        fit_calibrated(["a", "b", "c"], [1, 1, 1], [0, 1, 2])


# ---- regressions for the second batch of ML-harness review items ----
def test_bare_links_and_shorteners_are_masked_and_grouped():
    from scamshield.evaluation.splits import mask_entities, near_duplicate_groups
    m = mask_entities("KYC expired. Update: sbi-kyc-verify.top/abc or bit.ly/x today")
    assert "sbi-kyc" not in m and "bit.ly" not in m and m.count("<url>") == 2
    g = near_duplicate_groups(["KYC expired, update at sbi-kyc-verify.top/abc now",
                               "KYC expired, update at hdfc-kyc.xyz/q now", "lunch at 1?"])
    assert g[0] == g[1] != g[2]


def test_cluster_bootstrap_counts_campaigns_not_rows():
    from scamshield.evaluation.metrics import cluster_bootstrap_ci, wilson_interval
    values = [1] * 50 + [1] * 50 + [0] * 50   # 3 campaigns of 50 identical rows
    groups = ["a"] * 50 + ["b"] * 50 + ["c"] * 50
    lo, hi = cluster_bootstrap_ci(values, groups)
    w_lo, w_hi = wilson_interval(100, 150)
    assert (hi - lo) > 2 * (w_hi - w_lo)       # far wider than the row-level interval
    assert cluster_bootstrap_ci([1, 0], ["a", "a"]) is None  # one campaign: no honest CI


def test_per_class_detection_reports_m2_with_campaigns():
    from scamshield.evaluation.report import per_class_detection
    r = per_class_detection([1, 1, 1, 0], ["kyc", "kyc", "upi", "none"], [0.9, 0.2, 0.8, 0.1],
                            0.5, ["g1", "g2", "g3", "g4"])
    assert r["kyc"]["recall"] == 0.5 and r["kyc"]["campaigns"] == 2 and "none" not in r


def test_single_campaign_class_raises_clear_error():
    from scamshield.models.text_baseline import InsufficientCampaignsError
    with pytest.raises(InsufficientCampaignsError, match="independent campaign"):
        fit_calibrated(["pay fee now", "pay fee today", "hi", "hello", "hey"],
                       [1, 1, 0, 0, 0], [7, 7, 1, 2, 3])


def test_reports_are_strict_json_and_final_is_not_overwritten(tmp_path):
    import json

    from scamshield.evaluation.report import write_json
    p = tmp_path / "r.json"
    write_json(p, {"t": float("inf"), "n": float("nan"), "ok": 1.5}, final=True)
    assert json.loads(p.read_text()) == {"t": "inf", "n": None, "ok": 1.5}
    with pytest.raises(FileExistsError, match="already evaluated"):
        write_json(p, {"x": 1}, final=True)
    write_json(p, {"x": 1}, final=True, overwrite_final=True)


def test_content_hash_ignores_line_endings(tmp_path):
    from scamshield.evaluation.report import content_sha256
    (tmp_path / "a.csv").write_bytes(b"x,y\r\n1,2\r\n")
    (tmp_path / "b.csv").write_bytes(b"x,y\n1,2\n")
    assert content_sha256(tmp_path / "a.csv") == content_sha256(tmp_path / "b.csv")


@pytest.mark.parametrize("url, host", [("hxxps://evil[.]top/a", "evil.top"),
                                       ("sbi-kyc.top:8080/x", "sbi-kyc.top"),
                                       ("user@evil.top:99/x", "evil.top")])
def test_url_refang_and_lenient_host(url, host):
    from scamshield.models.url_lexical import lenient_host, to_parsable
    assert lenient_host(url) == host
    assert not to_parsable(url).startswith("http://hxxp")


def test_make_splits_stratifies_hard_negatives(tmp_path):
    import subprocess
    import sys
    from pathlib import Path

    import pandas as pd

    from tests.fixtures_synthetic import message_rows
    root = Path(__file__).resolve().parents[2]
    src, dst = tmp_path / "c.csv", tmp_path / "s.csv"
    pd.DataFrame(message_rows(n_per_template=6)).to_csv(src, index=False)
    subprocess.run([sys.executable, str(root / "eval/make_splits.py"), str(src), str(dst)],
                   check=True, capture_output=True)
    df = pd.read_csv(dst, dtype=str)
    for part in ("val", "test"):
        assert ((df["split"] == part) & (df["hard_negative"] == "1")).any(), part


# ---- round 2 of the ML-harness verification ----
def test_unproven_ceiling_reports_best_available_threshold_not_never_flag():
    # 40 hard negatives, one scored 0.9; scams at 0.95. Ceiling 3% cannot be PROVEN with 40.
    y = [0] * 40 + [1] * 5
    s = [0.9] + [0.1] * 39 + [0.95] * 5
    r = choose_threshold(y, s, 5, 1, [True] * 40 + [False] * 5, max_hard_negative_fpr=0.03)
    assert r["feasible"] is False and "UNPROVEN" in r["note"]
    assert r["threshold"] == 0.95 and r["fn"] == 0  # usable, not threshold=inf
    assert r["degenerate"] is False


def test_campaign_level_bound_is_used_for_templated_hard_negatives():
    # 150 hard negatives that are copies of only 3 campaigns, no false alarms.
    y = [0] * 150 + [1] * 10
    s = [0.1] * 150 + [0.9] * 10
    hn = [True] * 150 + [False] * 10
    groups = [f"c{i % 3}" for i in range(150)] + [f"s{i}" for i in range(10)]
    rows_only = choose_threshold(y, s, 5, 1, hn, 0.03)
    by_campaign = choose_threshold(y, s, 5, 1, hn, 0.03, groups=groups)
    assert rows_only["feasible"] is True                  # 150 rows "prove" <= 3% ...
    assert by_campaign["feasible"] is False               # ... 3 campaigns cannot
    assert by_campaign["n_hard_negative_campaigns"] == 3
    assert by_campaign["hard_negative_campaign_fpr_upper95"] > 0.5


def test_degenerate_threshold_is_flagged():
    r = choose_threshold([0, 0, 1], [0.9, 0.8, 0.1], c_fn=1, c_fp=10)  # flag nothing is cheapest
    assert r["degenerate"] is True and "DEGENERATE" in r["note"]


@pytest.mark.parametrize("text, masked_away", [
    ("Send Rs 1 to ravi.kumar@okicici now", "ravi"),
    ("Update: sbi-kyc-verify.top?ref=abQz now", "sbi-kyc"),
    ("Update: sbi-kyc-verify.top#frag now", "sbi-kyc"),
    ("see sbi-kyc-verify\u3002top/abc", "sbi-kyc"),
    ("go evil[.]top/x", "evil"),
    ("sbi_kyc_verify.top/abc", "sbi_kyc"),
])
def test_mask_handles_first_and_link_shapes(text, masked_away):
    from scamshield.evaluation.splits import mask_entities
    assert masked_away not in mask_entities(text)


@pytest.mark.parametrize("text", ["ok.thanks", "Done.Bye", "Mr.Sharma ji namaste",
                                  "File is report.pdf and data.xlsx"])
def test_mask_does_not_eat_ordinary_dotted_words(text):
    from scamshield.evaluation.splits import mask_entities
    assert "<url>" not in mask_entities(text)


def test_handle_copies_of_one_template_share_a_group():
    from scamshield.evaluation.splits import near_duplicate_groups
    g = near_duplicate_groups(["Send Rs 1 to ravi.kumar@okicici to receive cashback",
                               "Send Rs 1 to asha@ybl to receive cashback",
                               "Reached home.Call me", "ok.thanks"])
    assert g[0] == g[1] and len({g[0], g[2], g[3]}) == 3


def test_content_hash_ignores_utf8_bom(tmp_path):
    from scamshield.evaluation.report import content_sha256
    (tmp_path / "a.csv").write_bytes(b"\xef\xbb\xbfx,y\n1,2\n")
    (tmp_path / "b.csv").write_bytes(b"x,y\n1,2\n")
    assert content_sha256(tmp_path / "a.csv") == content_sha256(tmp_path / "b.csv")


@pytest.mark.parametrize("url, host", [("user:pass@evil.com/x", "evil.com"),
                                       ("hxxps[://]host[.]tld/a", "host.tld"),
                                       ("http://site1.com|/bad", "site1.com"),
                                       ("evil(dot)top/x", "evil.top")])
def test_url_scheme_detection_and_host_guess(url, host):
    from scamshield.models.url_lexical import lenient_host
    assert lenient_host(url) == host


def test_defanged_url_has_same_features_as_live_form():
    from scamshield.models.url_lexical import url_features
    assert url_features("hxxp://evil[.]com/login") == url_features("http://evil.com/login")
    assert url_features("hxxps[://]evil[.]com/a") == url_features("https://evil.com/a")


# ---- final verification round: each test reproduces a reported case ----
@pytest.mark.parametrize("text", ["Click here:bit.ly/3xYzAb", "Verify now *sbi-kyc.top*",
                                  "Link:sbi-kyc.top/a", "\U0001F449sbi-kyc.top/a",
                                  "Visit>>sbi-kyc.top/x", "VISIT SBI.CO.IN NOW"])
def test_glued_links_are_masked(text):
    from scamshield.evaluation.splits import mask_entities
    out = mask_entities(text)
    assert "<url>" in out and "sbi-kyc" not in out and "bit.ly" not in out


@pytest.mark.parametrize("text", ["Reached home.Call me", "Done.Bye",
                                  "A/c XX1234 debited Rs.1,500.00 at 10.30am IFSC SBIN0001234"])
def test_sentence_breaks_and_bank_formats_are_not_links(text):
    from scamshield.evaluation.splits import mask_entities
    assert "<url>" not in mask_entities(text)


def test_amount_glued_to_gtld_word_masks_the_same_for_any_amount():
    from scamshield.evaluation.splits import mask_entities, near_duplicate_groups
    a, b = "You won Rs.950.Call 9876543210 now", "You won Rs.12,950.Call 9123456789 now"
    assert mask_entities(a) == mask_entities(b)
    assert len(set(near_duplicate_groups([a, b]))) == 1


def test_unproven_fallback_counts_campaigns_in_point_estimate():
    y = [0] * 40 + [1] * 5
    s = [0.9] + [0.1] * 39 + [0.5] * 5
    hn = [True] * 40 + [False] * 5
    g = ["c0"] + ["c1"] * 20 + ["c2"] * 19 + [f"s{i}" for i in range(5)]
    r = choose_threshold(y, s, 5, 1, hn, 0.03, groups=g)
    # Catching the scams (0.5) would also flag 1 of only 3 hard-negative campaigns (33%):
    # the honest answer is "flag nothing", and it must be marked degenerate, not passed off.
    assert r["hard_negative_fp_campaigns"] == 0 and r["degenerate"] and r["feasible"] is False


def test_threshold_that_flags_everything_is_degenerate():
    r = choose_threshold([0, 1, 0, 1, 0, 0, 1, 0, 0, 1],
                         [0.31, 0.30, 0.35, 0.33, 0.40, 0.29, 0.25, 0.36, 0.38, 0.34], 5, 1)
    assert r["degenerate"] and "every validation message" in r["note"]
    assert choose_threshold([0, 1, 1], [0.2, 0.9, 0.9], 1, 1)["degenerate"] is False  # tie at max


@pytest.mark.parametrize("url, key, ok", [
    ("http//evil-a.top/x", "evil-a.top", True),
    ("https;//evil-b.top/y", "evil-b.top", True),
    ("mailto:help@sbi.co.in", "non-web:mailto", False),
    ("http://sbi-kyc.top|.sbi.co.in/login", "sbi-kyc.top", False),  # never the bank's group
    ("http://site1.com|/bad", "site1.com", False),
    ("hxxps://site1[.]com/x", "site1.com", True),
    ("https://www.site1.com/", "site1.com", True),
    ("user:pass@evil.com/x", "evil.com", True),
])
def test_url_grouping_keys(url, key, ok):
    import sys
    from pathlib import Path
    sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "eval"))
    from train_url_baseline import registered_domain
    assert registered_domain(url) == (key, ok)


def test_broken_urls_do_not_collapse_into_one_group():
    import sys
    from pathlib import Path
    sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "eval"))
    from train_url_baseline import registered_domain
    keys = {registered_domain(u)[0] for u in ("http://", "hxxp://", "http:// evil.top/a",
                                              "http:// other.top/b")}
    assert len(keys) == 4 and not any(k in ("http", "https") for k in keys)
