import math

import numpy as np

from scamshield.evaluation.metrics import (
    binary_report,
    expected_calibration_error,
    fpr_upper_bound_zero_errors,
    recall_at_fpr,
    wilson_interval,
)
from scamshield.evaluation.splits import assign_splits, mask_entities, near_duplicate_groups
from scamshield.fusion import Thresholds, fuse, noisy_or
from scamshield.schemas import Evidence

T = Thresholds(suspicious_min=0.35, high_min=0.7, weak_signal_max=0.15, min_text_chars=8,
               legit_discount_cap=0.5)


def ev(w, direction="scam", rule_id=None):
    return Evidence(signal="s", source="rule", excerpt="e", weight=w, direction=direction,
                    rule_id=rule_id)


def test_noisy_or():
    assert noisy_or([]) == 0
    assert math.isclose(noisy_or([0.5, 0.5]), 0.75)


def test_no_evidence_abstains_instead_of_saying_low():
    assert fuse([], {}, T, content_chars=50, has_url=False).risk_level == "insufficient_info"


def test_low_requires_legit_evidence():
    assert fuse([ev(0.3, "legit")], {}, T, 50, False).risk_level == "low"
    assert fuse([ev(0.1)], {}, T, 50, False).risk_level == "insufficient_info"


def test_levels_and_types():
    r = fuse([ev(0.75, rule_id="IF-001"), ev(0.2, rule_id="IF-004")],
             {"IF-001": "internship_fee", "IF-004": "internship_fee"}, T, 50, False)
    assert r.risk_level == "high"
    assert r.scam_types[0].type == "internship_fee"
    assert fuse([ev(0.4)], {}, T, 50, False).risk_level == "suspicious"


def test_too_short_abstains():
    assert fuse([ev(0.9)], {}, T, content_chars=3, has_url=False).risk_level == "insufficient_info"


def test_wilson_matches_phase1_numbers():
    lo, hi = wilson_interval(45, 50)
    assert (round(lo, 3), round(hi, 3)) == (0.786, 0.957)
    assert round(fpr_upper_bound_zero_errors(150), 4) == 0.0198


def test_ece_perfect_and_bad():
    assert expected_calibration_error([0, 1], [0.0, 1.0]) == 0
    assert expected_calibration_error([0, 0], [1.0, 1.0]) == 1


def test_recall_at_fpr_and_binary_report():
    y = [0, 0, 0, 1, 1]
    s = [0.1, 0.2, 0.9, 0.8, 0.95]
    assert recall_at_fpr(y, s, 0.0)["recall"] == 0.5
    rep = binary_report(y, [0, 0, 1, 1, 1], s)
    assert (rep["tp"], rep["fp"], rep["fn"], rep["tn"]) == (2, 1, 0, 2)


def test_masking_and_near_duplicates_group_template_copies():
    a = "Dear Ravi pay Rs 500 at http://x.top/1 to confirm internship"
    b = "Dear Ravi pay Rs 900 at http://y.top/2 to confirm internship"
    c = "Your order has been delivered. Thank you for shopping"
    assert mask_entities(a) == mask_entities(b)
    g = near_duplicate_groups([a, b, c])
    assert g[0] == g[1] != g[2]


def test_assign_splits_never_splits_a_group():
    labels = ["scam", "legit"] * 20
    groups = [i // 2 for i in range(40)]
    splits = assign_splits(labels, groups, seed=0)
    for gid in set(groups):
        assert len({splits[i] for i in range(40) if groups[i] == gid}) == 1
    assert set(np.unique(splits)) == {"train", "val", "test"}
