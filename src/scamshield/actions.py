"""Recommended actions: looked up from config by risk level and scam type.

Actions are fixed, reviewed text (config/actions.yaml), never generated, so they
cannot invent reporting channels or advice.
"""

from __future__ import annotations

from functools import lru_cache

from scamshield.config import load_yaml
from scamshield.schemas import RiskLevel, ScamTypeScore


@lru_cache(maxsize=1)
def _load() -> tuple[dict, dict]:
    return load_yaml("config/actions.yaml"), load_yaml("config/reporting_channels.yaml")


def reporting_channels() -> dict:
    return _load()[1]


def recommend(level: RiskLevel, scam_types: list[ScamTypeScore], *,
              payment_qr: bool = False) -> list[str]:
    actions_cfg, channels_cfg = _load()
    out: list[str] = list(actions_cfg["by_level"][level])
    # A screenshot with a UPI payment QR code gets the QR advice at every level, including
    # "could not decide": it is true whatever the verdict.
    if payment_qr:
        out.extend(actions_cfg["if_payment_qr"])
    # Type-specific advice is shown whenever a scam type was matched, even at low or
    # insufficient_info (review finding: a scam with one official link lost its advice).
    for st in scam_types:
        out.extend(actions_cfg["by_scam_type"].get(st.type, []))
    # Reporting channels for scam verdicts, and for "mixed signs" (low but a scam type matched).
    if level in ("high", "suspicious") or (level == "low" and scam_types):
        for key in actions_cfg["always_if_scam"]:
            out.append(channels_cfg["channels"][key]["en"])
    # De-duplicate while keeping order.
    return list(dict.fromkeys(out))
