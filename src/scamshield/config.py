"""Loads YAML configuration and rules from the repository (or SCAMSHIELD_ROOT)."""

from __future__ import annotations

import hashlib
import os
from functools import lru_cache
from pathlib import Path
from typing import Any

import yaml


def repo_root() -> Path:
    env = os.environ.get("SCAMSHIELD_ROOT")
    if env:
        return Path(env)
    return Path(__file__).resolve().parents[2]


def load_yaml(relative: str) -> Any:
    path = repo_root() / relative
    with path.open(encoding="utf-8") as fh:
        return yaml.safe_load(fh)


# Settings that never change a verdict (API protection). Left out so that tuning rate
# limits does not make results look like they came from a different configuration.
_OPERATIONAL = {"api.yaml"}


@lru_cache(maxsize=1)
def config_fingerprint() -> str:
    """SHA-256 over config and rule files, so every result can be traced to them."""
    h = hashlib.sha256()
    root = repo_root()
    for folder in ("config", "rules"):
        for p in sorted((root / folder).glob("*.yaml")):
            if p.name in _OPERATIONAL:
                continue
            h.update(p.name.encode())
            # Normalise line endings: the same content must fingerprint the same on
            # Windows (CRLF) and Linux (LF). Review finding repro_security-2.
            h.update(p.read_bytes().replace(b"\r\n", b"\n"))
    return h.hexdigest()[:12]
