"""Leakage-aware splitting.

Random row splits leak: the same scam campaign (one template, different names or
numbers) lands in train AND test, inflating scores. We instead:
  1. mask entities (URLs, numbers, UPI IDs) so template copies look identical,
  2. group near-duplicates by character n-gram cosine similarity,
  3. split by group, stratified by label (StratifiedGroupKFold).
For URLs, pass the registered domain as the group instead.
"""

from __future__ import annotations

import re
from collections.abc import Sequence

import numpy as np
import tldextract
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.model_selection import StratifiedGroupKFold
from sklearn.neighbors import NearestNeighbors

from scamshield.normalise import clean, fold_homoglyphs

# Masking order matters (review round 2): handles (UPI IDs, emails) BEFORE links, or
# "ravi.kumar@okicici" is half-masked as a link and template copies stop grouping.
_SCHEME_OR_WWW = re.compile(r"(?i)\b(?:[a-z][a-z0-9+.-]{1,20}://|www\.)\S+")
_HANDLE = re.compile(r"(?i)\S+@\S+")
_NUMBER = re.compile(r"\d[\d,.\s-]*\d|\d")
_TOKEN = re.compile(r"\S+")
_DOT_FORMS = (("[.]", "."), ("(.)", "."), ("[dot]", "."), ("(dot)", "."),
              ("\u3002", "."), ("\uff61", "."), ("\uff0e", "."))
# A host ANYWHERE in a token, not glued to a preceding letter/digit/dot (so "here:bit.ly/x",
# "*sbi-kyc.top*" and an emoji right before a link are found). Review round 3.
_HOST_ANYWHERE = re.compile(r"(?i)(?<![a-z0-9_.-])([a-z0-9_-]+(?:\.[a-z0-9_-]+)+)")
_PSL = tldextract.TLDExtract(suffix_list_urls=())  # bundled public-suffix list, offline


def _is_link_host(host: str, has_path: bool) -> bool:
    """Decide whether a dotted name is a link. Rules (each from a review finding):
      * dotted IPv4 counts; other digit-only names (12.03, 1.5) do not;
      * needs a REAL public suffix ("sbi-kyc.top", "bit.ly"), so "report.pdf" is text;
      * a digit-only domain part is an amount glued to a word ("Rs.950.Call"), not a link;
      * "word.Capitalised" with no path is a missing space after a full stop
        ("home.Call", "Done.Bye"); links in messages are lowercase or ALL CAPS.
    """
    plain = host.replace(".", "")
    if plain.isdigit():
        return host.count(".") == 3
    ext = _PSL(host.lower())
    if not (ext.domain and ext.suffix) or ext.domain.isdigit():
        return False
    last = host.rsplit(".", 1)[-1]
    return has_path or not (last[:1].isupper() and last[1:].islower())


def _mask_links_in_token(token: str) -> str:
    t = token
    for src, dst in _DOT_FORMS:
        t = t.replace(src, dst)
    for m in _HOST_ANYWHERE.finditer(t):
        nxt = t[m.end():m.end() + 1]
        if _is_link_host(m.group(1), has_path=bool(nxt) and nxt in "/?#:\\"):
            return t[:m.start()] + " <url> "  # mask from the host to the end of the token
    return token


def mask_entities(text: str) -> str:
    # Normalise exactly as the model does first (review: zero-width / look-alike copies of
    # one campaign must fall into the same group, or they can cross train/test).
    text = fold_homoglyphs(clean(text))
    text = _SCHEME_OR_WWW.sub(" <url> ", text)
    text = _HANDLE.sub(" <handle> ", text)
    text = _TOKEN.sub(lambda m: _mask_links_in_token(m.group()), text)
    text = _NUMBER.sub(" <num> ", text)
    return re.sub(r"\s+", " ", text).strip().lower()


def _vectorise(texts: Sequence[str]):
    vec = TfidfVectorizer(analyzer="char_wb", ngram_range=(3, 5), min_df=1)
    return vec, vec.fit_transform([mask_entities(t) for t in texts])


def near_duplicate_groups(texts: Sequence[str], threshold: float = 0.8) -> np.ndarray:
    """Group id per text; texts with cosine similarity >= threshold share a group (union-find)."""
    n = len(texts)
    if n == 0:
        return np.array([], dtype=int)
    _, X = _vectorise(texts)
    nn = NearestNeighbors(radius=1.0 - threshold, metric="cosine", algorithm="brute").fit(X)
    _, neighbours = nn.radius_neighbors(X)
    parent = list(range(n))

    def find(i: int) -> int:
        while parent[i] != i:
            parent[i] = parent[parent[i]]
            i = parent[i]
        return i

    for i, nbrs in enumerate(neighbours):
        for j in nbrs:
            ri, rj = find(i), find(int(j))
            if ri != rj:
                parent[rj] = ri
    roots = [find(i) for i in range(n)]
    _, ids = np.unique(roots, return_inverse=True)
    return ids


def assign_splits(labels: Sequence[str], groups: Sequence[int], seed: int = 42,
                  n_folds: int = 5) -> np.ndarray:
    """Folds 0-2 -> train, 3 -> val, 4 -> test (about 60/20/20), no group crosses splits."""
    folds = np.empty(len(labels), dtype=int)
    sgkf = StratifiedGroupKFold(n_splits=n_folds, shuffle=True, random_state=seed)
    for k, (_, test_idx) in enumerate(sgkf.split(np.zeros(len(labels)), labels, groups)):
        folds[test_idx] = k
    names = np.array(["train", "train", "train", "val", "test"])
    return names[folds]


def leakage_report(train_texts: Sequence[str], test_texts: Sequence[str],
                   threshold: float = 0.8) -> dict:
    """Nearest-train similarity for each test item. A pile-up near 1.0 means leakage."""
    if not train_texts or not test_texts:
        return {"n_test": len(test_texts), "note": "empty split"}
    vec = TfidfVectorizer(analyzer="char_wb", ngram_range=(3, 5))
    Xtr = vec.fit_transform([mask_entities(t) for t in train_texts])
    Xte = vec.transform([mask_entities(t) for t in test_texts])
    sims = (Xte @ Xtr.T).max(axis=1).toarray().ravel()
    return {
        "n_test": len(sims),
        "max_sim_quantiles": {q: float(np.quantile(sims, q)) for q in (0.5, 0.9, 0.99)},
        "share_at_or_above_threshold": float((sims >= threshold).mean()),
        "threshold": threshold,
    }
