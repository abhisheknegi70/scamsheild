"""Baseline (2): TF-IDF + linear model for scam vs legit, plus a scam-type classifier.

Leakage rules built in:
  * the vectoriser is inside the sklearn Pipeline, so it is fitted on TRAIN folds only;
  * calibration uses group-aware cross-validation on TRAIN (groups = near-duplicate
    campaigns from evaluation.splits), never the validation or test split;
  * `masked=True` trains on entity-masked text (URLs, numbers, handles replaced) so the
    report can show how much the model relies on specific links/numbers (templates).
"""

from __future__ import annotations

from collections.abc import Sequence
from typing import Literal

import numpy as np
from sklearn.calibration import CalibratedClassifierCV
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.model_selection import StratifiedGroupKFold
from sklearn.pipeline import FeatureUnion, Pipeline, make_pipeline
from sklearn.preprocessing import FunctionTransformer
from sklearn.svm import LinearSVC

from scamshield.evaluation.splits import mask_entities
from scamshield.normalise import clean, fold_homoglyphs

Kind = Literal["logreg", "linsvm"]
Features = Literal["word+char", "word", "char"]


def _prepare(texts, masked: bool) -> list[str]:
    out = [fold_homoglyphs(clean(t)) for t in texts]
    return [mask_entities(t) for t in out] if masked else [t.lower() for t in out]


def build_vectoriser(features: Features = "word+char") -> FeatureUnion:
    parts = []
    if features in ("word+char", "word"):
        parts.append(("word", TfidfVectorizer(analyzer="word", ngram_range=(1, 2), min_df=1,
                                               sublinear_tf=True, token_pattern=r"(?u)\b\w+\b")))
    if features in ("word+char", "char"):
        parts.append(("char", TfidfVectorizer(analyzer="char_wb", ngram_range=(3, 5), min_df=1,
                                               sublinear_tf=True)))
    return FeatureUnion(parts)


def build_model(kind: Kind = "logreg", features: Features = "word+char", masked: bool = False,
                seed: int = 42) -> Pipeline:
    clf = (LogisticRegression(alpha=0.25, class_weight="balanced", max_iter=5000, random_state=seed)
           if kind == "logreg" else
           LinearSVC(C=0.5, class_weight="balanced", random_state=seed))
    return make_pipeline(FunctionTransformer(_prepare, kw_args={"masked": masked}),
                         build_vectoriser(features), clf)


class InsufficientCampaignsError(ValueError):
    """Too few independent campaigns (groups) to calibrate without leakage."""


def _group_folds(y: np.ndarray, groups: np.ndarray, seed: int, max_folds: int = 5):
    """Group-aware CV folds for calibration; fewer folds if a class has few groups.

    Raises a clear error (instead of a solver crash) when a class has fewer than 2
    campaigns, or when a fold's training part would contain only one class.
    Review finding correctness-4.
    """
    for c in np.unique(y):
        n = len(set(groups[y == c]))
        if n < 2:
            name = "scam" if c == 1 else "legit"
            raise InsufficientCampaignsError(
                f"class '{name}' has only {n} independent campaign(s) in train; group-aware "
                "calibration needs at least 2. Add more varied examples of this class.")
    n_groups_min = min(len(set(groups[y == c])) for c in np.unique(y))
    k = max(2, min(max_folds, n_groups_min))
    folds = list(StratifiedGroupKFold(n_splits=k, shuffle=True, random_state=seed)
                 .split(np.zeros(len(y)), y, groups))
    for train_idx, _ in folds:
        if len(np.unique(y[train_idx])) < 2:
            raise InsufficientCampaignsError(
                "a calibration fold has only one class; add more campaigns per class.")
    return folds


def fit_calibrated(texts: Sequence[str], y: Sequence[int], groups: Sequence[int],
                   kind: Kind = "logreg", features: Features = "word+char",
                   masked: bool = False, seed: int = 42) -> CalibratedClassifierCV:
    y = np.asarray(y, dtype=int)
    groups = np.asarray(groups)
    if len(np.unique(y)) < 2:
        raise ValueError("training data needs both classes")
    model = CalibratedClassifierCV(build_model(kind, features, masked, seed), method="sigmoid",
                                   cv=_group_folds(y, groups, seed))
    return model.fit(list(texts), y)


def scam_probability(model, texts: Sequence[str]) -> np.ndarray:
    return model.predict_proba(list(texts))[:, 1]


def fit_type_classifier(texts: Sequence[str], types: Sequence[str], seed: int = 42) -> Pipeline:
    """Which scam class? Trained on true-scam rows only (multinomial logistic regression)."""
    model = make_pipeline(FunctionTransformer(_prepare, kw_args={"masked": False}),
                          build_vectoriser("word+char"),
                          LogisticRegression(alpha=0.25, class_weight="balanced", max_iter=5000,
                                             random_state=seed))
    return model.fit(list(texts), list(types))
