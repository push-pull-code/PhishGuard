"""Custom estimators used inside the ensemble.

This module exists for one reason: **picklability**. `joblib.dump` stores a
class by its import path, and a class defined in `train.py` while `train.py` is
running as a script is recorded as `__main__.SubsampledClassifier`. Loading that
pickle from anywhere else -- the FastAPI backend, the Streamlit demo, the test
suite -- looks for the class in *that* process's `__main__` and raises
`AttributeError`. Keeping the class in an importable module records it as
`ml.estimators.SubsampledClassifier`, which resolves the same way everywhere.
"""

from __future__ import annotations

import numpy as np
from sklearn.base import BaseEstimator, ClassifierMixin, clone
from sklearn.model_selection import train_test_split

RANDOM_STATE = 42


class SubsampledClassifier(ClassifierMixin, BaseEstimator):
    """Fit the wrapped estimator on a stratified subsample; predict on everything.

    Exists for the SVM member of the ensemble. The Nystroem feature map turns an
    n x 135 matrix into n x 300 dense float64 -- about 850MB at full training
    size, then tripled by three-fold probability calibration. Kernel
    approximation quality saturates well before 350k samples, so the SVM trains
    on 120k rows in ~25 seconds instead of exhausting memory. The tree members
    still see every row.

    `ClassifierMixin` must precede `BaseEstimator` in the bases: scikit-learn
    resolves estimator tags along the MRO, and with `BaseEstimator` first the
    classifier tag never gets set, so `VotingClassifier` rejects this with
    "should be a classifier".
    """

    def __init__(self, estimator=None, max_samples: int = 120_000,
                 random_state: int = RANDOM_STATE):
        self.estimator = estimator
        self.max_samples = max_samples
        self.random_state = random_state

    def fit(self, X, y):
        X, y = np.asarray(X), np.asarray(y)
        if len(X) > self.max_samples:
            idx, _ = train_test_split(
                np.arange(len(X)), train_size=self.max_samples,
                random_state=self.random_state, stratify=y)
        else:
            idx = np.arange(len(X))
        self.estimator_ = clone(self.estimator).fit(X[idx], y[idx])
        self.classes_ = self.estimator_.classes_
        self.n_fitted_ = len(idx)
        return self

    def predict(self, X):
        return self.estimator_.predict(X)

    def predict_proba(self, X):
        return self.estimator_.predict_proba(X)
