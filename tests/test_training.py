"""Contracts for evaluation splits and training-cache compatibility."""

import numpy as np

from ml.feature_extractor import FEATURE_NAMES
from ml.train import load_cached_matrix, run_split, split_evaluation_indices


def test_grouped_split_keeps_fit_validation_and_test_domains_disjoint():
    labels = np.tile([0, 1], 40)
    groups = np.repeat([f"site-{index}.test" for index in range(40)], 2)
    fit, validation, test = split_evaluation_indices(labels, groups, grouped=True)

    assert len(set(np.concatenate([fit, validation, test]))) == len(labels)
    assert not set(groups[fit]).intersection(groups[validation])
    assert not set(groups[fit]).intersection(groups[test])
    assert not set(groups[validation]).intersection(groups[test])


def test_operating_point_uses_validation_not_test_labels(monkeypatch):
    class FixedModel:
        estimators = ()
        estimators_ = ()

        def fit(self, features, labels):
            pass

        def predict_proba(self, features):
            scores = features[:, 0]
            return np.column_stack([1.0 - scores, scores])

    monkeypatch.setattr("ml.train.build_ensemble", lambda **kwargs: FixedModel())
    features = np.array([[0.1], [0.9], [0.34], [0.64], [0.55], [0.75]])
    labels = np.array([0, 1, 0, 1, 0, 1])
    groups = np.arange(len(labels))
    categories = np.array(["benign", "phishing"] * 3)

    def evaluate(labels):
        return run_split("grouped", "fixture", features, labels, groups, categories,
                         np.array([0, 1]), np.array([2, 3]), np.array([4, 5]))[0]

    original = evaluate(labels)
    labels[4:] = [1, 0]
    changed_test = evaluate(labels)
    assert original["operating_threshold"] == changed_test["operating_threshold"] == 0.35
    assert original["threshold_sweep_partition"] == "validation"
    assert original["ensemble_at_operating_threshold"] != changed_test["ensemble_at_operating_threshold"]


def test_cached_matrix_rejects_a_different_snapshot_and_object_arrays(tmp_path):
    path = tmp_path / "matrix.npz"
    columns = {"X": np.zeros((1, len(FEATURE_NAMES))), "y": np.array([1]),
               "groups": np.array(["example.test"]), "categories": np.array(["phishing"]),
               "sources": np.array(["fixture"]), "cache_key": "first"}
    np.savez(path, **columns)
    assert load_cached_matrix(path, "first") is not None
    assert load_cached_matrix(path, "different") is None

    columns["groups"] = columns["groups"].astype(object)
    np.savez(path, **columns)
    assert load_cached_matrix(path, "first") is None
