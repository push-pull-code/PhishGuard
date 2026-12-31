"""Tests against the trained artefact itself.

These guard the contract between `ml/train.py` and everything that loads
`model.pkl`. They skip cleanly when the model has not been trained yet, so a
fresh clone can still run the suite.
"""

from __future__ import annotations

import json
import os

import numpy as np
import pytest

from ml.feature_extractor import FEATURE_NAMES, extract_features
from ml import model_bundle as bundle

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
FEATURES_JSON = os.path.join(_ROOT, "ml", "features.json")
METRICS_JSON = os.path.join(_ROOT, "ml", "artifacts", "metrics.json")


class TestFeatureOrderContract:
    def test_features_json_matches_the_extractor(self):
        """The single most dangerous drift in this project.

        If `features.json` and the extractor disagree by even one position,
        every inference silently reads the wrong column and the model returns
        confident nonsense. No exception is raised.
        """
        if not os.path.isfile(FEATURES_JSON):
            pytest.skip("features.json not found - run `python ml/train.py`")
        with open(FEATURES_JSON, encoding="utf-8") as fh:
            stored = json.load(fh)
        assert stored["count"] == 135
        assert stored["features"] == FEATURE_NAMES


class TestModelArtifact:
    def test_modified_model_is_rejected_before_deserialization(self, tmp_path, monkeypatch):
        features = tmp_path / "features.json"
        with open(FEATURES_JSON, encoding="utf-8") as fh:
            features.write_text(fh.read(), encoding="utf-8")
        model_path = tmp_path / "model.pkl"
        model_path.write_bytes(b"original")
        bundle.write_model_manifest(model_path, features)
        model_path.write_bytes(b"modified")

        def unexpected_load(*args):
            pytest.fail("Unverified model bytes reached the deserializer")

        monkeypatch.setattr(bundle.joblib, "load", unexpected_load)
        with pytest.raises(bundle.ModelBundleError, match="does not match its manifest"):
            bundle.load_verified_model(model_path, features)

    def test_loads_from_a_clean_process(self, model_bundle):
        """Regression: `SubsampledClassifier` used to pickle as
        `__main__.SubsampledClassifier` because it was defined in `train.py`
        while that ran as a script, so nothing else could load the model."""
        model, _ = model_bundle
        assert model is not None
        members = dict(zip([n for n, _ in model.estimators], model.estimators_))
        svm = members["svm"]
        assert type(svm).__module__ == "ml.estimators"

    def test_is_the_ensemble_the_cv_describes(self, model_bundle):
        model, _ = model_bundle
        names = [n for n, _ in model.estimators]
        assert names == ["xgboost", "random_forest", "svm"]
        assert model.voting == "soft"

    def test_accepts_a_135_wide_vector(self, model_bundle):
        model, order = model_bundle
        features = extract_features("http://example.com/login")
        vector = np.array([[float(features[name]) for name in order]])
        assert vector.shape == (1, 135)
        proba = model.predict_proba(vector)
        assert proba.shape == (1, 2)
        assert 0.0 <= float(proba[0][1]) <= 1.0

    def test_rejects_a_wrong_width_vector(self, model_bundle):
        model, _ = model_bundle
        with pytest.raises(Exception):
            model.predict_proba(np.zeros((1, 50)))


class TestPredictiveSanity:
    """Behavioural checks, not accuracy checks.

    These assert the model has learned the direction of the signal, which is
    what would break first if the label mapping were inverted or the feature
    order shifted. Held-out accuracy is measured by `ml/train.py`, not here.
    """

    def _confidence(self, model, order, url) -> float:
        features = extract_features(url)
        return float(model.predict_proba(
            [[float(features[name]) for name in order]])[0][1])

    def test_obvious_phishing_outranks_obvious_legitimate_end_to_end(self, model_bundle):
        """Asserted on the full offline pipeline, not the model alone.

        The model by itself does *not* reliably rank
        `paypal.com.account-verify.secure-login.cf` above `google.com`: its
        phishing training data is from 2016 and contains almost no
        brand-as-subdomain campaigns on free TLDs. The typosquat detector and
        the suspicious-TLD penalty do catch it, which is the entire reason the
        product does not stop at the model. Testing the model in isolation here
        would assert something the system does not rely on.
        """
        import asyncio

        from services.scanner import perform_scan

        async def score(url):
            result = await perform_scan(url, model=model_bundle[0],
                                        feature_order=model_bundle[1])
            return result["final"]["score"]

        phishing = asyncio.run(score(
            "http://paypal.com.account-verify.secure-login.cf/webscr?cmd=_login&id=88213"))
        legitimate = asyncio.run(score("https://www.google.com/"))
        assert phishing > legitimate, f"phishing {phishing} vs legitimate {legitimate}"

    def test_ranks_a_set_of_urls_sensibly(self, model_bundle, phishing_urls,
                                          legitimate_urls):
        model, order = model_bundle
        phishing_mean = np.mean([self._confidence(model, order, u)
                                 for u in phishing_urls])
        legit_mean = np.mean([self._confidence(model, order, u)
                              for u in legitimate_urls])
        assert phishing_mean > legit_mean + 0.2, (
            f"phishing mean {phishing_mean:.3f} vs legitimate {legit_mean:.3f} - "
            f"the model is not separating the classes")

    def test_output_is_a_probability(self, model_bundle, phishing_urls):
        model, order = model_bundle
        for url in phishing_urls:
            assert 0.0 <= self._confidence(model, order, url) <= 1.0

    def test_deterministic(self, model_bundle):
        model, order = model_bundle
        url = "http://some-test-domain.tk/login"
        assert self._confidence(model, order, url) == self._confidence(model, order, url)


class TestRecordedMetrics:
    @pytest.fixture
    def metrics(self):
        if not os.path.isfile(METRICS_JSON):
            pytest.skip("metrics.json not found - run `python ml/train.py`")
        with open(METRICS_JSON, encoding="utf-8") as fh:
            return json.load(fh)

    def test_trained_on_at_least_400k_urls(self, metrics):
        assert metrics["dataset"]["total_urls"] >= 400_000

    def test_negative_ratio_is_as_configured(self, metrics):
        """Deliberately 4:1, not 1:1.

        Exact parity discarded ~400k real legitimate URLs -- precisely the
        examples that teach the model what an ordinary deep path on a real site
        looks like, which was the shape it kept misclassifying.
        """
        dataset = metrics["dataset"]
        ratio = dataset["legitimate"] / dataset["malicious"]
        assert 3.5 <= ratio <= 4.5, f"negative:positive ratio is {ratio:.2f}"

    def test_grouped_split_has_no_domain_overlap(self, metrics):
        grouped = metrics["splits"].get("grouped")
        if grouped is None:
            pytest.skip("grouped split not recorded")
        assert grouped["domains_in_both_halves"] == 0

    def test_grouped_split_is_the_pessimistic_one(self, metrics):
        """If grouping ever scores *higher* than a random split, the grouping
        key is broken and is not actually separating domains."""
        splits = metrics["splits"]
        if not {"grouped", "random"} <= set(splits):
            pytest.skip("both splits not recorded")
        assert splits["grouped"]["ensemble"]["f1"] <= splits["random"]["ensemble"]["f1"]

    def test_false_positive_rate_clears_the_bar_the_product_needs(self, metrics):
        """A phishing blocker that cries wolf gets uninstalled.

        The gate is **false-positive rate**, not precision, because precision
        depends on the base rate: the same model measured on a 1:1 test set and
        on this 4:1 one reports very different precision while making exactly
        the same errors. In a browser the true base rate is far below either,
        so precision measured here would not predict deployment anyway. FPR
        and ROC AUC do not move with the class mix, so they are what the
        threshold is held to.

        Asserted at the **operating threshold**, not at 0.5. 0.5 is a default,
        not a decision, and this model sits at a 5.2% false-positive rate there
        -- over the ceiling. The threshold is selected to meet this bar
        (`select_operating_threshold`), so checking 0.5 would be testing a
        configuration the project does not ship.
        """
        at_operating = metrics.get("ensemble_at_operating_threshold")
        if at_operating is None:
            pytest.skip("metrics.json predates operating-point selection - retrain")
        assert at_operating["false_positive_rate"] <= metrics["max_false_positive_rate"]
        # ROC AUC is threshold-independent, so either record answers for it.
        assert metrics["ensemble"]["roc_auc"] >= 0.95

    def test_the_operating_threshold_is_the_one_that_ships(self, metrics):
        """features.json is the serving contract; a threshold recorded only in
        metrics.json would leave the backend and the demo on the default."""
        at_operating = metrics.get("ensemble_at_operating_threshold")
        if at_operating is None:
            pytest.skip("metrics.json predates operating-point selection - retrain")
        if not os.path.isfile(FEATURES_JSON):
            pytest.skip("features.json not found")
        with open(FEATURES_JSON, encoding="utf-8") as fh:
            served = json.load(fh).get("operating_threshold")
        assert served == metrics["operating_threshold"] == at_operating["threshold"]

    def test_the_selected_threshold_beats_the_default_on_f1(self, metrics):
        """The selection rule is 'best F1 among the points that clear the FPR
        ceiling'. If the default 0.5 also cleared the ceiling and scored better,
        the selector would have returned it -- so this asserts the selector
        actually ran rather than silently falling back."""
        at_operating = metrics.get("ensemble_at_operating_threshold")
        if at_operating is None:
            pytest.skip("metrics.json predates operating-point selection - retrain")
        default = metrics["ensemble"]
        if default["false_positive_rate"] <= metrics["max_false_positive_rate"]:
            assert at_operating["f1"] >= default["f1"] - 1e-9
        else:
            assert at_operating["false_positive_rate"] < default["false_positive_rate"]

    def test_precision_is_recorded_and_reasonable(self, metrics):
        """Soft floor, at the shipped operating point.

        See the note above on why this is not the hard gate. Asserted at the
        operating threshold for the same reason the FPR gate is: 0.5 is a
        configuration this project does not ship.
        """
        at_operating = metrics.get("ensemble_at_operating_threshold",
                                   metrics["ensemble"])
        assert at_operating["precision"] >= 0.80

    def test_ensemble_is_not_worse_than_its_best_member(self, metrics):
        """Averaging a weak member in at full strength makes the ensemble worse
        than its strongest member. The 5:2:1 weights exist to prevent that
        -- at 3:2:1 this assertion failed."""
        best_member = max(m["f1"] for m in metrics["per_model"].values())
        assert metrics["ensemble"]["f1"] >= best_member - 0.005

    def test_feature_count_recorded_as_135(self, metrics):
        assert metrics["features"]["count"] == 135
        assert len(metrics["features"]["names"]) == 135


class TestOperatingThresholdSelection:
    """Unit tests for the selection rule itself.

    The artefact tests above check that what was recorded is self-consistent.
    These check the rule that produced it, including the branch that only fires
    when a model is bad enough that no threshold meets the requirement -- which
    is exactly the branch no ordinary training run will ever exercise.
    """

    @staticmethod
    def _sweep(rows):
        return [{"threshold": t, "f1": f1, "false_positive_rate": fpr,
                 "precision": 0.0, "recall": 0.0, "accuracy": 0.0}
                for t, f1, fpr in rows]

    def test_picks_best_f1_among_points_that_clear_the_ceiling(self):
        from ml.train import select_operating_threshold
        sweep = self._sweep([
            (0.30, 0.95, 0.30),   # best F1 overall, but far over the ceiling
            (0.50, 0.80, 0.06),   # still over
            (0.60, 0.79, 0.03),   # clears, best F1 among those that do
            (0.70, 0.70, 0.01),   # clears, worse F1
        ])
        assert select_operating_threshold(sweep, max_fpr=0.05) == 0.60

    def test_does_not_simply_maximise_f1(self):
        """The constraint comes first. A rule that optimised F1 alone would
        return 0.30 above and ship a 30% false-positive rate."""
        from ml.train import select_operating_threshold
        sweep = self._sweep([(0.30, 0.95, 0.30), (0.60, 0.79, 0.03)])
        assert select_operating_threshold(sweep, max_fpr=0.05) != 0.30

    def test_does_not_simply_minimise_fpr(self):
        """A rule that minimised FPR alone would drive the threshold to the top
        of the sweep and throw away almost all recall."""
        from ml.train import select_operating_threshold
        sweep = self._sweep([(0.60, 0.79, 0.03), (0.95, 0.20, 0.0001)])
        assert select_operating_threshold(sweep, max_fpr=0.05) == 0.60

    def test_uses_lowest_validation_fpr_when_nothing_clears(self):
        from ml.train import select_operating_threshold
        sweep = self._sweep([(0.50, 0.80, 0.40), (0.90, 0.30, 0.20)])
        assert select_operating_threshold(sweep, max_fpr=0.05) == 0.9

    def test_boundary_is_inclusive(self):
        """<= the ceiling, not <. A model sitting exactly on the requirement
        meets it."""
        from ml.train import select_operating_threshold
        sweep = self._sweep([(0.55, 0.90, 0.05), (0.80, 0.40, 0.01)])
        assert select_operating_threshold(sweep, max_fpr=0.05) == 0.55
