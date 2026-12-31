"""Load locally trained models and the verified historical PhishGuard model."""

from __future__ import annotations

import hashlib
import json
from importlib.metadata import PackageNotFoundError, version
from pathlib import Path
from typing import Any

import joblib

from ml.feature_extractor import FEATURE_NAMES

_ML_DIR = Path(__file__).resolve().parent
MODEL_PATH = _ML_DIR / "model.pkl"
FEATURES_PATH = _ML_DIR / "features.json"
_REFERENCE_MANIFEST = _ML_DIR / "reference-model.json"
_MODEL_PACKAGES = ("scikit-learn", "xgboost", "numpy", "scipy", "joblib")


class ModelBundleError(ValueError):
    """The model and its verified feature contract are unavailable."""


def _contract_digest(contract: dict) -> str:
    encoded = json.dumps(contract, sort_keys=True, separators=(",", ":"), allow_nan=False)
    return hashlib.sha256(encoded.encode()).hexdigest()


def write_model_manifest(model_path: Path, features_path: Path) -> None:
    contract = json.loads(features_path.read_text(encoding="utf-8"))
    with model_path.open("rb") as handle:
        model_digest = hashlib.file_digest(handle, "sha256").hexdigest()
    manifest = {
        "schema": 1,
        "model_sha256": model_digest,
        "feature_contract_sha256": _contract_digest(contract),
        "runtime": {name: version(name) for name in _MODEL_PACKAGES},
    }
    model_path.with_suffix(".manifest.json").write_text(
        json.dumps(manifest, indent=2) + "\n", encoding="utf-8")


def load_verified_model(model_path: Path = MODEL_PATH,
                        features_path: Path = FEATURES_PATH) -> tuple[Any, list[str], float]:
    if not model_path.is_file():
        raise ModelBundleError("No local model is installed.")
    manifest_path = model_path.with_suffix(".manifest.json")
    if model_path == MODEL_PATH and not manifest_path.exists():
        manifest_path = _REFERENCE_MANIFEST

    try:
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        contract = json.loads(features_path.read_text(encoding="utf-8"))
        if manifest["schema"] != 1 or manifest["feature_contract_sha256"] != _contract_digest(contract):
            raise ModelBundleError("The feature contract does not match the model manifest.")
        order = contract["features"]
        threshold = contract["operating_threshold"]
        if order != FEATURE_NAMES or contract["count"] != len(FEATURE_NAMES):
            raise ModelBundleError("The model feature order differs from the extractor.")
        if type(threshold) not in (int, float) or not 0 < threshold <= 1:
            raise ModelBundleError("The model decision threshold is invalid.")
        for name in _MODEL_PACKAGES:
            if version(name) != manifest["runtime"][name]:
                raise ModelBundleError(f"The installed {name} version differs from the model bundle.")
        with model_path.open("rb") as handle:
            if hashlib.file_digest(handle, "sha256").hexdigest() != manifest["model_sha256"]:
                raise ModelBundleError("The model file does not match its manifest.")
            handle.seek(0)
            # A matching digest binds these bytes to a trusted manifest. Local
            # manifests must come from training run by the operator.
            model = joblib.load(handle)
        if (getattr(model, "n_features_in_", None) != len(order)
                or list(getattr(model, "classes_", ())) != [0, 1]
                or not callable(getattr(model, "predict_proba", None))):
            raise ModelBundleError("The fitted model does not match the inference contract.")
        return model, order, float(threshold)
    except ModelBundleError:
        raise
    except (OSError, KeyError, TypeError, ValueError, PackageNotFoundError):
        raise ModelBundleError("The local model or its manifest could not be read.") from None
    except Exception:
        raise ModelBundleError("The verified model could not be loaded.") from None
