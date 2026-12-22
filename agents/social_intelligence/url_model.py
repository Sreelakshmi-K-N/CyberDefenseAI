"""Load persisted social phishing models without training or network activity."""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any

import joblib

from .url_features import FEATURE_CONTRACT_VERSION, URL_FEATURES, extract_url_features, normalise_url
from .model_integrity import validate_manifest


def _model_input_explanation(features: dict[str, float | int]) -> list[str]:
    """Describe high-risk lexical inputs without claiming causal attribution."""
    signals: list[str] = []
    if features["has_ip_address"]:
        signals.append("model input contains a raw IP-address host")
    if not features["https_flag"]:
        signals.append("model input uses unencrypted HTTP")
    if features["url_length"] >= 75:
        signals.append("model input has an unusually long URL")
    if features["url_entropy"] >= 4.0:
        signals.append("model input has high character entropy")
    if features["subdomain_count"] >= 2:
        signals.append("model input has deep subdomain nesting")
    if features["query_param_count"] >= 3:
        signals.append("model input has multiple query parameters")
    if features["has_hyphen_in_domain"]:
        signals.append("model input contains a hyphenated domain")
    if features["number_of_digits"] >= 5 or features["percentage_numeric_chars"] >= 15:
        signals.append("model input contains an elevated number of digits")
    if features["suspicious_file_extension"]:
        signals.append("model input points to a potentially executable or archive file")
    if not features["tld_popularity"]:
        signals.append("model input uses a less common top-level domain")
    return signals or ["no high-risk lexical feature crossed the explanation threshold"]


def _top_model_features(models: dict[str, Any], rf_weight: float, xgb_weight: float) -> list[str]:
    """Return global model-importance metadata, never a fabricated local SHAP value."""
    combined = [0.0] * len(URL_FEATURES)
    for name, weight in (("random_forest", rf_weight), ("xgboost", xgb_weight)):
        estimator = getattr(models[name], "estimator", None)
        importances = getattr(estimator, "feature_importances_", None)
        if importances is None or len(importances) != len(URL_FEATURES):
            return []
        for index, value in enumerate(importances):
            combined[index] += weight * float(value)
    ranked = sorted(zip(URL_FEATURES, combined), key=lambda item: item[1], reverse=True)[:5]
    return [name for name, _ in ranked]


class URLModelService:
    """Read a validated model bundle created by ``train_social_url_models.py``.

    Model loading is deliberately fail-closed. A missing, incompatible, or
    incomplete bundle returns an unavailable state; it never substitutes an
    invented prediction.
    """

    def __init__(self, model_dir: str | os.PathLike[str] | None = None):
        default = Path(__file__).resolve().parents[2] / "models" / "social_url"
        self.model_dir = Path(model_dir or os.environ.get("SOCIAL_URL_MODEL_DIR", default))
        self._metadata: dict[str, Any] | None = None
        self._models: dict[str, Any] | None = None
        self._integrity: dict[str, Any] | None = None
        self._load_error: str | None = None

    def _load(self) -> None:
        if self._models is not None or self._load_error is not None:
            return
        metadata_path = self.model_dir / "metadata.json"
        try:
            self._integrity = validate_manifest(
                self.model_dir,
                signing_key=os.environ.get("SOCIAL_MODEL_INTEGRITY_KEY"),
            )
            with metadata_path.open("r", encoding="utf-8") as handle:
                metadata = json.load(handle)
            if metadata.get("feature_contract") != FEATURE_CONTRACT_VERSION:
                raise ValueError("feature contract does not match the runtime extractor")
            if tuple(metadata.get("feature_names", [])) != URL_FEATURES:
                raise ValueError("feature names or order do not match the runtime contract")
            if not metadata.get("validated_hybrid_policy") or not metadata.get("evaluation", {}).get("test"):
                raise ValueError("bundle has no recorded held-out hybrid evaluation")
            self._models = {
                "random_forest": joblib.load(self.model_dir / "random_forest_calibrated.joblib"),
                "xgboost": joblib.load(self.model_dir / "xgboost_calibrated.joblib"),
            }
            self._metadata = metadata
        except (OSError, ValueError, TypeError, json.JSONDecodeError, EOFError) as error:
            self._load_error = f"Validated social URL model is unavailable: {type(error).__name__}: {error}"

    def status(self) -> dict[str, Any]:
        self._load()
        if self._models is None:
            return {
                "available": False,
                "mode": "rules_only",
                "reason": self._load_error or "Validated social URL model is not configured.",
                "feature_contract": FEATURE_CONTRACT_VERSION,
                "integrity": {"verified": False},
            }
        return {
            "available": True,
            "mode": "validated_hybrid",
            "feature_contract": FEATURE_CONTRACT_VERSION,
            "model_version": self._metadata.get("model_version"),
            "trained_at": self._metadata.get("trained_at"),
            "evaluation": self._metadata.get("evaluation", {}).get("test"),
            "policy": self._metadata.get("validated_hybrid_policy"),
            "monitoring": self._metadata.get("monitoring", {}),
            "integrity": self._integrity or {"verified": False},
        }

    def predict(self, value: Any, rule_risk: float = 0.0) -> dict[str, Any]:
        """Return calibrated probabilities and a recorded, validated hybrid policy."""
        url = normalise_url(value)
        if not url:
            return {"available": False, "reason": "No complete HTTP(S) URL was supplied."}
        self._load()
        if self._models is None:
            return {"available": False, "url": url, "reason": self._load_error or "Validated social URL model is not configured."}
        try:
            import pandas as pd

            features = extract_url_features(url)
            vector = pd.DataFrame([[features[feature] for feature in URL_FEATURES]], columns=list(URL_FEATURES))
            rf_probability = float(self._models["random_forest"].predict_proba(vector)[0][1])
            xgb_probability = float(self._models["xgboost"].predict_proba(vector)[0][1])
            policy = self._metadata["validated_hybrid_policy"]
            rule_weight = float(policy["rule_weight"])
            rf_weight = float(policy.get("random_forest_weight", 0.5))
            xgb_weight = float(policy.get("xgboost_weight", 1 - rf_weight))
            model_probability = rf_weight * rf_probability + xgb_weight * xgb_probability
            hybrid_probability = (1 - rule_weight) * model_probability + rule_weight * min(1.0, max(0.0, rule_risk / 100))
            threshold = float(policy["threshold"])
            return {
                "available": True,
                "url": url,
                "random_forest_probability": round(rf_probability, 6),
                "xgboost_probability": round(xgb_probability, 6),
                "hybrid_probability": round(hybrid_probability, 6),
                "threshold": threshold,
                "prediction": "phishing" if hybrid_probability >= threshold else "not_phishing",
                "model_version": self._metadata.get("model_version"),
                "feature_contract": FEATURE_CONTRACT_VERSION,
                "explanation": {
                    "kind": "lexical_model_inputs",
                    "signals": _model_input_explanation(features),
                    "global_top_features": _top_model_features(self._models, rf_weight, xgb_weight),
                    "note": "Signals describe model inputs and are not individual causal attributions.",
                },
                "evidence": {"features": features, "policy": policy},
            }
        except Exception as error:  # A corrupt model must not take down social review.
            return {"available": False, "url": url, "reason": f"URL model inference failed: {type(error).__name__}"}
