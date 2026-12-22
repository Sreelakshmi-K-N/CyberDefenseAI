"""Train and independently evaluate the social phishing URL model bundle.

This script is intentionally explicit: it never runs during web-app startup.
It uses group-based URL-host splits so near-duplicate domains do not silently
appear in both fitting and held-out evaluation data.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlparse
from uuid import uuid4

PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

import joblib
import numpy as np
import pandas as pd
from sklearn.calibration import CalibratedClassifierCV
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import average_precision_score, confusion_matrix, precision_recall_fscore_support, roc_auc_score
from sklearn.model_selection import GroupShuffleSplit

from agents.social_intelligence.url_features import FEATURE_CONTRACT_VERSION, URL_FEATURES
from agents.social_intelligence.model_integrity import write_manifest
from agents.social_intelligence.url_rules import url_rule_evidence


def _domain_group(url: object) -> str:
    host = (urlparse(str(url)).hostname or "").lower().strip(".")
    labels = [part for part in host.split(".") if part]
    return ".".join(labels[-2:]) if len(labels) >= 2 else host or "missing-host"


def _metrics(labels: np.ndarray, probabilities: np.ndarray, threshold: float) -> dict[str, float | int]:
    predicted = (probabilities >= threshold).astype(int)
    precision, recall, f1, _ = precision_recall_fscore_support(labels, predicted, average="binary", zero_division=0)
    tn, fp, fn, tp = confusion_matrix(labels, predicted, labels=[0, 1]).ravel()
    return {
        "threshold": round(float(threshold), 4),
        "precision": round(float(precision), 6),
        "recall": round(float(recall), 6),
        "f1": round(float(f1), 6),
        "pr_auc": round(float(average_precision_score(labels, probabilities)), 6),
        "roc_auc": round(float(roc_auc_score(labels, probabilities)), 6),
        "true_negative": int(tn), "false_positive": int(fp), "false_negative": int(fn), "true_positive": int(tp),
        "sample_count": int(len(labels)),
    }


def _split(frame: pd.DataFrame) -> tuple[pd.DataFrame, pd.DataFrame, pd.DataFrame]:
    groups = frame["URL"].map(_domain_group)
    if groups.nunique() < 10:
        raise ValueError("At least ten distinct URL-domain groups are required for leakage-resistant evaluation.")
    first = GroupShuffleSplit(n_splits=1, test_size=0.20, random_state=20261010)
    train_validation_indices, test_indices = next(first.split(frame, frame["ClassLabel"], groups))
    train_validation = frame.iloc[train_validation_indices].copy()
    test = frame.iloc[test_indices].copy()
    second_groups = train_validation["URL"].map(_domain_group)
    second = GroupShuffleSplit(n_splits=1, test_size=0.25, random_state=20261011)
    train_indices, validation_indices = next(second.split(train_validation, train_validation["ClassLabel"], second_groups))
    return train_validation.iloc[train_indices].copy(), train_validation.iloc[validation_indices].copy(), test


def _fit_calibrated(model, x_train, y_train, x_validation, y_validation):
    model.fit(x_train, y_train)
    # Calibration is fit only on the validation partition. The final test set
    # remains untouched until all model and hybrid decisions are fixed.
    calibrated = CalibratedClassifierCV(estimator=model, method="sigmoid", cv="prefit")
    calibrated.fit(x_validation, y_validation)
    return calibrated


def _best_hybrid(validation: pd.DataFrame, rf_probabilities: np.ndarray, xgb_probabilities: np.ndarray, minimum_precision: float) -> dict[str, float]:
    labels = validation["ClassLabel"].to_numpy(dtype=int)
    rule_probability = np.array([url_rule_evidence(url)[0] / 100 for url in validation["URL"]], dtype=float)
    candidates = []
    # A hybrid policy must include both independently visible rules and both
    # ML models. Validation selects their blend; model-only candidates are
    # deliberately excluded.
    for random_forest_weight in (0.1, 0.25, 0.5, 0.75, 0.9):
        model_probability = random_forest_weight * rf_probabilities + (1 - random_forest_weight) * xgb_probabilities
        for rule_weight in (0.1, 0.2, 0.3, 0.4):
            probability = (1 - rule_weight) * model_probability + rule_weight * rule_probability
            for threshold in np.arange(0.25, 0.751, 0.025):
                predicted = (probability >= threshold).astype(int)
                tn, fp, fn, tp = confusion_matrix(labels, predicted, labels=[0, 1]).ravel()
                precision = tp / (tp + fp) if tp + fp else 0
                recall = tp / (tp + fn) if tp + fn else 0
                f1 = (2 * precision * recall / (precision + recall)) if precision + recall else 0
                candidates.append((precision, f1, recall, -fp, random_forest_weight, rule_weight, float(threshold)))
    eligible = [candidate for candidate in candidates if candidate[0] >= minimum_precision]
    if not eligible:
        raise ValueError(f"No hybrid policy met the required validation precision of {minimum_precision:.3f}.")
    # A deployment first selects the acceptable false-positive policy, then
    # maximises F1.  Ties favour recall and then fewer false positives.
    _, _, _, _, random_forest_weight, rule_weight, threshold = max(eligible, key=lambda item: (item[1], item[2], item[3]))
    return {
        "random_forest_weight": round(random_forest_weight, 4),
        "xgboost_weight": round(1 - random_forest_weight, 4),
        "rule_weight": round(rule_weight, 4), "threshold": round(threshold, 4),
        "selection_partition": "validation", "selection_metric": "precision_constrained_f1",
        "minimum_precision": round(minimum_precision, 4),
    }


def _atomic_dump(value, destination: Path) -> None:
    temporary = destination.with_name(destination.name + "." + uuid4().hex + ".tmp")
    joblib.dump(value, temporary)
    os.replace(temporary, destination)


def _feature_baseline(frame: pd.DataFrame) -> dict[str, dict[str, float]]:
    """Store train-only feature statistics for privacy-preserving drift checks."""
    return {
        feature: {
            "mean": round(float(frame[feature].mean()), 8),
            "stddev": round(float(frame[feature].std(ddof=0)), 8),
            "p05": round(float(frame[feature].quantile(0.05)), 8),
            "p95": round(float(frame[feature].quantile(0.95)), 8),
        }
        for feature in URL_FEATURES
    }


def train(dataset: Path, output: Path, force: bool = False, minimum_precision: float = 0.98, signing_key: str | None = None) -> dict:
    try:
        from xgboost import XGBClassifier
    except ImportError as error:
        raise RuntimeError("XGBoost is required. Install the pinned project dependencies before training.") from error
    frame = pd.read_csv(dataset)
    required = {"URL", "ClassLabel", *URL_FEATURES}
    missing = required.difference(frame.columns)
    if missing:
        raise ValueError("Dataset is missing required columns: " + ", ".join(sorted(missing)))
    frame = frame.loc[:, ["URL", *URL_FEATURES, "ClassLabel"]].copy()
    frame["ClassLabel"] = pd.to_numeric(frame["ClassLabel"], errors="coerce")
    for feature in URL_FEATURES:
        frame[feature] = pd.to_numeric(frame[feature], errors="coerce")
    before = len(frame)
    frame = frame.dropna(subset=["URL", "ClassLabel", *URL_FEATURES]).copy()
    frame = frame[frame["ClassLabel"].isin((0, 1))].copy()
    frame["ClassLabel"] = frame["ClassLabel"].astype(int)
    if frame["ClassLabel"].nunique() != 2:
        raise ValueError("ClassLabel must contain both 0 and 1 after data cleaning.")
    train_frame, validation_frame, test_frame = _split(frame)
    x_train, y_train = train_frame[list(URL_FEATURES)], train_frame["ClassLabel"]
    x_validation, y_validation = validation_frame[list(URL_FEATURES)], validation_frame["ClassLabel"]
    x_test, y_test = test_frame[list(URL_FEATURES)], test_frame["ClassLabel"].to_numpy(dtype=int)

    random_forest = _fit_calibrated(
        RandomForestClassifier(n_estimators=350, min_samples_leaf=2, class_weight="balanced_subsample", random_state=20261010, n_jobs=-1),
        x_train, y_train, x_validation, y_validation,
    )
    xgboost = _fit_calibrated(
        XGBClassifier(n_estimators=350, max_depth=6, learning_rate=0.05, subsample=0.85, colsample_bytree=0.9, eval_metric="logloss", random_state=20261010, n_jobs=-1, tree_method="hist"),
        x_train, y_train, x_validation, y_validation,
    )
    validation_rf = random_forest.predict_proba(x_validation)[:, 1]
    validation_xgb = xgboost.predict_proba(x_validation)[:, 1]
    policy = _best_hybrid(validation_frame, validation_rf, validation_xgb, minimum_precision)
    test_rf = random_forest.predict_proba(x_test)[:, 1]
    test_xgb = xgboost.predict_proba(x_test)[:, 1]
    test_rule = np.array([url_rule_evidence(url)[0] / 100 for url in test_frame["URL"]], dtype=float)
    validation_model = policy["random_forest_weight"] * validation_rf + policy["xgboost_weight"] * validation_xgb
    test_model = policy["random_forest_weight"] * test_rf + policy["xgboost_weight"] * test_xgb
    test_hybrid = (1 - policy["rule_weight"]) * test_model + policy["rule_weight"] * test_rule
    evaluation = {
        "validation": {
            "random_forest": _metrics(y_validation.to_numpy(dtype=int), validation_rf, 0.5),
            "xgboost": _metrics(y_validation.to_numpy(dtype=int), validation_xgb, 0.5),
            "hybrid": _metrics(y_validation.to_numpy(dtype=int), (1 - policy["rule_weight"]) * validation_model + policy["rule_weight"] * np.array([url_rule_evidence(url)[0] / 100 for url in validation_frame["URL"]]), policy["threshold"]),
        },
        "test": {
            "random_forest": _metrics(y_test, test_rf, 0.5),
            "xgboost": _metrics(y_test, test_xgb, 0.5),
            "hybrid": _metrics(y_test, test_hybrid, policy["threshold"]),
        },
    }
    metadata = {
        "model_version": "social-url-hybrid-v1",
        "trained_at": datetime.now(timezone.utc).isoformat(),
        "dataset": {"path": str(dataset), "rows_read": before, "rows_used": len(frame), "rows_excluded": before - len(frame), "label_column": "ClassLabel"},
        "feature_contract": FEATURE_CONTRACT_VERSION,
        "feature_names": list(URL_FEATURES),
        "split": {"method": "GroupShuffleSplit by registrable-domain approximation", "train_rows": len(train_frame), "validation_rows": len(validation_frame), "test_rows": len(test_frame)},
        "validated_hybrid_policy": policy,
        "evaluation": evaluation,
        "monitoring": {
            "feature_baseline": _feature_baseline(train_frame),
            "warning_standard_deviations": 2.0,
            "note": "Baseline is calculated only from the training partition; runtime telemetry stores numeric URL features, not submitted post text.",
        },
        "limitations": [
            "Metrics apply only to this supplied labelled dataset and held-out domain groups.",
            "The model is a URL classifier, not an account-identity, job-offer, or platform-content classifier.",
            "Runtime feature extraction uses the documented social-url-lexical-v1 contract; monitor for data drift.",
        ],
    }
    if output.exists() and any(output.iterdir()) and not force:
        raise FileExistsError(f"Refusing to overwrite existing model bundle: {output}. Re-run with --force after review.")
    staging = output.with_name(output.name + "." + uuid4().hex + ".staging")
    staging.mkdir(parents=True, exist_ok=False)
    try:
        _atomic_dump(random_forest, staging / "random_forest_calibrated.joblib")
        _atomic_dump(xgboost, staging / "xgboost_calibrated.joblib")
        with (staging / "metadata.json").open("w", encoding="utf-8") as handle:
            json.dump(metadata, handle, indent=2)
        write_manifest(staging, signing_key=signing_key)
        # Keep the stable directory in place. OneDrive and a running local
        # server may hold it open on Windows, so deleting/replacing the
        # directory can leave a half-written bundle. Replace model files first
        # and metadata last; metadata is the loader's validity gate.
        output.mkdir(parents=True, exist_ok=True)
        for name in ("random_forest_calibrated.joblib", "xgboost_calibrated.joblib", "integrity.json"):
            os.replace(staging / name, output / name)
        os.replace(staging / "metadata.json", output / "metadata.json")
        staging.rmdir()
    except Exception:
        for item in staging.glob("*"):
            try:
                item.unlink()
            except OSError:
                pass
        try:
            staging.rmdir()
        except OSError:
            pass
        raise
    return metadata


def main() -> None:
    parser = argparse.ArgumentParser(description="Train validated social phishing URL models.")
    parser.add_argument("--dataset", type=Path, default=PROJECT_ROOT / "dataset" / "url_features_extracted1.csv")
    parser.add_argument("--output", type=Path, default=PROJECT_ROOT / "models" / "social_url")
    parser.add_argument("--force", action="store_true", help="replace an existing reviewed model bundle")
    parser.add_argument("--minimum-precision", type=float, default=0.98, help="minimum validation precision required while selecting the hybrid threshold")
    parser.add_argument("--integrity-key-env", default="SOCIAL_MODEL_INTEGRITY_KEY", help="environment variable containing the optional HMAC signing key")
    arguments = parser.parse_args()
    if not 0 < arguments.minimum_precision <= 1:
        parser.error("--minimum-precision must be greater than 0 and at most 1")
    signing_key = os.environ.get(arguments.integrity_key_env)
    if signing_key and len(signing_key) < 32:
        parser.error(f"{arguments.integrity_key_env} must be at least 32 characters when configured")
    metadata = train(arguments.dataset, arguments.output, arguments.force, arguments.minimum_precision, signing_key)
    print(json.dumps({"output": str(arguments.output), "evaluation": metadata["evaluation"], "policy": metadata["validated_hybrid_policy"]}, indent=2))


if __name__ == "__main__":
    main()
