"""Train and evaluate the production full-flow UNSW-NB15 binary detector.

Model choice is made on a stratified validation split drawn only from the
official training file.  The official testing file remains untouched until
the selected architecture has been refitted on the whole training file.
"""

from __future__ import annotations

import json
import math
from pathlib import Path

import joblib
import pandas as pd
from sklearn.base import clone
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import accuracy_score, confusion_matrix, f1_score, precision_score, recall_score, roc_curve
from sklearn.model_selection import train_test_split
from sklearn.pipeline import Pipeline
from xgboost import XGBClassifier

from models.full_flow_pipeline import RAW_FLOW_FEATURES, UNSWFlowPreprocessor


ROOT = Path(__file__).resolve().parents[1]
TRAIN_FILE = ROOT / "dataset" / "UNSW_NB15_training-set.csv"
TEST_FILE = ROOT / "dataset" / "UNSW_NB15_testing-set.csv"
SAVED_DIR = ROOT / "models" / "saved"
MODEL_FILE = SAVED_DIR / "full_flow_binary_detector.joblib"
METADATA_FILE = SAVED_DIR / "full_flow_binary_detector_metadata.json"
RANDOM_STATE = 42


def metrics_for(y_true, prediction) -> dict[str, float | list[list[int]]]:
    """Return binary metrics without selecting a post-hoc decision threshold."""
    tn, fp, fn, tp = confusion_matrix(y_true, prediction, labels=[0, 1]).ravel()
    return {
        "accuracy": round(float(accuracy_score(y_true, prediction)), 6),
        "precision": round(float(precision_score(y_true, prediction, zero_division=0)), 6),
        "recall": round(float(recall_score(y_true, prediction, zero_division=0)), 6),
        "f1_score": round(float(f1_score(y_true, prediction, zero_division=0)), 6),
        "false_positive_rate": round(float(fp / (fp + tn)) if (fp + tn) else 0.0, 6),
        "confusion_matrix": [[int(tn), int(fp)], [int(fn), int(tp)]],
    }


def json_safe(value):
    """Convert estimator metadata to strict JSON-compatible primitives."""
    if isinstance(value, dict):
        return {str(key): json_safe(item) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [json_safe(item) for item in value]
    if hasattr(value, "item"):
        return json_safe(value.item())
    if isinstance(value, float):
        return value if math.isfinite(value) else None
    return value


def make_pipeline(estimator) -> Pipeline:
    return Pipeline([
        ("preprocessor", UNSWFlowPreprocessor()),
        ("classifier", estimator),
    ])


def candidate_estimators() -> dict[str, object]:
    """Fixed, documented candidates; no test-set tuning occurs here."""
    return {
        "random_forest": RandomForestClassifier(
            n_estimators=200,
            class_weight="balanced_subsample",
            random_state=RANDOM_STATE,
            n_jobs=-1,
        ),
        "xgboost": XGBClassifier(
            objective="binary:logistic",
            eval_metric="logloss",
            n_estimators=300,
            max_depth=8,
            learning_rate=0.08,
            subsample=0.9,
            colsample_bytree=0.9,
            random_state=RANDOM_STATE,
            n_jobs=-1,
            tree_method="hist",
        ),
    }


def select_candidate(validation_metrics: dict[str, dict[str, float | list[list[int]]]]) -> str:
    """Choose highest validation F1, then lower FPR, then higher accuracy."""
    return max(
        validation_metrics,
        key=lambda name: (
            validation_metrics[name]["f1_score"],
            -validation_metrics[name]["false_positive_rate"],
            validation_metrics[name]["accuracy"],
        ),
    )


def select_decision_threshold(y_true, attack_probabilities) -> tuple[float, dict[str, float | list[list[int]]]]:
    """Choose an operating point from validation data without using test data.

    Balanced accuracy gives Normal and Attack records equal importance.  This
    is appropriate here because the default 0.5 model decision produced an
    unacceptable Normal-traffic false-positive rate.  Ties prefer fewer false
    positives, then higher attack recall.
    """
    fpr, tpr, thresholds = roc_curve(y_true, attack_probabilities, pos_label=1)
    candidates = []
    for false_positive_rate, recall, threshold in zip(fpr, tpr, thresholds):
        if not 0 < threshold <= 1:
            continue
        balanced_accuracy = (recall + (1 - false_positive_rate)) / 2
        candidates.append((balanced_accuracy, -false_positive_rate, recall, float(threshold)))
    if not candidates:
        raise RuntimeError("Validation probabilities did not produce a usable binary decision threshold.")
    threshold = max(candidates)[3]
    return threshold, metrics_for(y_true, (attack_probabilities >= threshold).astype(int))


def main():
    train = pd.read_csv(TRAIN_FILE)
    test = pd.read_csv(TEST_FILE)
    if set(train["label"].unique()) != {0, 1} or set(test["label"].unique()) != {0, 1}:
        raise ValueError("UNSW-NB15 training and testing labels must both contain Normal=0 and Attack=1.")

    X_train = train.loc[:, RAW_FLOW_FEATURES]
    y_train = train["label"].astype(int)
    X_test = test.loc[:, RAW_FLOW_FEATURES]
    y_test = test["label"].astype(int)
    X_fit, X_validation, y_fit, y_validation = train_test_split(
        X_train, y_train, test_size=0.20, stratify=y_train, random_state=RANDOM_STATE,
    )

    validation_metrics = {}
    validation_attack_probabilities = {}
    candidates = candidate_estimators()
    for name, estimator in candidates.items():
        pipeline = make_pipeline(estimator)
        pipeline.fit(X_fit, y_fit)
        attack_probability_index = list(pipeline.classes_).index(1)
        validation_attack_probabilities[name] = pipeline.predict_proba(X_validation)[:, attack_probability_index]
        validation_metrics[name] = metrics_for(y_validation, pipeline.predict(X_validation))
        print(f"{name} validation metrics: {json.dumps(validation_metrics[name], sort_keys=True)}")

    # The validation partition is the held-out data used for selection.  The
    # official test set stays out of that decision so its result remains an
    # honest final estimate, while still recording both candidates' results
    # for a transparent comparison.
    selected_name = select_candidate(validation_metrics)
    decision_threshold, threshold_validation_metrics = select_decision_threshold(
        y_validation, validation_attack_probabilities[selected_name],
    )
    official_test_metrics = {}
    selected = None
    for name, estimator in candidates.items():
        refitted = make_pipeline(clone(estimator))
        refitted.fit(X_train, y_train)
        official_test_metrics[name] = metrics_for(y_test, refitted.predict(X_test))
        print(f"{name} official-test metrics: {json.dumps(official_test_metrics[name], sort_keys=True)}")
        if name == selected_name:
            selected = refitted
    if selected is None:
        raise RuntimeError("The selected full-flow candidate was not refitted.")
    selected_attack_probability_index = list(selected.classes_).index(1)
    selected_attack_probabilities = selected.predict_proba(X_test)[:, selected_attack_probability_index]
    held_out_metrics = metrics_for(y_test, (selected_attack_probabilities >= decision_threshold).astype(int))
    preprocessor = selected.named_steps["preprocessor"]
    model = selected.named_steps["classifier"]

    metadata = {
        "artifact_version": "full-flow-unsw-nb15-binary-v1",
        "selected_model": selected_name,
        "selection_policy": "Highest stratified-validation F1; lower false-positive rate then higher accuracy as tie-breakers. The official test split is evaluation-only and is not used to choose the model.",
        "decision_policy": {
            "name": "validation_balanced_accuracy",
            "attack_probability_threshold": round(float(decision_threshold), 12),
            "selection_rule": "Maximise validation balanced accuracy; ties prefer lower false-positive rate, then higher recall.",
            "validation_metrics_at_threshold": threshold_validation_metrics,
        },
        "training_data": TRAIN_FILE.relative_to(ROOT).as_posix(),
        "held_out_test_data": TEST_FILE.relative_to(ROOT).as_posix(),
        "training_rows": int(len(X_train)),
        "held_out_test_rows": int(len(X_test)),
        "class_mapping": {"0": "Normal", "1": "Attack"},
        "raw_feature_names": list(RAW_FLOW_FEATURES),
        "transformed_feature_names": preprocessor.get_feature_names_out().tolist(),
        "transformed_feature_count": int(len(preprocessor.get_feature_names_out())),
        "preprocessing": {
            "numeric": "Training-median imputation; no scaling because the selected candidate is tree-based.",
            "categorical": "Training categories are one-hot encoded; unknown inference categories are ignored without changing feature order.",
        },
        "validation_metrics": validation_metrics,
        "official_test_default_prediction_metrics_by_candidate": official_test_metrics,
        "held_out_test_metrics": held_out_metrics,
        "model_parameters": json_safe(model.get_params()),
    }
    SAVED_DIR.mkdir(parents=True, exist_ok=True)
    joblib.dump(selected, MODEL_FILE)
    METADATA_FILE.write_text(json.dumps(metadata, indent=2, sort_keys=True, allow_nan=False), encoding="utf-8")
    print(f"Selected model: {selected_name}")
    print(f"Selected decision threshold: {decision_threshold:.12f}")
    print(f"Held-out test metrics: {json.dumps(held_out_metrics, sort_keys=True)}")
    print(f"Saved pipeline: {MODEL_FILE}")
    print(f"Saved metadata: {METADATA_FILE}")


if __name__ == "__main__":
    main()
