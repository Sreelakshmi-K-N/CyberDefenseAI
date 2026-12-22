"""Train the binary detector used only for header-only live collector flows.

This intentionally differs from the complete 42-field UNSW model.  It derives
features only from the six fields that a privacy-preserving live collector
actually sends.  Validation selects the architecture and threshold; the
official UNSW test file is reserved for final evaluation.
"""

from __future__ import annotations

import argparse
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

from models.live_flow_pipeline import LIVE_FLOW_RAW_FEATURES, LiveFlowPreprocessor, unsw_records_to_live_flows


ROOT = Path(__file__).resolve().parents[1]
TRAIN_FILE = ROOT / "dataset" / "UNSW_NB15_training-set.csv"
TEST_FILE = ROOT / "dataset" / "UNSW_NB15_testing-set.csv"
SAVED_DIR = ROOT / "models" / "saved"
MODEL_FILE = SAVED_DIR / "live_flow_binary_detector.joblib"
METADATA_FILE = SAVED_DIR / "live_flow_binary_detector_metadata.json"
RANDOM_STATE = 42


def metrics_for(y_true, prediction) -> dict[str, float | list[list[int]]]:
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
    return Pipeline([("preprocessor", LiveFlowPreprocessor()), ("classifier", estimator)])


def candidate_estimators() -> dict[str, object]:
    return {
        "random_forest": RandomForestClassifier(
            n_estimators=250, class_weight="balanced_subsample", random_state=RANDOM_STATE, n_jobs=-1,
        ),
        "xgboost": XGBClassifier(
            objective="binary:logistic", eval_metric="logloss", n_estimators=300,
            max_depth=6, learning_rate=0.08, subsample=0.9, colsample_bytree=0.9,
            random_state=RANDOM_STATE, n_jobs=-1, tree_method="hist",
        ),
    }


def select_candidate(metrics: dict[str, dict[str, float | list[list[int]]]]) -> str:
    return max(metrics, key=lambda name: (
        metrics[name]["f1_score"], -metrics[name]["false_positive_rate"], metrics[name]["accuracy"],
    ))


def select_decision_threshold(y_true, attack_probabilities):
    """Choose a validation-only balanced-accuracy operating point.

    The default 0.5 cut-off is not presumed appropriate.  Ties favour a lower
    false-positive rate, then a higher attack recall.
    """
    fpr, tpr, thresholds = roc_curve(y_true, attack_probabilities, pos_label=1)
    candidates = []
    for false_positive_rate, recall, threshold in zip(fpr, tpr, thresholds):
        if not 0 < threshold <= 1:
            continue
        balanced_accuracy = (recall + (1 - false_positive_rate)) / 2
        candidates.append((balanced_accuracy, -false_positive_rate, recall, float(threshold)))
    if not candidates:
        raise RuntimeError("Validation probabilities did not produce a usable decision threshold.")
    threshold = max(candidates)[3]
    return threshold, metrics_for(y_true, (attack_probabilities >= threshold).astype(int))


def train(force: bool = False):
    if (MODEL_FILE.exists() or METADATA_FILE.exists()) and not force:
        raise FileExistsError("Live-flow model artifacts already exist. Review them or rerun with --force.")
    train_records = pd.read_csv(TRAIN_FILE)
    test_records = pd.read_csv(TEST_FILE)
    if set(train_records["label"].unique()) != {0, 1} or set(test_records["label"].unique()) != {0, 1}:
        raise ValueError("UNSW-NB15 labels must contain Normal=0 and Attack=1 in both splits.")

    X_train = unsw_records_to_live_flows(train_records)
    y_train = train_records["label"].astype(int)
    X_test = unsw_records_to_live_flows(test_records)
    y_test = test_records["label"].astype(int)
    X_fit, X_validation, y_fit, y_validation = train_test_split(
        X_train, y_train, test_size=0.20, stratify=y_train, random_state=RANDOM_STATE,
    )

    validation_metrics, validation_probabilities = {}, {}
    candidates = candidate_estimators()
    for name, estimator in candidates.items():
        pipeline = make_pipeline(estimator)
        pipeline.fit(X_fit, y_fit)
        attack_index = list(pipeline.classes_).index(1)
        probabilities = pipeline.predict_proba(X_validation)[:, attack_index]
        validation_probabilities[name] = probabilities
        validation_metrics[name] = metrics_for(y_validation, pipeline.predict(X_validation))
        print(f"{name} validation metrics: {json.dumps(validation_metrics[name], sort_keys=True)}")

    selected_name = select_candidate(validation_metrics)
    threshold, threshold_validation_metrics = select_decision_threshold(
        y_validation, validation_probabilities[selected_name],
    )

    official_test_default_metrics = {}
    selected = None
    for name, estimator in candidates.items():
        refitted = make_pipeline(clone(estimator))
        refitted.fit(X_train, y_train)
        official_test_default_metrics[name] = metrics_for(y_test, refitted.predict(X_test))
        print(f"{name} official-test metrics: {json.dumps(official_test_default_metrics[name], sort_keys=True)}")
        if name == selected_name:
            selected = refitted
    if selected is None:
        raise RuntimeError("The selected live-flow candidate was not refitted.")
    attack_index = list(selected.classes_).index(1)
    official_test_metrics = metrics_for(y_test, (selected.predict_proba(X_test)[:, attack_index] >= threshold).astype(int))
    preprocessor = selected.named_steps["preprocessor"]
    classifier = selected.named_steps["classifier"]
    metadata = {
        "artifact_version": "live-header-flow-unsw-nb15-binary-v1",
        "selected_model": selected_name,
        "selection_policy": "Highest stratified-validation F1; lower false-positive rate then higher accuracy as tie-breakers. The official test split was not used for selection.",
        "decision_policy": {
            "name": "validation_balanced_accuracy",
            "attack_probability_threshold": round(float(threshold), 12),
            "selection_rule": "Maximise validation balanced accuracy; ties prefer lower false-positive rate, then higher recall.",
            "validation_metrics_at_threshold": threshold_validation_metrics,
        },
        "training_data": TRAIN_FILE.relative_to(ROOT).as_posix(),
        "held_out_test_data": TEST_FILE.relative_to(ROOT).as_posix(),
        "training_rows": int(len(X_train)),
        "held_out_test_rows": int(len(X_test)),
        "class_mapping": {"0": "Normal", "1": "Attack"},
        "collector_raw_feature_names": list(LIVE_FLOW_RAW_FEATURES),
        "derived_feature_names": preprocessor.get_feature_names_out().tolist(),
        "derived_feature_count": int(len(preprocessor.get_feature_names_out())),
        "preprocessing": {
            "numeric": "Training-median imputation and the same collector bounds used at inference; no scaling for tree models.",
            "categorical": "Protocol is lower-cased and one-hot encoded. Unknown protocols leave known protocol columns at zero.",
            "direction": "Totals and absolute directional imbalance avoid assuming the first observed endpoint is the connection initiator.",
        },
        "validation_metrics": validation_metrics,
        "official_test_default_prediction_metrics_by_candidate": official_test_default_metrics,
        "held_out_test_metrics": official_test_metrics,
        "model_parameters": json_safe(classifier.get_params()),
        "limitation": "Evaluation is on UNSW-NB15 records transformed to the collector schema. It is not an estimate of performance on an unlabelled local network.",
    }
    SAVED_DIR.mkdir(parents=True, exist_ok=True)
    joblib.dump(selected, MODEL_FILE)
    METADATA_FILE.write_text(json.dumps(metadata, indent=2, sort_keys=True, allow_nan=False), encoding="utf-8")
    print(f"Selected model: {selected_name}")
    print(f"Selected decision threshold: {threshold:.12f}")
    print(f"Held-out test metrics: {json.dumps(official_test_metrics, sort_keys=True)}")
    print(f"Saved pipeline: {MODEL_FILE}")
    print(f"Saved metadata: {METADATA_FILE}")
    return metadata


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--force", action="store_true", help="Replace existing reviewed live-flow artifacts.")
    args = parser.parse_args()
    train(force=args.force)


if __name__ == "__main__":
    main()
