"""Train the model used by the Manual Traffic Analysis form.

The full detector remains for live traffic because it uses 194 flow features.
This model is intentionally trained only on the two fields the manual form can
observe: packet size (UNSW-NB15 `sbytes`) and protocol (`proto`).
"""

from pathlib import Path

import joblib
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import classification_report

from manual_model_features import build_manual_features, MANUAL_FEATURE_NAMES


ROOT = Path(__file__).resolve().parents[1]
TRAIN_FILE = ROOT / "dataset" / "UNSW_NB15_training-set.csv"
TEST_FILE = ROOT / "dataset" / "UNSW_NB15_testing-set.csv"
SAVED_DIR = ROOT / "models" / "saved"


def make_features(dataset):
    """Apply the shared manual feature contract to every UNSW-NB15 row."""
    # Fix: the inference field named packet_size is trained from sbytes, which
    # is the source-to-destination byte count for the observed flow.
    return pd.concat(
        [build_manual_features(size, proto) for size, proto in zip(dataset["sbytes"], dataset["proto"])],
        ignore_index=True,
    )


def main():
    train_data = pd.read_csv(TRAIN_FILE)
    test_data = pd.read_csv(TEST_FILE)
    X_train, y_train = make_features(train_data), train_data["label"]
    X_test, y_test = make_features(test_data), test_data["label"]

    print("Manual training class distribution:", y_train.value_counts().sort_index().to_dict())
    print("Manual training feature order:", MANUAL_FEATURE_NAMES)

    # Fix: class weighting prevents the larger Attack class from overwhelming
    # the smaller Normal class in this deliberately low-information model.
    model = RandomForestClassifier(
        n_estimators=200,
        random_state=42,
        n_jobs=1,
        class_weight="balanced",
    )
    model.fit(X_train, y_train)
    predictions = model.predict(X_test)
    print("Manual model classes:", model.classes_.tolist())
    print(classification_report(y_test, predictions, target_names=["Normal", "Attack"], zero_division=0))

    SAVED_DIR.mkdir(parents=True, exist_ok=True)
    joblib.dump(model, SAVED_DIR / "manual_threat_detection_model.pkl")
    joblib.dump(MANUAL_FEATURE_NAMES, SAVED_DIR / "manual_feature_names.pkl")
    print("Saved manual model and feature schema to", SAVED_DIR)


if __name__ == "__main__":
    main()
