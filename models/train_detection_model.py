import pandas as pd
import joblib
import os

from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import (
    accuracy_score,
    precision_score,
    recall_score,
    f1_score,
    classification_report,
    confusion_matrix
)

# ==========================================
# 1. File paths
# ==========================================

X_TRAIN_FILE = "dataset/processed/X_train.csv"
X_TEST_FILE = "dataset/processed/X_test.csv"

Y_TRAIN_FILE = "dataset/processed/y_train_binary.csv"
Y_TEST_FILE = "dataset/processed/y_test_binary.csv"

# ==========================================
# 2. Load processed data
# ==========================================

print("Loading processed data...")

X_train = pd.read_csv(X_TRAIN_FILE)
X_test = pd.read_csv(X_TEST_FILE)

y_train = pd.read_csv(Y_TRAIN_FILE).squeeze()
y_test = pd.read_csv(Y_TEST_FILE).squeeze()

print("Training features:", X_train.shape)
print("Testing features:", X_test.shape)

# Fix: make class balance visible at every retraining.  A model that sees only
# one class cannot produce a meaningful binary prediction.
print("Training class distribution:", y_train.value_counts().sort_index().to_dict())
if set(y_train.unique()) != {0, 1}:
    raise ValueError("Binary threat detection training data must contain Normal (0) and Attack (1)")

# ==========================================
# 3. Create Random Forest model
# ==========================================

print("\nCreating Random Forest model...")

model = RandomForestClassifier(
    n_estimators=100,
    random_state=42,
    n_jobs=-1,
    class_weight="balanced"
)

# ==========================================
# 4. Train the model
# ==========================================

print("Training model...")

model.fit(X_train, y_train)

print("Model training completed!")

# ==========================================
# 5. Make predictions
# ==========================================

print("\nMaking predictions...")

y_pred = model.predict(X_test)

# ==========================================
# 6. Evaluate the model
# ==========================================

accuracy = accuracy_score(y_test, y_pred)

precision = precision_score(
    y_test,
    y_pred,
    zero_division=0
)

recall = recall_score(
    y_test,
    y_pred,
    zero_division=0
)

f1 = f1_score(
    y_test,
    y_pred,
    zero_division=0
)

print("\n========== MODEL PERFORMANCE ==========")

print(f"Accuracy:  {accuracy:.4f}")
print(f"Precision: {precision:.4f}")
print(f"Recall:    {recall:.4f}")
print(f"F1-Score:  {f1:.4f}")

# ==========================================
# 7. Classification report
# ==========================================

print("\n========== CLASSIFICATION REPORT ==========")

print(
    classification_report(
        y_test,
        y_pred,
        target_names=["Normal", "Attack"],
        zero_division=0
    )
)

# ==========================================
# 8. Confusion matrix
# ==========================================

print("\n========== CONFUSION MATRIX ==========")

cm = confusion_matrix(y_test, y_pred)

print(cm)

# ==========================================
# 9. Save trained model and its exact schema
# ==========================================

os.makedirs("models/saved", exist_ok=True)

MODEL_PATH = "models/saved/threat_detection_model.pkl"

joblib.dump(model, MODEL_PATH)

print("\n==========================================")
print("Model saved successfully!")
print(f"Location: {MODEL_PATH}")
print("==========================================")

# ==========================================
# 10. Save feature names
# ==========================================

FEATURE_NAMES_PATH = "models/saved/feature_names.pkl"

joblib.dump(
    X_train.columns.tolist(),
    FEATURE_NAMES_PATH
)

print(f"Feature names saved: {FEATURE_NAMES_PATH}")
