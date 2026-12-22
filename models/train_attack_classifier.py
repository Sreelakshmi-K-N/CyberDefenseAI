import pandas as pd
import joblib
import os

from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import (
    accuracy_score,
    classification_report,
    confusion_matrix,
    f1_score
)


# ==========================================
# 1. File paths
# ==========================================

X_TRAIN_FILE = "dataset/processed/X_train.csv"
X_TEST_FILE = "dataset/processed/X_test.csv"

ATTACK_TRAIN_FILE = (
    "dataset/processed/attack_categories_train.csv"
)

ATTACK_TEST_FILE = (
    "dataset/processed/attack_categories_test.csv"
)


# ==========================================
# 2. Load processed features
# ==========================================

print("Loading processed features...")

X_train = pd.read_csv(
    X_TRAIN_FILE
)

X_test = pd.read_csv(
    X_TEST_FILE
)


# ==========================================
# 3. Load attack categories
# ==========================================

print("Loading attack categories...")

y_train = pd.read_csv(
    ATTACK_TRAIN_FILE
).squeeze()

y_test = pd.read_csv(
    ATTACK_TEST_FILE
).squeeze()


# ==========================================
# 4. Keep only attack records
# ==========================================

print(
    "\nFiltering only attack records..."
)

train_attack_mask = (
    y_train != "Normal"
)

test_attack_mask = (
    y_test != "Normal"
)


X_train_attack = X_train[
    train_attack_mask
]

y_train_attack = y_train[
    train_attack_mask
]


X_test_attack = X_test[
    test_attack_mask
]

y_test_attack = y_test[
    test_attack_mask
]


print(
    "Attack-only training features:",
    X_train_attack.shape
)

print(
    "Attack-only testing features:",
    X_test_attack.shape
)


# ==========================================
# 5. Display class distribution
# ==========================================

print(
    "\nAttack categories:"
)

print(
    y_train_attack.value_counts()
)


# ==========================================
# 6. Create improved Random Forest
# ==========================================

print(
    "\nCreating improved Random Forest..."
)

model = RandomForestClassifier(

    n_estimators=300,

    random_state=42,

    n_jobs=-1,

    class_weight="balanced_subsample",

    max_features="sqrt",

    min_samples_split=2,

    min_samples_leaf=1

)


# ==========================================
# 7. Train model
# ==========================================

print(
    "\nTraining improved model..."
)

model.fit(

    X_train_attack,

    y_train_attack

)

print(
    "Training completed!"
)


# ==========================================
# 8. Make predictions
# ==========================================

print(
    "\nMaking predictions..."
)

y_pred = model.predict(

    X_test_attack

)


# ==========================================
# 9. Calculate metrics
# ==========================================

accuracy = accuracy_score(

    y_test_attack,

    y_pred

)


macro_f1 = f1_score(

    y_test_attack,

    y_pred,

    average="macro"

)


weighted_f1 = f1_score(

    y_test_attack,

    y_pred,

    average="weighted"

)


# ==========================================
# 10. Display performance
# ==========================================

print(
    "\n========== IMPROVED MODEL PERFORMANCE =========="
)

print(

    f"Accuracy: {accuracy:.4f}"

)

print(

    f"Macro F1-Score: {macro_f1:.4f}"

)

print(

    f"Weighted F1-Score: {weighted_f1:.4f}"

)


# ==========================================
# 11. Classification report
# ==========================================

print(
    "\n========== CLASSIFICATION REPORT =========="
)

print(

    classification_report(

        y_test_attack,

        y_pred,

        zero_division=0

    )

)


# ==========================================
# 12. Confusion matrix
# ==========================================

print(
    "\n========== CONFUSION MATRIX =========="
)

print(

    confusion_matrix(

        y_test_attack,

        y_pred

    )

)


# ==========================================
# 13. Save improved model
# ==========================================

os.makedirs(

    "models/saved",

    exist_ok=True

)


MODEL_PATH = (

    "models/saved/"
    "attack_classification_model.pkl"

)


joblib.dump(

    model,

    MODEL_PATH

)


print(
    "\n=========================================="
)

print(
    "Improved attack classification model saved!"
)

print(

    f"Location: {MODEL_PATH}"

)

print(
    "=========================================="
)


# ==========================================
# 14. Save feature names
# ==========================================

FEATURE_NAMES_PATH = (

    "models/saved/"
    "attack_classifier_feature_names.pkl"

)


joblib.dump(

    X_train_attack.columns.tolist(),

    FEATURE_NAMES_PATH

)


print(

    "Feature names saved!"

)

print(

    f"Location: {FEATURE_NAMES_PATH}"

)