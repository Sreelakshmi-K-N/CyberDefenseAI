import pandas as pd
import os

# ==============================
# 1. File paths
# ==============================

TRAIN_FILE = "dataset/UNSW_NB15_training-set.csv"
TEST_FILE = "dataset/UNSW_NB15_testing-set.csv"

# ==============================
# 2. Load datasets
# ==============================

print("Loading datasets...")

train_data = pd.read_csv(TRAIN_FILE)
test_data = pd.read_csv(TEST_FILE)

print("Training data loaded:", train_data.shape)
print("Testing data loaded:", test_data.shape)

# ==============================
# 3. Remove unnecessary ID column
# ==============================

train_data = train_data.drop(columns=["id"])
test_data = test_data.drop(columns=["id"])

# ==============================
# 4. Convert attack category to clean text
# ==============================

train_data["attack_cat"] = train_data["attack_cat"].str.strip()
test_data["attack_cat"] = test_data["attack_cat"].str.strip()

# ==============================
# 5. Separate features and targets
# ==============================

X_train = train_data.drop(columns=["label", "attack_cat"])
y_train_binary = train_data["label"]

X_test = test_data.drop(columns=["label", "attack_cat"])
y_test_binary = test_data["label"]

# ==============================
# 6. Identify categorical columns
# ==============================

categorical_columns = ["proto", "service", "state"]

# ==============================
# 7. One-hot encode categorical columns
# ==============================

print("Encoding categorical features...")

X_train = pd.get_dummies(
    X_train,
    columns=categorical_columns,
    dtype=int
)

X_test = pd.get_dummies(
    X_test,
    columns=categorical_columns,
    dtype=int
)

# ==============================
# 8. Make train and test columns identical
# ==============================

X_train, X_test = X_train.align(
    X_test,
    join="left",
    axis=1,
    fill_value=0
)

# ==============================
# 9. Create processed folder
# ==============================

os.makedirs("dataset/processed", exist_ok=True)

# ==============================
# 10. Save processed data
# ==============================

print("Saving processed datasets...")

X_train.to_csv(
    "dataset/processed/X_train.csv",
    index=False
)

X_test.to_csv(
    "dataset/processed/X_test.csv",
    index=False
)

y_train_binary.to_csv(
    "dataset/processed/y_train_binary.csv",
    index=False
)

y_test_binary.to_csv(
    "dataset/processed/y_test_binary.csv",
    index=False
)

# ==============================
# 11. Save attack categories
# ==============================

train_data["attack_cat"].to_csv(
    "dataset/processed/attack_categories_train.csv",
    index=False
)

test_data["attack_cat"].to_csv(
    "dataset/processed/attack_categories_test.csv",
    index=False
)

print("\nPreprocessing completed successfully!")
print("Final training feature shape:", X_train.shape)
print("Final testing feature shape:", X_test.shape)