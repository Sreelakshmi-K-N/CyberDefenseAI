import pandas as pd

# File paths
training_file = "dataset/UNSW_NB15_training-set.csv"
testing_file = "dataset/UNSW_NB15_testing-set.csv"

# Load datasets
train_data = pd.read_csv(training_file)
test_data = pd.read_csv(testing_file)

# Display basic information
print("\n========== TRAINING DATA ==========")
print("Shape:", train_data.shape)

print("\n========== TESTING DATA ==========")
print("Shape:", test_data.shape)

# Display column names
print("\n========== COLUMNS ==========")
print(train_data.columns.tolist())

# Display first 5 rows
print("\n========== FIRST 5 ROWS ==========")
print(train_data.head())

# Check missing values
print("\n========== MISSING VALUES ==========")
print(train_data.isnull().sum())

# Check duplicate rows
print("\n========== DUPLICATE ROWS ==========")
print("Training duplicates:", train_data.duplicated().sum())
print("Testing duplicates:", test_data.duplicated().sum())

# Distribution of normal and attack traffic
print("\n========== LABEL DISTRIBUTION ==========")
print(train_data["label"].value_counts())

# Distribution of attack categories
print("\n========== ATTACK CATEGORY DISTRIBUTION ==========")
print(train_data["attack_cat"].value_counts())