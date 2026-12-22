import pandas as pd
import joblib

# Load the trained model
model = joblib.load(
    "models/saved/threat_detection_model.pkl"
)

# Load one sample from the processed test data
X_test = pd.read_csv(
    "dataset/processed/X_test.csv"
)

sample = X_test.iloc[[0]]

# Make prediction
prediction = model.predict(sample)[0]

# Get prediction probability
probability = model.predict_proba(sample)[0]

print("Prediction:", prediction)
print("Probability:", probability)

if prediction == 0:
    print("Result: NORMAL TRAFFIC")
else:
    print("Result: ATTACK DETECTED")