import pandas as pd
import joblib
import shap
from pathlib import Path


PROJECT_ROOT = Path(__file__).resolve().parents[1]


class ExplainabilityAgent:

    def __init__(self):

        print("Loading model for Explainability Agent...")

        # Load trained machine learning model
        self.model = joblib.load(
            PROJECT_ROOT / "models" / "saved" / "threat_detection_model.pkl"
        )

        # Load feature names used during training
        self.feature_names = joblib.load(
            PROJECT_ROOT / "models" / "saved" / "feature_names.pkl"
        )

        # Create SHAP TreeExplainer
        self.explainer = shap.TreeExplainer(
            self.model
        )

    def explain_prediction(self, network_data):

        """
        Explain why the model made its prediction.
        """

        # Convert input dictionary into a DataFrame
        data = pd.DataFrame(
            [network_data]
        )

        # Ensure the input has exactly the same
        # columns and order as the training data
        data = data.reindex(
            columns=self.feature_names,
            fill_value=0
        )

        # Get model prediction
        prediction = self.model.predict(data)[0]

        # Generate SHAP explanation
        shap_explanation = self.explainer(
            data
        )

        # Extract SHAP values
        values = shap_explanation.values

        # Handle different SHAP output formats
        if len(values.shape) == 3:

            # Format:
            # samples, features, classes

            values = values[
                0,
                :,
                prediction
            ]

        else:

            # Format:
            # samples, features

            values = values[0]

        # Create feature importance table
        explanation = pd.DataFrame({

            "feature": self.feature_names,

            "importance": values

        })

        # Calculate absolute importance
        explanation[
            "absolute_importance"
        ] = explanation[
            "importance"
        ].abs()

        # Sort by strongest influence
        explanation = explanation.sort_values(

            by="absolute_importance",

            ascending=False

        )

        # Select top 10 most influential features
        top_features = explanation.head(10)

        # Return structured explanation
        return {

            "prediction": (

                "Attack"

                if prediction == 1

                else "Normal"

            ),

            "top_features": top_features[

                [

                    "feature",

                    "importance"

                ]

            ].to_dict(

                orient="records"

            )

        }


# ==========================================
# TEST EXPLAINABILITY AGENT
# ==========================================

if __name__ == "__main__":

    print(
        "Starting Explainability Agent..."
    )

    # Load processed test data
    test_data = pd.read_csv(

        "dataset/processed/X_test.csv"

    )

    # Select the first test sample
    sample = test_data.iloc[

        0

    ].to_dict()

    # Create Explainability Agent
    agent = ExplainabilityAgent()

    # Generate explanation
    result = agent.explain_prediction(

        sample

    )

    print(
        "\n========== EXPLANATION =========="
    )

    print(

        "Prediction:",

        result["prediction"]

    )

    print(

        "\nTop influencing features:"

    )

    # Display top features
    for feature in result[

        "top_features"

    ]:

        print(

            feature["feature"],

            "→",

            round(

                feature["importance"],

                6

            )

        )
