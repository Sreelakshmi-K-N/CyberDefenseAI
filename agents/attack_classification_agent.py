import pandas as pd
import joblib
from pathlib import Path


class AttackClassificationAgent:

    def __init__(self):

        print(
            "Loading Attack Classification Agent..."
        )

        # Load attack classification model
        root = Path(__file__).resolve().parents[1]
        self.model = joblib.load(root / "models" / "saved" / "attack_classification_model.pkl")

        # Load feature names
        self.feature_names = joblib.load(root / "models" / "saved" / "attack_classifier_feature_names.pkl")
        # Avoid joblib process spawning inside the Flask process on Windows.
        if hasattr(self.model, "n_jobs"):
            self.model.n_jobs = 1

    def classify_attack(

        self,

        network_data

    ):

        """
        Identify the type of cyber attack.
        """

        # Convert input dictionary into DataFrame
        data = pd.DataFrame(

            [network_data]

        )

        # Ensure same columns and order
        # as used during model training
        data = data.reindex(

            columns=self.feature_names,

            fill_value=0

        )

        # Predict attack category
        prediction = self.model.predict(

            data

        )[0]

        # Get prediction probabilities
        probabilities = self.model.predict_proba(

            data

        )[0]

        # Get highest probability
        confidence = max(

            probabilities

        )

        # Get all class probabilities
        class_probabilities = dict(

            zip(

                self.model.classes_,

                probabilities

            )

        )

        # Return structured result
        return {

            "attack_type": str(

                prediction

            ),

            "confidence": round(

                float(

                    confidence

                ) * 100,

                2

            ),

            "class_probabilities": {

                str(

                    attack_type

                ): round(

                    float(

                        probability

                    ) * 100,

                    2

                )

                for attack_type, probability

                in class_probabilities.items()

            }

        }


# ==========================================
# TEST ATTACK CLASSIFICATION AGENT
# ==========================================

if __name__ == "__main__":

    print(

        "Starting Attack Classification Agent..."

    )

    # Load processed test data
    test_data = pd.read_csv(

        "dataset/processed/X_test.csv"

    )

    # Load attack labels
    attack_categories = pd.read_csv(

        "dataset/processed/"
        "attack_categories_test.csv"

    ).squeeze()

    # Find the first actual attack
    attack_index = attack_categories[

        attack_categories != "Normal"

    ].index[0]

    # Get the corresponding network sample
    sample = test_data.iloc[

        attack_index

    ].to_dict()

    # Create the agent
    agent = AttackClassificationAgent()

    # Classify attack
    result = agent.classify_attack(

        sample

    )

    print(

        "\n========== ATTACK CLASSIFICATION =========="

    )

    print(

        "Attack Type:",

        result["attack_type"]

    )

    print(

        "Confidence:",

        result["confidence"],

        "%"

    )

    print(

        "\nAll class probabilities:"

    )

    for attack_type, probability in result[

        "class_probabilities"

    ].items():

        print(

            attack_type,

            "→",

            probability,

            "%"

        )
