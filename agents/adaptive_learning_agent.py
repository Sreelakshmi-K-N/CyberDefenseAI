import csv
import os
from datetime import datetime
from pathlib import Path


PROJECT_ROOT = Path(__file__).resolve().parents[1]


class AdaptiveLearningAgent:

    def __init__(self, persist_feedback=False):

        print(
            "Starting Adaptive Learning Agent..."
        )

        # Feedback storage is opt-in. A prediction is not verified training
        # data, and writing it implicitly mixes users in a shared CSV.
        self.persist_feedback = persist_feedback
        self.feedback_file = PROJECT_ROOT / "dataset" / "feedback" / "feedback_data.csv"

        if self.persist_feedback:
            os.makedirs(
                self.feedback_file.parent,
                exist_ok=True
            )

        # Create CSV file with headers only when an operator has explicitly
        # enabled a governed feedback workflow.
        if self.persist_feedback and not os.path.exists(self.feedback_file):

            with open(
                self.feedback_file,
                "w",
                newline="",
                encoding="utf-8"
            ) as file:

                writer = csv.writer(file)

                writer.writerow([

                    "timestamp",

                    "predicted_attack",

                    "detection_confidence",

                    "classification_confidence",

                    "risk_score",

                    "severity",

                    "actual_attack",

                    "is_correct"

                ])

        print(
            "Adaptive learning system ready!"
        )


    def record_prediction(

        self,

        predicted_attack,

        detection_confidence,

        classification_confidence,

        risk_score,

        severity,

        actual_attack=None

    ):

        """
        Store a prediction and optional
        verified feedback.
        """

        # Determine whether prediction
        # is correct if actual label exists
        if actual_attack is not None:

            is_correct = (

                predicted_attack.lower()

                == actual_attack.lower()

            )

        else:

            is_correct = "Pending"


        # Create learning record
        record = [

            datetime.now().strftime(

                "%Y-%m-%d %H:%M:%S"

            ),

            predicted_attack,

            detection_confidence,

            classification_confidence,

            risk_score,

            severity,

            actual_attack
            if actual_attack is not None
            else "Pending",

            is_correct

        ]


        if self.persist_feedback:
            with open(
                self.feedback_file,
                "a",
                newline="",
                encoding="utf-8"
            ) as file:
                writer = csv.writer(file)
                writer.writerow(record)


        return {

            "status": "Feedback recorded" if self.persist_feedback else "Feedback storage disabled",

            "predicted_attack": (

                predicted_attack

            ),

            "actual_attack": (

                actual_attack

                if actual_attack is not None

                else "Pending"

            ),

            "is_correct": is_correct

        }


    def get_learning_statistics(self):

        """
        Calculate statistics from
        verified feedback.
        """

        if not os.path.exists(

            self.feedback_file

        ):

            return {

                "total_predictions": 0,

                "verified_predictions": 0,

                "correct_predictions": 0,

                "accuracy": 0

            }


        with open(

            self.feedback_file,

            "r",

            encoding="utf-8"

        ) as file:

            rows = list(

                csv.DictReader(file)

            )


        total_predictions = len(

            rows

        )


        verified_rows = [

            row

            for row in rows

            if row["is_correct"]

            in [

                "True",

                "False"

            ]

        ]


        correct_predictions = [

            row

            for row in verified_rows

            if row["is_correct"]

            == "True"

        ]


        verified_count = len(

            verified_rows

        )


        correct_count = len(

            correct_predictions

        )


        if verified_count > 0:

            accuracy = (

                correct_count

                / verified_count

            ) * 100

        else:

            accuracy = 0


        return {

            "total_predictions": (

                total_predictions

            ),

            "verified_predictions": (

                verified_count

            ),

            "correct_predictions": (

                correct_count

            ),

            "accuracy": round(

                accuracy,

                2

            )

        }


# ==========================================
# TEST ADAPTIVE LEARNING AGENT
# ==========================================

if __name__ == "__main__":

    print(

        "Testing Adaptive Learning Agent..."

    )


    # Create agent

    agent = (

        AdaptiveLearningAgent()

    )


    # Current result from our system

    result = (

        agent.record_prediction(

            predicted_attack="Fuzzers",

            detection_confidence=74.15,

            classification_confidence=72.67,

            risk_score=56.31,

            severity="MEDIUM"

        )

    )


    print(

        "\n========== LEARNING RECORD =========="

    )


    print(

        "Status:",

        result["status"]

    )


    print(

        "Predicted Attack:",

        result["predicted_attack"]

    )


    print(

        "Actual Attack:",

        result["actual_attack"]

    )


    print(

        "Correct:",

        result["is_correct"]

    )


    # Display statistics

    statistics = (

        agent.get_learning_statistics()

    )


    print(

        "\n========== LEARNING STATISTICS =========="

    )


    print(

        "Total Predictions:",

        statistics[

            "total_predictions"

        ]

    )


    print(

        "Verified Predictions:",

        statistics[

            "verified_predictions"

        ]

    )


    print(

        "Correct Predictions:",

        statistics[

            "correct_predictions"

        ]

    )


    print(

        "Accuracy:",

        statistics[

            "accuracy"

        ],

        "%"

    )
