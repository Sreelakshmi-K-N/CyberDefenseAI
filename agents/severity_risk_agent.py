class SeverityRiskAgent:
    
    def __init__(self):

        print(
            "Starting Severity & Risk Agent..."
        )

        # Risk weights for different attack categories
        self.attack_risk_weights = {

            "Worms": 95,

            "Backdoor": 90,

            "Shellcode": 90,

            "Exploits": 85,

            "DoS": 80,

            "Generic": 75,

            "Analysis": 60,

            "Reconnaissance": 55,

            "Fuzzers": 50

        }


    def calculate_risk(

        self,

        attack_type,

        detection_confidence,

        classification_confidence

    ):

        """
        Calculate risk score and severity.
        """

        # Get attack category risk weight
        attack_weight = self.attack_risk_weights.get(

            attack_type,

            50

        )


        # Normalize confidence values
        detection_confidence = (

            detection_confidence

            / 100

        )


        classification_confidence = (

            classification_confidence

            / 100

        )


        # Calculate confidence factor
        confidence_factor = (

            detection_confidence

            * classification_confidence

        )


        # Calculate base risk
        base_risk = (

            attack_weight

            * confidence_factor

        )


        # Add detection confidence contribution
        detection_factor = (

            detection_confidence

            * 20

        )


        # Add classification confidence contribution
        classification_factor = (

            classification_confidence

            * 20

        )


        # Final risk score
        risk_score = (

            base_risk

            + detection_factor

            + classification_factor

        )


        # Ensure score is between 0 and 100
        risk_score = max(

            0,

            min(

                100,

                risk_score

            )

        )


        # Determine severity
        if risk_score >= 80:

            severity = "CRITICAL"

        elif risk_score >= 60:

            severity = "HIGH"

        elif risk_score >= 30:

            severity = "MEDIUM"

        else:

            severity = "LOW"


        return {

            "attack_type": attack_type,

            "risk_score": round(

                risk_score,

                2

            ),

            "severity": severity,

            "detection_confidence": (

                round(

                    detection_confidence * 100,

                    2

                )

            ),

            "classification_confidence": (

                round(

                    classification_confidence * 100,

                    2

                )

            )

        }


# ==========================================
# TEST SEVERITY & RISK AGENT
# ==========================================

if __name__ == "__main__":

    print(

        "\nTesting Severity & Risk Agent..."

    )


    # Create agent
    agent = SeverityRiskAgent()


    # Example values from our current system
    attack_type = "Backdoor"

    detection_confidence = 74.15

    classification_confidence = 33.09


    # Calculate risk
    result = agent.calculate_risk(

        attack_type,

        detection_confidence,

        classification_confidence

    )


    print(

        "\n========== RISK ASSESSMENT =========="

    )


    print(

        "Attack Type:",

        result["attack_type"]

    )


    print(

        "Detection Confidence:",

        result["detection_confidence"],

        "%"

    )


    print(

        "Classification Confidence:",

        result["classification_confidence"],

        "%"

    )


    print(

        "Risk Score:",

        result["risk_score"],

        "/ 100"

    )


    print(

        "Severity:",

        result["severity"]

    )