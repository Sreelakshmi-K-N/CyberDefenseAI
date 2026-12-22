import logging


LOGGER = logging.getLogger(__name__)


class FirewallAutomationAgent:
    
    def __init__(self):

        print(
            "Starting Firewall Automation Agent..."
        )

        # Safe simulation mode
        self.simulation_mode = True

        print(
            "Firewall Automation Agent ready!"
        )


    def take_action(

        self,

        risk_score,

        severity,

        attack_type,

        source_ip="192.168.1.100"

    ):

        """
        Decide the appropriate firewall response
        based on risk score and severity.
        """

        # ======================================
        # CRITICAL THREAT
        # ======================================

        if (

            risk_score >= 75

            or

            severity.upper() == "CRITICAL"

        ):

            action = "BLOCK_IP"

            message = (

                "Critical threat detected. "

                "Recommended action: block the source IP after human review (simulation only)."

            )


        # ======================================
        # HIGH THREAT
        # ======================================

        elif (

            risk_score >= 50

            or

            severity.upper() == "HIGH"

        ):

            action = "RESTRICT_TRAFFIC"

            message = (

                "High-risk threat detected. "

                "Recommended action: restrict the suspicious traffic after human review (simulation only)."

            )


        # ======================================
        # MEDIUM THREAT
        # ======================================

        elif (

            risk_score >= 30

            or

            severity.upper() == "MEDIUM"

        ):

            action = "MONITOR"

            message = (

                "Medium-risk threat detected. "

                "Recommended action: monitor the traffic (simulation only)."

            )


        # ======================================
        # LOW THREAT
        # ======================================

        else:

            action = "NO_ACTION"

            message = (

                "Low-risk threat detected. "

                "No automatic action required."

            )


        # ======================================
        # SAFE SIMULATION
        # ======================================

        if (

            action == "BLOCK_IP"

            and

            self.simulation_mode

        ):

            LOGGER.info("Firewall simulation selected BLOCK_IP; no external firewall was changed.")


        elif (

            action == "RESTRICT_TRAFFIC"

            and

            self.simulation_mode

        ):

            LOGGER.info("Firewall simulation selected RESTRICT_TRAFFIC; no external firewall was changed.")


        elif (

            action == "MONITOR"

            and

            self.simulation_mode

        ):

            LOGGER.info("Firewall simulation selected MONITOR; no external firewall was changed.")


        # ======================================
        # RETURN RESULT
        # ======================================

        return {

            "action": action,

            "message": message,

            "source_ip": source_ip,

            "simulation_mode": (

                self.simulation_mode

            ),

            "attack_type": attack_type,

            "risk_score": risk_score,

            "severity": severity

        }


# ==========================================
# TEST FIREWALL AGENT
# ==========================================

if __name__ == "__main__":

    print(

        "Testing Firewall Automation Agent..."

    )


    agent = (

        FirewallAutomationAgent()

    )


    result = (

        agent.take_action(

            risk_score=56.31,

            severity="MEDIUM",

            attack_type="Fuzzers",

            source_ip="192.168.1.100"

        )

    )


    print(

        "\n========== FIREWALL ACTION =========="

    )


    print(

        "Action:",

        result["action"]

    )


    print(

        "Message:",

        result["message"]

    )


    print(

        "Source IP:",

        result["source_ip"]

    )


    print(

        "Simulation Mode:",

        result["simulation_mode"]

    )
