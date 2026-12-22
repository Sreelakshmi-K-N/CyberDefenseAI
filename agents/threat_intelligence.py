import json
import os
from pathlib import Path


PROJECT_ROOT = Path(__file__).resolve().parents[1]


class ThreatIntelligenceAgent:

    def __init__(self):

        print(
            "Starting Threat Intelligence Agent..."
        )

        intelligence_file = PROJECT_ROOT / "intelligence" / "threat_intelligence.json"

        if not os.path.exists(

            intelligence_file

        ):

            raise FileNotFoundError(

                "Threat intelligence database not found!"

            )

        with open(

            intelligence_file,

            "r",

            encoding="utf-8"

        ) as file:

            self.intelligence_data = json.load(

                file

            )

        print(

            "Threat intelligence database loaded!"

        )


    def get_intelligence(

        self,

        attack_type

    ):

        """

        Retrieve threat intelligence
        for the detected attack type.

        """

        intelligence = (

            self.intelligence_data.get(

                attack_type

            )

        )


        if intelligence is None:

            return {

                "attack_type": attack_type,

                "information_available": False,

                "message": (

                    "No threat intelligence "
                    "available for this attack type."

                )

            }


        return {

            "attack_type": attack_type,

            "information_available": True,

            "mitre_technique": (

                intelligence[

                    "mitre_technique"

                ]

            ),

            "technique_name": (

                intelligence[

                    "technique_name"

                ]

            ),

            "tactic": (

                intelligence[

                    "tactic"

                ]

            ),

            "description": (

                intelligence[

                    "description"

                ]

            ),

            "cve_examples": (

                intelligence[

                    "cve_examples"

                ]

            ),

            "mitigation": (

                intelligence[

                    "mitigation"

                ]

            )

        }


# ==========================================
# TEST THREAT INTELLIGENCE AGENT
# ==========================================

if __name__ == "__main__":

    print(

        "Testing Threat Intelligence Agent..."

    )


    # Create agent

    agent = (

        ThreatIntelligenceAgent()

    )


    # Test attack type

    attack_type = "Fuzzers"


    result = (

        agent.get_intelligence(

            attack_type

        )

    )


    print(

        "\n========== THREAT INTELLIGENCE =========="

    )


    print(

        "Attack Type:",

        result[

            "attack_type"

        ]

    )


    print(

        "MITRE Technique:",

        result[

            "mitre_technique"

        ]

    )


    print(

        "Technique Name:",

        result[

            "technique_name"

        ]

    )


    print(

        "Tactic:",

        result[

            "tactic"

        ]

    )


    print(

        "\nDescription:",

        result[

            "description"

        ]

    )


    print(

        "\nCVE Examples:",

        result[

            "cve_examples"

        ]

    )


    print(

        "\nRecommended Mitigation:"

    )


    for action in result[

        "mitigation"

    ]:

        print(

            "-",

            action

        )
