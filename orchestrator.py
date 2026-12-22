import pandas as pd
import json
import os
import logging
from datetime import datetime


LOGGER = logging.getLogger(__name__)


# ==========================================
# IMPORT ALL AGENTS
# ==========================================

from agents.threat_detection_agent import (
    ThreatDetectionAgent
)

from agents.explainability_agent import (
    ExplainabilityAgent
)

from agents.attack_classification_agent import (
    AttackClassificationAgent
)

from agents.severity_risk_agent import (
    SeverityRiskAgent
)

from agents.threat_intelligence import (
    ThreatIntelligenceAgent
)

from agents.adaptive_learning_agent import (
    AdaptiveLearningAgent
)

from agents.incident_report_agent import (
    IncidentReportAgent
)

from agents.firewall_agent import (
    FirewallAutomationAgent
)


# ==========================================
# CYBER DEFENSE ORCHESTRATOR
# ==========================================

class CyberDefenseOrchestrator:

    # ======================================
    # INITIALIZE ALL AGENTS
    # ======================================

    def __init__(self, persist_legacy_results=False, persist_feedback=False, generate_incident_reports=False):
        """Build the analysis pipeline without unsafe implicit file side effects.

        The Flask application persists user-owned results through ``NetworkStore``.
        Older JSON dashboards, feedback CSVs, and ad-hoc PDF exports can be
        enabled only by an explicit caller that owns their retention policy.
        """
        self.persist_legacy_results = persist_legacy_results
        self.generate_incident_reports = generate_incident_reports

        print("\n==========================================")
        print("INITIALIZING CYBER DEFENSE SYSTEM")
        print("==========================================")

        # Agent 1
        self.detection_agent = (
            ThreatDetectionAgent()
        )

        # Agent 2
        self.explainability_agent = (
            ExplainabilityAgent()
        )

        # Agent 3
        self.classification_agent = (
            AttackClassificationAgent()
        )

        # Agent 4
        self.risk_agent = (
            SeverityRiskAgent()
        )

        # Agent 5
        self.intelligence_agent = (
            ThreatIntelligenceAgent()
        )

        # Agent 6
        self.learning_agent = (
            AdaptiveLearningAgent(persist_feedback=persist_feedback)
        )

        # Agent 7
        self.report_agent = IncidentReportAgent() if generate_incident_reports else None

        # Agent 8
        self.firewall_agent = (
            FirewallAutomationAgent()
        )

        # ======================================
        # PROJECT DIRECTORIES
        # ======================================

        self.project_folder = os.path.dirname(
            os.path.abspath(__file__)
        )

        self.results_folder = os.path.join(
            self.project_folder,
            "results"
        )

        if self.persist_legacy_results:
            os.makedirs(self.results_folder, exist_ok=True)

        # ======================================
        # RESULT FILES
        # ======================================

        self.latest_result_file = os.path.join(
            self.results_folder,
            "latest_result.json"
        )

        self.history_file = os.path.join(
            self.results_folder,
            "analysis_history.json"
        )

        self.stats_file = os.path.join(
            self.results_folder,
            "dashboard_stats.json"
        )

        print(
            "\nAll AI agents initialized successfully!"
        )

        print(
            "\nCyber Defense System Ready!"
        )


    # ==========================================
    # MAIN ANALYSIS FUNCTION
    # ==========================================

    def analyze_network_traffic(
        self,
        network_data
    ):

        print(
            "\n=========================================="
        )

        print(
            "STARTING CYBERSECURITY ANALYSIS"
        )

        print(
            "=========================================="
        )


        # ======================================
        # EXTRACT LIVE TRAFFIC DATA
        # ======================================

        live_traffic = {

            "source_ip": network_data.get(
                "source_ip",
                "N/A"
            ),

            "destination_ip": network_data.get(
                "destination_ip",
                "N/A"
            ),

            "packet_size": network_data.get(
                "packet_size",
                0
            ),

            "protocol": network_data.get(
                "protocol",
                "N/A"
            ),

            "timestamp": network_data.get(
                "timestamp",
                datetime.now().isoformat()
            ),
            "user_id": network_data.get("_owner_id")

        }


        # ======================================
        # STEP 1: THREAT DETECTION
        # ======================================

        print(
            "\n[1/8] Running Threat Detection Agent..."
        )

        is_live_collector_observation = network_data.get("_input_schema") == "live-header-flow-v1"
        detection_result = (
            self.detection_agent.detect_live_flow(network_data)
            if is_live_collector_observation
            else self.detection_agent.detect_threat(network_data)
        )


        print(
            "Detection Result:",
            detection_result
        )

        # Live collection has a purpose-built binary screen, but it has no
        # compatible attack-category or explanation model.  Returning early
        # prevents a category, risk, or firewall recommendation from being
        # fabricated from unavailable full-flow features.
        if is_live_collector_observation:
            binary_review = "Review recommended" if detection_result["is_attack"] else "No review requested by the binary screen"
            return {
                "status": detection_result["display_label"],
                "timestamp": datetime.now().isoformat(),
                "detection": detection_result,
                "classification": {
                    "attack_type": "Not available for header-only live flow",
                    "confidence": 0,
                    "class_probabilities": {},
                    "availability": "A binary live-flow screen cannot determine an attack category.",
                },
                "explanation": {
                    "availability": "Feature summary only",
                    "explanation": "The model uses protocol, duration, total bytes, total packets, mean packet size, directional imbalance, and packet rate. It does not inspect payloads or identify an application/user.",
                },
                "risk_assessment": {
                    "risk_score": None,
                    "severity": "Not available",
                    "availability": "A category-based risk score is unavailable for a header-only binary screen.",
                    "review_status": binary_review,
                },
                "live_traffic": live_traffic,
            }


        # ======================================
        # NORMAL TRAFFIC
        # ======================================

        if not detection_result["is_attack"]:

            print(
                "\nNormal traffic detected."
            )


            final_result = {

                "status": "Normal",

                "timestamp":
                datetime.now().isoformat(),

                "detection":
                detection_result,

                "live_traffic":
                live_traffic

            }


            # SAVE RESULT
            if self.persist_legacy_results:
                self.save_result(final_result)


            return final_result


        # ======================================
        # STEP 2: ATTACK CLASSIFICATION
        # ======================================

        print(
            "\n[2/8] Running Attack Classification Agent..."
        )


        is_manual_observation = {"source_ip", "destination_ip", "packet_size", "protocol"}.issubset(network_data)
        is_raw_full_flow = self.detection_agent.is_raw_full_flow(network_data)
        # A manual or header-summary observation is not a full UNSW flow.  A
        # raw complete flow is transformed through the selected binary
        # detector's saved preprocessor before the separate category model sees
        # it; no absent flow fields are fabricated.
        if is_manual_observation:
            classification_result = {
                "attack_type": "Not available for manual input",
                "confidence": 0,
                "class_probabilities": {},
                "availability": "Manual input supports binary detection only.",
            }
        elif is_raw_full_flow:
            classification_result = self.classification_agent.classify_attack(
                self.detection_agent.auxiliary_features_for_raw_full_flow(network_data)
            )
        else:
            classification_result = self.classification_agent.classify_attack(network_data)


        print(
            "Attack Type:",
            classification_result.get(
                "attack_type",
                "Unknown"
            )

        )


        # ======================================
        # STEP 3: EXPLAINABILITY
        # ======================================

        print(
            "\n[3/8] Running Explainability Agent..."
        )


        if is_manual_observation:
            explanation_result = {
                "availability": "Not available for manual input",
                "explanation": "Confidence is from the binary manual detector; full-flow explanation is unavailable.",
            }
        elif is_raw_full_flow:
            # The existing SHAP explainer belongs to the legacy Random Forest,
            # not the selected full-flow XGBoost detector.  Do not present an
            # explanation for a different model as if it explained this result.
            explanation_result = {
                "availability": "Not available for the selected full-flow binary detector",
                "explanation": "The saved full-flow binary model is used for detection; no matching explanation artifact is currently loaded.",
            }
        else:
            explanation_result = self.explainability_agent.explain_prediction(network_data)


        print(
            "Explanation generated successfully!"
            if not explanation_result.get("availability", "").startswith("Not available")
            else "Explanation is unavailable for this input/model."
        )


        # ======================================
        # STEP 4: RISK ASSESSMENT
        # ======================================

        print(
            "\n[4/8] Running Severity & Risk Agent..."
        )


        risk_result = (

            self.risk_agent.calculate_risk(

                attack_type=classification_result.get(
                    "attack_type",
                    "Unknown"
                ),

                detection_confidence=detection_result.get(
                    "confidence",
                    0
                ),

                classification_confidence=classification_result.get(
                    "confidence",
                    0
                )

            )

        )


        print(
            "Risk Score:",
            risk_result.get(
                "risk_score",
                0
            )
        )


        print(
            "Severity:",
            risk_result.get(
                "severity",
                "UNKNOWN"
            )
        )


        # ======================================
        # STEP 5: THREAT INTELLIGENCE
        # ======================================

        print(
            "\n[5/8] Running Threat Intelligence Agent..."
        )


        intelligence_result = (

            self.intelligence_agent.get_intelligence(

                classification_result.get(
                    "attack_type",
                    "Unknown"
                )

            )

        )


        print(
            "MITRE Technique:",

            intelligence_result.get(
                "mitre_technique",
                "N/A"
            )

        )


        print(
            "Tactic:",

            intelligence_result.get(
                "tactic",
                "N/A"
            )

        )


        # ======================================
        # STEP 6: ADAPTIVE LEARNING
        # ======================================

        print(
            "\n[6/8] Running Adaptive Learning Agent..."
        )


        learning_result = (

            self.learning_agent.record_prediction(

                predicted_attack=classification_result.get(
                    "attack_type",
                    "Unknown"
                ),

                detection_confidence=detection_result.get(
                    "confidence",
                    0
                ),

                classification_confidence=classification_result.get(
                    "confidence",
                    0
                ),

                risk_score=risk_result.get(
                    "risk_score",
                    0
                ),

                severity=risk_result.get(
                    "severity",
                    "UNKNOWN"
                )

            )

        )


        print(
            "Prediction saved for future learning."
        )


        # ======================================
        # STEP 7: FIREWALL AUTOMATION
        # ======================================

        print(
            "\n[7/8] Running Firewall Automation Agent..."
        )


        firewall_result = (

            self.firewall_agent.take_action(

                risk_score=risk_result.get(
                    "risk_score",
                    0
                ),

                severity=risk_result.get(
                    "severity",
                    "UNKNOWN"
                ),

                attack_type=classification_result.get(
                    "attack_type",
                    "Unknown"
                ),
                source_ip=live_traffic["source_ip"],

            )

        )


        print(
            "Firewall Action:",

            firewall_result.get(
                "action",
                "N/A"
            )

        )


        print(
            "Firewall Response:",

            firewall_result.get(
                "message",
                "N/A"
            )

        )


        # ======================================
        # ADD SOURCE IP TO FIREWALL RESULT
        # ======================================

        firewall_result["source_ip"] = (

            live_traffic["source_ip"]

        )


        # ======================================
        # STEP 8: INCIDENT REPORT
        # ======================================

        print(
            "\n[8/8] Running Incident Report Agent..."
        )


        # ======================================
        # COMPLETE ANALYSIS RESULT
        # ======================================

        analysis_result = {

            "detection":
            detection_result,

            "classification":
            classification_result,

            "explanation":
            explanation_result,

            "risk_assessment":
            risk_result,

            "threat_intelligence":
            intelligence_result,

            "adaptive_learning":
            learning_result,

            "firewall_action":
            firewall_result

        }


        # ======================================
        # GENERATE PDF REPORT
        # ======================================

        report_path = None
        if self.generate_incident_reports and self.report_agent:
            report_path = self.report_agent.generate_report(analysis_result)


        LOGGER.info("Incident report generation enabled=%s", self.generate_incident_reports)


        # ======================================
        # FINAL RESULT
        # ======================================

        final_result = {

            "status":
            "Attack Detected",

            "timestamp":
            datetime.now().isoformat(),

            "detection":
            detection_result,

            "classification":
            classification_result,

            "explanation":
            explanation_result,

            "risk_assessment":
            risk_result,

            "threat_intelligence":
            intelligence_result,

            "adaptive_learning":
            learning_result,

            "firewall_action":
            firewall_result,

            "incident_report":
            report_path,

            "live_traffic":
            live_traffic

        }


        # ======================================
        # SAVE RESULT FOR DASHBOARD
        # ======================================

        if self.persist_legacy_results:
            self.save_result(final_result)


        return final_result


    # ==========================================
    # SAVE RESULT
    # ==========================================

    def save_result(

        self,

        result

    ):

        print(
            "\n========== SAVING DASHBOARD DATA =========="
        )


        try:

            # ==================================
            # SAVE LATEST RESULT
            # ==================================

            self._write_json_file(

                self.latest_result_file,

                result

            )


            # ==================================
            # UPDATE ANALYSIS HISTORY
            # ==================================

            history = self._read_json_file(

                self.history_file,

                []

            )


            if not isinstance(history, list):

                history = []


            # ==================================
            # CREATE HISTORY ENTRY
            # ==================================

            history_entry = {

                "user_id": result.get("live_traffic", {}).get("user_id"),

                "timestamp":
                result.get(
                    "timestamp",
                    datetime.now().isoformat()
                ),

                "status":
                result.get(
                    "status",
                    "Unknown"
                ),

                "source_ip":
                result.get(
                    "live_traffic",
                    {}
                ).get(
                    "source_ip",
                    "N/A"
                ),

                "destination_ip":
                result.get(
                    "live_traffic",
                    {}
                ).get(
                    "destination_ip",
                    "N/A"
                ),

                "protocol":
                result.get(
                    "live_traffic",
                    {}
                ).get(
                    "protocol",
                    "N/A"
                ),

                "packet_size":
                result.get(
                    "live_traffic",
                    {}
                ).get(
                    "packet_size",
                    0
                ),

                "prediction":
                result.get(
                    "detection",
                    {}
                ).get(
                    "prediction",
                    "N/A"
                ),

                "is_attack":
                result.get(
                    "detection",
                    {}
                ).get(
                    "is_attack",
                    False
                ),

                "detection_confidence":
                result.get(
                    "detection",
                    {}
                ).get(
                    "confidence",
                    0
                ),

                "attack_type":
                result.get(
                    "classification",
                    {}
                ).get(
                    "attack_type",
                    "Normal"
                ),

                "risk_score":
                result.get(
                    "risk_assessment",
                    {}
                ).get(
                    "risk_score",
                    0
                ),

                "severity":
                result.get(
                    "risk_assessment",
                    {}
                ).get(
                    "severity",
                    "NORMAL"
                ),

                "firewall_action":
                result.get(
                    "firewall_action",
                    {}
                ).get(
                    "action",
                    "NONE"
                ),

                "incident_report":
                result.get(
                    "incident_report",
                    "N/A"
                )

            }


            # ==================================
            # ADD NEWEST ENTRY
            # ==================================

            history.append(

                history_entry

            )


            # ==================================
            # KEEP LAST 1000 ANALYSES
            # ==================================

            history = history[-1000:]


            # ==================================
            # SAVE HISTORY
            # ==================================

            self._write_json_file(

                self.history_file,

                history

            )


            # ==================================
            # UPDATE STATISTICS
            # ==================================

            self.update_dashboard_statistics(

                history

            )


            print(
                "\nDashboard data saved successfully!"
            )


            print(
                "Latest Result:",
                self.latest_result_file
            )


            print(
                "History:",
                self.history_file
            )


            print(
                "Statistics:",
                self.stats_file
            )


        except Exception as error:

            print(
                "\nERROR SAVING DASHBOARD DATA:"
            )

            print(
                error
            )


    # ==========================================
    # UPDATE DASHBOARD STATISTICS
    # ==========================================

    def update_dashboard_statistics(

        self,

        history

    ):

        total_analyses = len(

            history

        )


        attack_count = sum(

            1

            for item in history

            if item.get(
                "is_attack",
                False
            )

        )


        normal_count = (

            total_analyses

            - attack_count

        )


        # ======================================
        # RISK SCORES
        # ======================================

        risk_scores = [

            float(

                item.get(
                    "risk_score",
                    0
                )

            )

            for item in history

            if item.get(
                "is_attack",
                False
            )

        ]


        if risk_scores:

            average_risk_score = round(

                sum(risk_scores)

                / len(risk_scores),

                2

            )

        else:

            average_risk_score = 0


        # ======================================
        # SEVERITY DISTRIBUTION
        # ======================================

        severity_distribution = {}


        for item in history:

            severity = item.get(

                "severity",

                "NORMAL"

            )


            severity_distribution[severity] = (

                severity_distribution.get(

                    severity,

                    0

                )

                + 1

            )


        # ======================================
        # ATTACK TYPE DISTRIBUTION
        # ======================================

        attack_type_distribution = {}


        for item in history:

            if item.get(

                "is_attack",

                False

            ):

                attack_type = item.get(

                    "attack_type",

                    "Unknown"

                )


                attack_type_distribution[attack_type] = (

                    attack_type_distribution.get(

                        attack_type,

                        0

                    )

                    + 1

                )


        # ======================================
        # FIREWALL ACTION DISTRIBUTION
        # ======================================

        firewall_action_distribution = {}


        for item in history:

            action = item.get(

                "firewall_action",

                "NONE"

            )


            firewall_action_distribution[action] = (

                firewall_action_distribution.get(

                    action,

                    0

                )

                + 1

            )


        # ======================================
        # ATTACK RATE
        # ======================================

        if total_analyses > 0:

            attack_rate = round(

                (

                    attack_count

                    / total_analyses

                )

                * 100,

                2

            )

        else:

            attack_rate = 0


        # ======================================
        # CURRENT SYSTEM STATISTICS
        # ======================================

        statistics = {

            "total_analyses":

            total_analyses,


            "attacks_detected":

            attack_count,


            "normal_traffic":

            normal_count,


            "attack_rate":

            attack_rate,


            "average_risk_score":

            average_risk_score,


            "severity_distribution":

            severity_distribution,


            "attack_type_distribution":

            attack_type_distribution,


            "firewall_action_distribution":

            firewall_action_distribution,


            "last_updated":

            datetime.now().isoformat()

        }


        # ======================================
        # SAVE STATISTICS
        # ======================================

        self._write_json_file(

            self.stats_file,

            statistics

        )


    # ==========================================
    # READ JSON FILE
    # ==========================================

    def _read_json_file(

        self,

        file_path,

        default_value

    ):

        try:

            if not os.path.exists(

                file_path

            ):

                return default_value


            with open(

                file_path,

                "r",

                encoding="utf-8"

            ) as file:

                return json.load(

                    file

                )


        except Exception as error:

            print(

                "Error reading file:",

                file_path

            )


            print(

                error

            )


            return default_value


    # ==========================================
    # WRITE JSON FILE
    # ==========================================

    def _write_json_file(

        self,

        file_path,

        data

    ):

        print(

            "\nWriting JSON file to:"

        )


        print(

            file_path

        )


        # ======================================
        # CONVERT TO JSON
        # ======================================

        json_data = json.dumps(

            data,

            indent=4,

            default=str

        )


        print(

            "\nJSON data generated."

        )


        print(

            "JSON data length:",

            len(json_data),

            "characters"

        )


        # ======================================
        # WRITE FILE
        # ======================================

        with open(

            file_path,

            "w",

            encoding="utf-8"

        ) as file:

            file.write(

                json_data

            )

            file.flush()

            os.fsync(

                file.fileno()

            )


        # ======================================
        # VERIFY FILE
        # ======================================

        file_size = os.path.getsize(

            file_path

        )


        print(

            "\nJSON file written successfully!"

        )


        print(

            "Saved file size:",

            file_size,

            "bytes"

        )


        with open(

            file_path,

            "r",

            encoding="utf-8"

        ) as file:

            saved_content = file.read()


        if len(saved_content) > 0:

            print(

                "\nJSON file contains data successfully!"

            )


            print(

                "Verified content length:",

                len(saved_content)

            )


        else:

            print(

                "\nERROR: JSON file is empty!"

            )


# ==========================================
# TEST COMPLETE SYSTEM
# ==========================================

if __name__ == "__main__":

    print(

        "Starting Multi-Agent Cyber Defense System..."

    )


    # ======================================
    # LOAD PROCESSED TEST DATA
    # ======================================

    test_data = pd.read_csv(

        "dataset/processed/X_test.csv"

    )


    # ======================================
    # USE FIRST TEST SAMPLE
    # ======================================

    sample = test_data.iloc[0].to_dict()


    # ======================================
    # INITIALIZE SYSTEM
    # ======================================

    system = CyberDefenseOrchestrator()


    # ======================================
    # ANALYZE SAMPLE
    # ======================================

    result = system.analyze_network_traffic(

        sample

    )


    # ======================================
    # DISPLAY FINAL RESULT
    # ======================================

    print(

        "\n\n=========================================="

    )


    print(

        "FINAL CYBERSECURITY ANALYSIS"

    )


    print(

        "=========================================="

    )


    # ======================================
    # DETECTION
    # ======================================

    print(

        "\nDetection:"

    )


    print(

        result.get(

            "detection",

            {}

        )

    )


    # ======================================
    # DISPLAY LIVE TRAFFIC
    # ======================================

    print(

        "\nLive Traffic:"

    )


    print(

        result.get(

            "live_traffic",

            {}

        )

    )


    # ======================================
    # ATTACK RESULTS
    # ======================================

    if result.get(

        "detection",

        {}

    ).get(

        "is_attack",

        False

    ):


        # ==================================
        # ATTACK CLASSIFICATION
        # ==================================

        print(

            "\nAttack Classification:"

        )


        print(

            result.get(

                "classification",

                {}

            )

        )


        # ==================================
        # RISK ASSESSMENT
        # ==================================

        print(

            "\nRisk Assessment:"

        )


        print(

            result.get(

                "risk_assessment",

                {}

            )

        )


        # ==================================
        # THREAT INTELLIGENCE
        # ==================================

        print(

            "\nThreat Intelligence:"

        )


        intelligence = result.get(

            "threat_intelligence",

            {}

        )


        print(

            "MITRE Technique:",

            intelligence.get(

                "mitre_technique",

                "N/A"

            )

        )


        print(

            "Technique Name:",

            intelligence.get(

                "technique_name",

                "N/A"

            )

        )


        print(

            "Tactic:",

            intelligence.get(

                "tactic",

                "N/A"

            )

        )


        # ==================================
        # MITIGATION
        # ==================================

        print(

            "\nRecommended Mitigation:"

        )


        for action in intelligence.get(

            "mitigation",

            []

        ):


            print(

                "-",

                action

            )


        # ==================================
        # ADAPTIVE LEARNING
        # ==================================

        print(

            "\nAdaptive Learning:"

        )


        print(

            result.get(

                "adaptive_learning",

                {}

            )

        )


        # ==================================
        # FIREWALL AUTOMATION
        # ==================================

        print(

            "\nFirewall Automation:"

        )


        firewall = result.get(

            "firewall_action",

            {}

        )


        print(

            "Action:",

            firewall.get(

                "action",

                "N/A"

            )

        )


        print(

            "Message:",

            firewall.get(

                "message",

                "N/A"

            )

        )


        print(

            "Source IP:",

            firewall.get(

                "source_ip",

                "N/A"

            )

        )


        print(

            "Simulation Mode:",

            firewall.get(

                "simulation_mode",

                "N/A"

            )

        )


        # ==================================
        # INCIDENT REPORT
        # ==================================

        print(

            "\nIncident Report:"

        )


        print(

            result.get(

                "incident_report",

                "N/A"

            )

        )


        # ==================================
        # EXPLANATION
        # ==================================

        print(

            "\nTop Explanatory Features:"

        )


        for feature in result.get(

            "explanation",

            {}

        ).get(

            "top_features",

            []

        ):


            print(

                feature.get(

                    "feature",

                    "Unknown"

                ),

                "→",

                round(

                    feature.get(

                        "importance",

                        0

                    ),

                    6

                )

            )
