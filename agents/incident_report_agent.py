from reportlab.lib.pagesizes import A4
from reportlab.platypus import (
    SimpleDocTemplate,
    Paragraph,
    Spacer,
    Table,
    TableStyle,
    PageBreak
)
from reportlab.lib import colors
from reportlab.lib.styles import getSampleStyleSheet
from reportlab.lib.enums import TA_CENTER
from reportlab.lib.units import inch

from datetime import datetime
import os
from pathlib import Path


PROJECT_ROOT = Path(__file__).resolve().parents[1]


class IncidentReportAgent:

    def __init__(self):

        print(
            "Starting Incident Report Agent..."
        )

        # Create reports folder
        os.makedirs(PROJECT_ROOT / "reports", exist_ok=True)

        # Load PDF styles
        self.styles = (
            getSampleStyleSheet()
        )

        # Custom title style
        self.title_style = (

            self.styles["Title"]

        )

        self.title_style.alignment = (
            TA_CENTER
        )

        print(
            "Incident Report Agent ready!"
        )


    def generate_report(

        self,

        analysis_result

    ):

        """
        Generate a PDF incident report
        from the complete AI analysis.
        """

        # Current timestamp
        timestamp = (

            datetime.now().strftime(

                "%Y%m%d_%H%M%S"

            )

        )


        # Report file name
        report_filename = PROJECT_ROOT / "reports" / f"incident_report_{timestamp}.pdf"


        # Create PDF document
        document = (

            SimpleDocTemplate(

                report_filename,

                pagesize=A4,

                rightMargin=40,

                leftMargin=40,

                topMargin=40,

                bottomMargin=40

            )

        )


        # Content container
        elements = []


        # ======================================
        # TITLE
        # ======================================

        elements.append(

            Paragraph(

                "CYBERSECURITY INCIDENT REPORT",

                self.title_style

            )

        )


        elements.append(

            Spacer(

                1,

                20

            )

        )


        # ======================================
        # REPORT INFORMATION
        # ======================================

        elements.append(

            Paragraph(

                "<b>Generated On:</b> "

                + datetime.now().strftime(

                    "%Y-%m-%d %H:%M:%S"

                ),

                self.styles["Normal"]

            )

        )


        elements.append(

            Spacer(

                1,

                15

            )

        )


        # ======================================
        # DETECTION INFORMATION
        # ======================================

        detection = (

            analysis_result.get(

                "detection",

                {}

            )

        )


        classification = (

            analysis_result.get(

                "classification",

                {}

            )

        )


        risk = (

            analysis_result.get(

                "risk_assessment",

                {}

            )

        )


        intelligence = (

            analysis_result.get(

                "threat_intelligence",

                {}

            )

        )


        explanation = (

            analysis_result.get(

                "explanation",

                {}

            )

        )


        # ======================================
        # INCIDENT SUMMARY
        # ======================================

        elements.append(

            Paragraph(

                "<b>1. INCIDENT SUMMARY</b>",

                self.styles["Heading2"]

            )

        )


        elements.append(

            Spacer(

                1,

                8

            )

        )


        summary_data = [

            [

                "Detection Status",

                detection.get(

                    "prediction",

                    "Unknown"

                )

            ],

            [

                "Detection Confidence",

                str(

                    detection.get(

                        "confidence",

                        "N/A"

                    )

                )

                + " %"

            ],

            [

                "Attack Type",

                classification.get(

                    "attack_type",

                    "Unknown"

                )

            ],

            [

                "Classification Confidence",

                str(

                    classification.get(

                        "confidence",

                        "N/A"

                    )

                )

                + " %"

            ],

            [

                "Risk Score",

                str(

                    risk.get(

                        "risk_score",

                        "N/A"

                    )

                )

                + " / 100"

            ],

            [

                "Severity",

                risk.get(

                    "severity",

                    "Unknown"

                )

            ]

        ]


        summary_table = Table(

            summary_data,

            colWidths=[

                2.5 * inch,

                3.5 * inch

            ]

        )


        summary_table.setStyle(

            TableStyle([

                (

                    "GRID",

                    (

                        0,

                        0

                    ),

                    (

                        -1,

                        -1

                    ),

                    0.5,

                    colors.grey

                ),

                (

                    "BACKGROUND",

                    (

                        0,

                        0

                    ),

                    (

                        0,

                        -1

                    ),

                    colors.lightgrey

                ),

                (

                    "VALIGN",

                    (

                        0,

                        0

                    ),

                    (

                        -1,

                        -1

                    ),

                    "MIDDLE"

                ),

                (

                    "PADDING",

                    (

                        0,

                        0

                    ),

                    (

                        -1,

                        -1

                    ),

                    8

                )

            ])

        )


        elements.append(

            summary_table

        )


        elements.append(

            Spacer(

                1,

                20

            )

        )


        # ======================================
        # MITRE ATT&CK INFORMATION
        # ======================================

        elements.append(

            Paragraph(

                "<b>2. MITRE ATT&CK INFORMATION</b>",

                self.styles["Heading2"]

            )

        )


        elements.append(

            Spacer(

                1,

                8

            )

        )


        mitre_data = [

            [

                "Technique ID",

                intelligence.get(

                    "mitre_technique",

                    "N/A"

                )

            ],

            [

                "Technique Name",

                intelligence.get(

                    "technique_name",

                    "N/A"

                )

            ],

            [

                "Tactic",

                intelligence.get(

                    "tactic",

                    "N/A"

                )

            ],

            [

                "Description",

                intelligence.get(

                    "description",

                    "N/A"

                )

            ]

        ]


        mitre_table = Table(

            mitre_data,

            colWidths=[

                2.5 * inch,

                3.5 * inch

            ]

        )


        mitre_table.setStyle(

            TableStyle([

                (

                    "GRID",

                    (

                        0,

                        0

                    ),

                    (

                        -1,

                        -1

                    ),

                    0.5,

                    colors.grey

                ),

                (

                    "BACKGROUND",

                    (

                        0,

                        0

                    ),

                    (

                        0,

                        -1

                    ),

                    colors.lightgrey

                ),

                (

                    "VALIGN",

                    (

                        0,

                        0

                    ),

                    (

                        -1,

                        -1

                    ),

                    "TOP"

                ),

                (

                    "PADDING",

                    (

                        0,

                        0

                    ),

                    (

                        -1,

                        -1

                    ),

                    8

                )

            ])

        )


        elements.append(

            mitre_table

        )


        elements.append(

            Spacer(

                1,

                20

            )

        )


        # ======================================
        # EXPLAINABLE AI
        # ======================================

        elements.append(

            Paragraph(

                "<b>3. EXPLAINABLE AI ANALYSIS</b>",

                self.styles["Heading2"]

            )

        )


        elements.append(

            Spacer(

                1,

                8

            )

        )


        elements.append(

            Paragraph(

                "The following features had the greatest influence "

                "on the AI prediction:",

                self.styles["Normal"]

            )

        )


        elements.append(

            Spacer(

                1,

                8

            )

        )


        feature_data = [

            [

                "Feature",

                "Importance"

            ]

        ]


        for feature in explanation.get(

            "top_features",

            []

        ):

            feature_data.append(

                [

                    str(

                        feature.get(

                            "feature",

                            "Unknown"

                        )

                    ),

                    str(

                        round(

                            feature.get(

                                "importance",

                                0

                            ),

                            6

                        )

                    )

                ]

            )


        feature_table = Table(

            feature_data,

            colWidths=[

                4 * inch,

                2 * inch

            ]

        )


        feature_table.setStyle(

            TableStyle([

                (

                    "GRID",

                    (

                        0,

                        0

                    ),

                    (

                        -1,

                        -1

                    ),

                    0.5,

                    colors.grey

                ),

                (

                    "BACKGROUND",

                    (

                        0,

                        0

                    ),

                    (

                        -1,

                        0

                    ),

                    colors.lightgrey

                ),

                (

                    "PADDING",

                    (

                        0,

                        0

                    ),

                    (

                        -1,

                        -1

                    ),

                    8

                )

            ])

        )


        elements.append(

            feature_table

        )


        elements.append(

            Spacer(

                1,

                20

            )

        )


        # ======================================
        # MITIGATION
        # ======================================

        elements.append(

            Paragraph(

                "<b>4. RECOMMENDED MITIGATION ACTIONS</b>",

                self.styles["Heading2"]

            )

        )


        elements.append(

            Spacer(

                1,

                8

            )

        )


        for action in intelligence.get(

            "mitigation",

            []

        ):

            elements.append(

                Paragraph(

                    "• "

                    + str(

                        action

                    ),

                    self.styles["Normal"]

                )

            )


            elements.append(

                Spacer(

                    1,

                    5

                )

            )


        elements.append(

            Spacer(

                1,

                20

            )

        )


        # ======================================
        # CVE INFORMATION
        # ======================================

        elements.append(

            Paragraph(

                "<b>5. CVE INFORMATION</b>",

                self.styles["Heading2"]

            )

        )


        elements.append(

            Spacer(

                1,

                8

            )

        )


        cve_examples = (

            intelligence.get(

                "cve_examples",

                []

            )

        )


        if cve_examples:

            for cve in cve_examples:

                elements.append(

                    Paragraph(

                        "• "

                        + str(

                            cve

                        ),

                        self.styles["Normal"]

                    )

                )

        else:

            elements.append(

                Paragraph(

                    "No specific CVE information "

                    "was identified for this event.",

                    self.styles["Normal"]

                )

            )


        elements.append(

            Spacer(

                1,

                20

            )


        )


        # ======================================
        # CONCLUSION
        # ======================================

        elements.append(

            Paragraph(

                "<b>6. CONCLUSION</b>",

                self.styles["Heading2"]

            )

        )


        elements.append(

            Spacer(

                1,

                8

            )

        )


        conclusion = (

            "The AI-powered cyber defense system detected "

            "and analyzed a potential "

            + str(

                classification.get(

                    "attack_type",

                    "cybersecurity"

                )

            )

            + " attack. The threat received a risk score of "

            + str(

                risk.get(

                    "risk_score",

                    "N/A"

                )

            )

            + " out of 100 and was classified as "

            + str(

                risk.get(

                    "severity",

                    "Unknown"

                )

            )

            + " severity. The system provided explainable "

            "AI insights, MITRE ATT&CK intelligence, and "

            "recommended mitigation actions."

        )


        elements.append(

            Paragraph(

                conclusion,

                self.styles["Normal"]

            )

        )


        # Build PDF

        document.build(

            elements

        )


        return report_filename


# ==========================================
# TEST INCIDENT REPORT AGENT
# ==========================================

if __name__ == "__main__":

    print(

        "Testing Incident Report Agent..."

    )


    # Sample analysis result
    # This matches the current system output

    sample_result = {

        "detection": {

            "prediction": "Attack",

            "is_attack": True,

            "confidence": 74.15

        },

        "classification": {

            "attack_type": "Fuzzers",

            "confidence": 72.67

        },

        "risk_assessment": {

            "risk_score": 56.31,

            "severity": "MEDIUM"

        },

        "threat_intelligence": {

            "mitre_technique": "T1499",

            "technique_name": (

                "Endpoint Denial of Service"

            ),

            "tactic": "Impact",

            "description": (

                "Fuzzing attacks send unexpected "

                "or malformed inputs to identify "

                "weaknesses or disrupt services."

            ),

            "cve_examples": [],

            "mitigation": [

                "Validate and sanitize input",

                "Monitor abnormal request patterns",

                "Use rate limiting"

            ]

        },

        "explanation": {

            "top_features": [

                {

                    "feature": "sttl",

                    "importance": 0.066407

                },

                {

                    "feature": "ct_state_ttl",

                    "importance": 0.043531

                },

                {

                    "feature": "smean",

                    "importance": 0.031204

                }

            ]

        }

    }


    # Create agent

    agent = (

        IncidentReportAgent()

    )


    # Generate report

    report_path = (

        agent.generate_report(

            sample_result

        )

    )


    print(

        "\n========== REPORT GENERATED =========="

    )


    print(

        "Report saved at:",

        report_path

    )
