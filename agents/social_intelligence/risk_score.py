"""Aggregate detector evidence into a stable UI/API threat assessment."""

from .fake_account_detector import FakeAccountDetector
from .phishing_detector import PhishingDetector
from .scam_detector import ScamDetector
from .spam_detector import SpamDetector
from .cyber_threat_detector import CyberThreatDetector
from .url_detector import URLDetector
from .content_safety_detector import ContentSafetyDetector
from .impersonation_detector import ImpersonationDetector
from .malware_detector import MalwareDetector
from .fraudulent_job_detector import FraudulentJobDetector


class SocialThreatIntelligenceEngine:
    """Versioned deterministic social evidence; it does not claim ML confidence."""
    rule_set_version = "social-risk-indicators-v3"
    detectors = (
        FakeAccountDetector, PhishingDetector, ScamDetector, FraudulentJobDetector,
        SpamDetector, CyberThreatDetector, MalwareDetector, URLDetector,
        ContentSafetyDetector, ImpersonationDetector,
    )

    def analyse(self, data):
        findings = [detector().analyse(data) for detector in self.detectors]
        active = [item for item in findings if item["score"] > 0]
        # Scores are prioritisation signals, not probabilities. Limit the impact
        # of corroborating signals so related keyword modules cannot turn one
        # weak phrase into a critical result merely by overlapping.
        scores = sorted((int(item["score"]) for item in active), reverse=True)
        primary = scores[0] if scores else 0
        corroboration = sum(scores[1:3]) if len(scores) > 1 else 0
        risk = min(100, round(primary + corroboration * 0.25))
        level = "Safe" if risk == 0 else "Low" if risk < 30 else "Medium" if risk < 55 else "High" if risk < 80 else "Critical"
        categories = [item["category"] for item in active]
        explanations = [f"{item['module']}: {signal}" for item in active for signal in item["signals"]]
        action = {"Safe": "No immediate action. Continue normal monitoring.", "Low": "Verify the profile and avoid engaging with links until reviewed.", "Medium": "Treat as suspicious. Verify identity through an official channel and do not share credentials.", "High": "Do not interact with the account or URL. Report and block it after organisational review.", "Critical": "Escalate to the security team immediately. Preserve evidence and block access according to policy."}[level]
        return {
            "threat_level": level,
            "risk_score": risk,
            "confidence_score": None,
            "confidence_status": "Rule scores are prioritisation signals, not calibrated probabilities.",
            "rule_set_version": self.rule_set_version,
            "threat_category": ", ".join(categories) if categories else "No detected threat",
            "explanation": explanations or ["No configured threat indicators were detected."],
            "recommended_action": action,
            "modules": findings,
        }
