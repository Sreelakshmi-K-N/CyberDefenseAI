"""Evidence-aware final decision agent for social investigations.

The decision agent only prioritises analyst review.  It cannot block accounts,
contact platforms, or make an enforcement decision.
"""

from __future__ import annotations

from typing import Any


def _level(score: int) -> str:
    return "Safe" if score == 0 else "Low" if score < 30 else "Medium" if score < 55 else "High" if score < 80 else "Critical"


def _aggregate(scores: list[int]) -> int:
    """Use the same capped corroboration rule for one evidence family."""
    ordered = sorted((max(0, min(100, int(score))) for score in scores if score), reverse=True)
    if not ordered:
        return 0
    return min(100, round(ordered[0] + sum(ordered[1:3]) * 0.25))


class SocialDecisionAgent:
    """Combine independent evidence families without double-counting URL rules."""

    policy_version = "social-evidence-combination-v1"

    def decide(self, rule_result: dict[str, Any], model_predictions: list[dict[str, Any]], tool_results: list[dict[str, Any]]) -> dict[str, Any]:
        modules = rule_result.get("modules", [])
        content_rule_risk = _aggregate([
            int(module.get("score", 0) or 0)
            for module in modules if module.get("module") != "Suspicious URL"
        ])
        url_rule_risk = _aggregate([
            int(module.get("score", 0) or 0)
            for module in modules if module.get("module") == "Suspicious URL"
        ])
        model_risk = max((round(float(item.get("hybrid_probability", 0) or 0) * 100) for item in model_predictions if item.get("available")), default=0)
        # The hybrid model already contains URL-rule risk.  Treat both as one
        # family so an obfuscated URL cannot increase risk twice.
        url_intelligence_risk = max(url_rule_risk, model_risk)
        external_risk = max((
            int(item.get("risk_contribution", 0) or 0)
            for item in tool_results if item.get("external_service_contacted") is True
        ), default=0)
        components = {
            "content_rule_risk": content_rule_risk,
            "url_intelligence_risk": url_intelligence_risk,
            "external_reputation_risk": external_risk,
        }
        active = sorted((value for value in components.values() if value), reverse=True)
        primary = active[0] if active else 0
        # Independent families corroborate one another, but cannot turn a
        # cluster of low-confidence signals into a critical conclusion.
        corroboration = min(20, round(sum(active[1:]) * 0.20)) if len(active) > 1 else 0
        score = min(100, primary + corroboration)
        high_confidence_url = any(
            item.get("available") and item.get("prediction") == "phishing"
            for item in model_predictions
        )
        high_risk_structure = any(
            signal in {"obfuscated or punycode URL", "raw IP-address URL"}
            for module in modules for signal in module.get("signals", [])
        )
        mandatory_human_review = bool(high_confidence_url and high_risk_structure) or external_risk >= 55
        level = _level(score)
        if mandatory_human_review or score >= 80:
            action = "Escalate for human security review, preserve the submitted evidence, and do not open or share suspicious links. No automated blocking is performed."
        elif score >= 55:
            action = "Do not interact with the account or URL until a human reviewer verifies the evidence through an official channel."
        elif score >= 30:
            action = "Treat the content as suspicious and independently verify the sender, offer, and destination before engaging."
        else:
            action = "No immediate action is required. Continue monitoring and verify any material claim through an official channel."
        return {
            "risk_score": score,
            "threat_level": level,
            "recommended_action": action,
            "mandatory_human_review": mandatory_human_review,
            "scoring": {
                "policy_version": self.policy_version,
                "components": components,
                "primary_risk": primary,
                "independent_corroboration": corroboration,
                "note": "URL rules and the URL hybrid are one evidence family; only independent families corroborate the final priority.",
            },
        }
