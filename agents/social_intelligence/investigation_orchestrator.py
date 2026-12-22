"""Orchestrate deterministic social evidence, validated models, and tool calls."""

from __future__ import annotations

from typing import Any, Callable
from uuid import uuid4

from mcp_tools.social_investigation_tools import URLReputationTool

from .llm_investigator import EvidenceBoundLLMInvestigator
from .decision_agent import SocialDecisionAgent
from .risk_score import SocialThreatIntelligenceEngine
from .url_features import extract_urls
from .url_model import URLModelService
from .url_rules import url_rule_evidence


class SocialInvestigationOrchestrator:
    """A bounded social workflow; it never controls the network pipeline."""

    def __init__(
        self,
        model_service: URLModelService | None = None,
        reputation_tool: URLReputationTool | None = None,
        llm_investigator: EvidenceBoundLLMInvestigator | None = None,
        decision_agent: SocialDecisionAgent | None = None,
        allow_external_reputation: bool = False,
        correlate: Callable[[dict[str, Any]], list[dict[str, Any]]] | None = None,
    ):
        self.rules = SocialThreatIntelligenceEngine()
        self.models = model_service or URLModelService()
        self.reputation_tool = reputation_tool or URLReputationTool(allow_external=allow_external_reputation)
        self.llm = llm_investigator or EvidenceBoundLLMInvestigator()
        self.decision = decision_agent or SocialDecisionAgent()
        self.correlate = correlate or (lambda _: [])

    def analyse(self, data: dict[str, Any]) -> dict[str, Any]:
        case_id = "SOC-" + uuid4().hex[:12].upper()
        rule_result = self.rules.analyse(data)
        modules = rule_result.get("modules", [])
        urls = extract_urls(" ".join(str(data.get(key, "")) for key in ("posts", "bio", "url")))
        model_predictions = [self.models.predict(url, url_rule_evidence(url)[0]) for url in urls]
        tool_results = [self.reputation_tool.call({"url": url}) for url in urls]
        correlations = self.correlate({"case_id": case_id, "data": data, "urls": urls})

        available_predictions = [item for item in model_predictions if item.get("available")]
        decision = self.decision.decide(rule_result, model_predictions, tool_results)
        evidence = []
        for module in modules:
            for signal in module.get("signals", []):
                evidence.append({"id": "EV-" + uuid4().hex[:10].upper(), "kind": "rule", "source": module.get("module"), "signal": signal})
        for prediction in available_predictions:
            evidence.append({"id": "EV-" + uuid4().hex[:10].upper(), "kind": "model", "source": "validated_url_hybrid", "signal": prediction.get("prediction"), "url": prediction.get("url")})
            for signal in prediction.get("explanation", {}).get("signals", []):
                evidence.append({"id": "EV-" + uuid4().hex[:10].upper(), "kind": "model_input", "source": "validated_url_hybrid", "signal": signal, "url": prediction.get("url")})
        for tool in tool_results:
            for indicator in tool.get("indicators", []):
                evidence.append({"id": "EV-" + uuid4().hex[:10].upper(), "kind": "tool", "source": tool.get("tool"), "signal": indicator})

        llm = self.llm.investigate({
            "case_id": case_id,
            "findings": evidence,
            "model_predictions": model_predictions,
            "tool_results": tool_results,
            "correlations": correlations,
        })
        categories = list(dict.fromkeys([item["category"] for item in modules if item.get("score", 0) > 0]))
        if any(item.get("prediction") == "phishing" for item in available_predictions):
            categories.append("ML-supported Phishing URL")
        if not categories:
            categories = ["No detected threat"]
        model_status = self.models.status()
        confidence_status = "calibrated URL prediction available" if available_predictions else "rule evidence only; no calibrated URL prediction available"
        assessment_method = (
            "Validated Random Forest/XGBoost URL hybrid with deterministic rule evidence"
            if model_status.get("available") else
            "Deterministic rule evidence; validated URL model is unavailable"
        )
        return {
            **rule_result,
            "case_id": case_id,
            "risk_score": decision["risk_score"],
            "threat_level": decision["threat_level"],
            "recommended_action": decision["recommended_action"],
            "mandatory_human_review": decision["mandatory_human_review"],
            "scoring": decision["scoring"],
            "threat_category": ", ".join(categories),
            "confidence_score": round(max((item.get("hybrid_probability", 0) for item in available_predictions), default=0) * 100, 2) if available_predictions else None,
            "confidence_status": confidence_status,
            "assessment_method": assessment_method,
            "model_status": model_status,
            "model_predictions": model_predictions,
            "tool_results": tool_results,
            "evidence": evidence,
            "correlations": correlations,
            "llm_investigation": llm,
            "evidence_backed": bool(evidence),
        }
