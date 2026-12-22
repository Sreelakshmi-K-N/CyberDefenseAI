"""Evidence-bound LLM interface for social investigations.

No provider is invoked by default. This keeps an LLM from becoming a source of
unattributed detections or an accidental network dependency.
"""

from __future__ import annotations

import os
from typing import Any, Protocol


class EvidenceLLMClient(Protocol):
    def investigate(self, evidence: dict[str, Any]) -> dict[str, Any]: ...


class EvidenceBoundLLMInvestigator:
    """Use an injected, approved client only for cited explanation and triage."""

    def __init__(self, client: EvidenceLLMClient | None = None):
        self.client = client

    def investigate(self, evidence: dict[str, Any]) -> dict[str, Any]:
        if self.client is None:
            return {
                "status": "not_configured",
                "provider": None,
                "explanation": "No LLM provider is configured; the assessment contains deterministic evidence only.",
                "evidence_ids": [],
                "enforcement_authority": "none",
            }
        # Do not pass full free-text content to a provider unless a deployment
        # supplies a client that enforces its approved redaction policy.
        approved = {
            "case_id": evidence.get("case_id"),
            "findings": evidence.get("findings", []),
            "model_predictions": evidence.get("model_predictions", []),
            "tool_results": evidence.get("tool_results", []),
            "correlations": evidence.get("correlations", []),
        }
        result = self.client.investigate(approved)
        if not isinstance(result, dict):
            return {
                "status": "invalid_provider_response",
                "provider": type(self.client).__name__,
                "explanation": "The configured LLM returned an invalid response; no LLM conclusion was used.",
                "evidence_ids": [],
                "enforcement_authority": "none",
            }
        cited = [str(item) for item in result.get("evidence_ids", []) if str(item)]
        return {
            "status": "available",
            "provider": type(self.client).__name__,
            "explanation": str(result.get("explanation", ""))[:4000],
            "evidence_ids": cited,
            "enforcement_authority": "none",
        }
