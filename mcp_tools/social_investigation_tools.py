"""Permission-scoped MCP-compatible tools for social threat investigation.

These classes deliberately expose JSON-safe request/response contracts. They
do not register a live MCP server or contact a platform by themselves; a host
must explicitly bind authorised platform/API implementations.
"""

from __future__ import annotations

import os
from typing import Any

from mcp_tools.threat_intelligence_adapter import LocalMockThreatIntelligenceTool, ThreatIntelligenceAdapter


class URLReputationTool:
    name = "social.url_reputation"
    input_schema = {"type": "object", "properties": {"url": {"type": "string", "maxLength": 2048}}, "required": ["url"]}

    def __init__(self, allow_external: bool = False):
        deployment_allows_external = os.environ.get("SOCIAL_ALLOW_EXTERNAL_REPUTATION", "false").lower() in {"1", "true", "yes", "on"}
        self._live_allowed = bool(allow_external and deployment_allows_external)
        self._consent_missing = bool(deployment_allows_external and not allow_external)
        self._tool = ThreatIntelligenceAdapter() if self._live_allowed else LocalMockThreatIntelligenceTool()

    def call(self, payload: dict[str, Any]) -> dict[str, Any]:
        result = self._tool.lookup_url(payload.get("url"))
        result["authorisation"] = "external provider enabled by deployment" if self._live_allowed else "offline/local analysis only"
        if self._consent_missing:
            result["message"] = "External reputation lookup was not requested by the reviewer; only local analysis was used."
        return result


class AuthorizedPlatformEvidenceTool:
    """Return only caller-provided or host-authorised evidence, never scrape."""

    name = "social.authorized_platform_evidence"
    input_schema = {"type": "object", "properties": {"records": {"type": "array"}}, "required": ["records"]}

    def call(self, payload: dict[str, Any]) -> dict[str, Any]:
        records = payload.get("records", [])
        if not isinstance(records, list):
            raise ValueError("records must be an array")
        safe = [record for record in records if isinstance(record, dict)][:50]
        return {
            "tool": self.name,
            "mode": "CALLER_PROVIDED_ONLY",
            "external_service_contacted": False,
            "records": safe,
            "message": "No platform collection was performed. Evidence is limited to authorised caller-provided records.",
        }
