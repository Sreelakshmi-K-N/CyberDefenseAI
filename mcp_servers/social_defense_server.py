"""MCP server exposing the social-defence investigation workflow.

This is a standard MCP stdio server for a trusted local MCP host.  It invokes
the same specialist evidence, URL-model, decision, and explanation agents as
the web application, without creating user records, reports, correlations, or
external network requests.
"""

from __future__ import annotations

import sys
from contextlib import redirect_stdout
from typing import Annotated, Any, Literal

from mcp.server import MCPServer
from mcp.types import ToolAnnotations
from pydantic import BaseModel, Field

from agents.social_intelligence.investigation_orchestrator import SocialInvestigationOrchestrator


class SocialSubmission(BaseModel):
    """Bounded, caller-provided evidence only; no platform collection occurs."""

    platform: Literal["instagram", "x", "facebook", "linkedin"]
    username_or_url: Annotated[str, Field(min_length=1, max_length=500)]
    username: Annotated[str, Field(max_length=128)] = ""
    bio: Annotated[str, Field(max_length=5_000)] = ""
    posts: Annotated[str, Field(max_length=5_000)] = ""
    url: Annotated[str, Field(max_length=2_048)] = ""
    followers: Annotated[int, Field(ge=0, le=10_000_000_000)] = 0
    following: Annotated[int, Field(ge=0, le=10_000_000_000)] = 0
    account_age_days: Annotated[int, Field(ge=0, le=100_000)] = 0
    default_profile_picture: bool = False


social_mcp = MCPServer(
    "CyberDefense Social Defence",
    version="1.0.0",
    description="Read-only social-media threat investigation based only on caller-provided evidence.",
)


@social_mcp.tool(
    name="social.investigate_submission",
    title="Investigate authorised social evidence",
    annotations=ToolAnnotations(read_only_hint=True, destructive_hint=False, idempotent_hint=True, open_world_hint=False),
)
def investigate_social_submission(submission: SocialSubmission) -> dict[str, Any]:
    """Run social-defence agents on provided evidence without scraping or external lookup.

    External reputation lookup, LLM-provider calls, platform collection, case
    persistence, correlation, report generation, alerts, and enforcement are
    all disabled in this MCP tool boundary.
    """
    payload = submission.model_dump()
    if payload["url"] and not payload["url"].lower().startswith(("http://", "https://")):
        raise ValueError("url must be a complete HTTP(S) URL when supplied")
    # Keep stdout protocol-clean if any existing agent emits a console message.
    with redirect_stdout(sys.stderr):
        return SocialInvestigationOrchestrator(
            correlate=lambda _: [],
            allow_external_reputation=False,
        ).analyse(payload)


@social_mcp.tool(
    name="social.capabilities",
    title="Describe social-defence MCP capabilities",
    annotations=ToolAnnotations(read_only_hint=True, destructive_hint=False, idempotent_hint=True, open_world_hint=False),
)
def social_capabilities() -> dict[str, Any]:
    """Describe the safety and data boundaries of the social MCP server."""
    return {
        "module": "social_media_defence",
        "transport": "MCP stdio",
        "evidence_scope": "caller-provided, bounded text, metadata, and optional HTTP(S) URL",
        "active_agents": [
            "SocialThreatIntelligenceEngine", "URLModelService", "SocialDecisionAgent", "EvidenceBoundLLMInvestigator",
        ],
        "side_effects": {
            "platform_scraping": False,
            "external_reputation_lookup": False,
            "llm_provider_call": False,
            "database_persistence": False,
            "report_generation": False,
            "email_alerting": False,
            "content_or_account_enforcement": False,
        },
        "notes": [
            "The result supports human review and is not proof of intent or identity.",
            "Cross-platform correlation is unavailable because the MCP server has no authenticated web-account context.",
        ],
    }


if __name__ == "__main__":
    social_mcp.run(transport="stdio")
