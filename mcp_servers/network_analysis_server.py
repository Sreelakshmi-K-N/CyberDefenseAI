"""MCP server exposing the existing network-analysis agent workflow.

This server is an integration boundary for trusted MCP hosts.  It does not
start packet capture, persist dashboard data, generate a report, or enforce a
firewall action.  The existing orchestration remains the source of detection,
risk, intelligence, learning, and simulated response results.
"""

from __future__ import annotations

import ipaddress
import sys
from contextlib import redirect_stdout
from functools import lru_cache
from typing import Annotated, Any, Literal

from mcp.server import MCPServer
from mcp.types import ToolAnnotations
from pydantic import BaseModel, Field

from orchestrator import CyberDefenseOrchestrator


class NetworkObservation(BaseModel):
    """Strict, bounded manual-observation contract for an MCP host."""

    source_ip: Annotated[str, Field(min_length=3, max_length=45, description="IPv4 or IPv6 source address")]
    destination_ip: Annotated[str, Field(min_length=3, max_length=45, description="IPv4 or IPv6 destination address")]
    packet_size: Annotated[int, Field(ge=1, le=10_000_000, description="Observed packet size in bytes")]
    protocol: Literal["tcp", "udp", "icmp", "other"]


def _validated_observation(observation: NetworkObservation) -> dict[str, Any]:
    payload = observation.model_dump()
    for field in ("source_ip", "destination_ip"):
        try:
            ipaddress.ip_address(payload[field])
        except ValueError as error:
            raise ValueError(f"{field} must be a valid IPv4 or IPv6 address") from error
    return payload


@lru_cache(maxsize=1)
def _orchestrator() -> CyberDefenseOrchestrator:
    # The MCP interface is analysis-only.  These explicit flags protect
    # deployment data even when the server is launched by an external host.
    # MCP stdio reserves stdout for JSON-RPC. Existing agents use ordinary
    # console messages, so send those diagnostics to stderr instead.
    with redirect_stdout(sys.stderr):
        return CyberDefenseOrchestrator(
            persist_legacy_results=False,
            persist_feedback=False,
            generate_incident_reports=False,
        )


network_mcp = MCPServer(
    "CyberDefense Network Analysis",
    version="1.0.0",
    description="Read-only access to CyberDefense AI's manual network traffic analysis workflow.",
)


@network_mcp.tool(
    name="network.analyze_observation",
    title="Analyse a network observation",
    annotations=ToolAnnotations(read_only_hint=True, destructive_hint=False, idempotent_hint=True, open_world_hint=False),
)
def analyze_network_observation(observation: NetworkObservation) -> dict[str, Any]:
    """Run the existing multi-agent network analysis on one bounded observation.

    The result is advisory only. It cannot capture traffic, persist a result,
    generate an incident report, or change firewall state.
    """
    with redirect_stdout(sys.stderr):
        return _orchestrator().analyze_network_traffic(_validated_observation(observation))


@network_mcp.tool(
    name="network.capabilities",
    title="Describe network MCP capabilities",
    annotations=ToolAnnotations(read_only_hint=True, destructive_hint=False, idempotent_hint=True, open_world_hint=False),
)
def network_capabilities() -> dict[str, Any]:
    """Describe the safety boundary and analysis scope exposed through MCP."""
    return {
        "module": "network_traffic_analysis",
        "transport": "MCP stdio",
        "input_scope": "one manual four-field observation",
        "active_agents": [
            "ThreatDetectionAgent", "SeverityRiskAgent", "ThreatIntelligenceAgent",
            "AdaptiveLearningAgent", "FirewallAutomationAgent",
        ],
        "full_flow_agents_not_available_from_this_tool": ["AttackClassificationAgent", "ExplainabilityAgent"],
        "side_effects": {
            "packet_capture": False,
            "dashboard_persistence": False,
            "adaptive_feedback_persistence": False,
            "incident_report_generation": False,
            "firewall_enforcement": False,
        },
    }


if __name__ == "__main__":
    # Stdio is the safe default for local MCP hosts.  A controlled deployment
    # may choose ``streamable-http`` with the SDK's normal transport settings.
    network_mcp.run(transport="stdio")
