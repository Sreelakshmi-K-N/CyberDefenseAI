# CyberDefense MCP servers

The project now exposes genuine Model Context Protocol (MCP) tool servers for
both analysis modules. They use the official Python MCP SDK and its standard
stdio transport, so a compatible host can discover tools with `tools/list` and
invoke them through `tools/call`.

They are deliberately separate from the Flask dashboard. A host launches each
server as a local subprocess; no public unauthenticated MCP HTTP endpoint is
started by this project.

## Network traffic analysis

Launch command:

```text
python -m mcp_servers.network_analysis_server
```

Tools:

- `network.analyze_observation`: runs the existing multi-agent manual
  observation workflow with persistence, report generation, packet capture,
  feedback persistence, and firewall enforcement disabled.
- `network.capabilities`: returns the agent and safety boundary metadata.

## Social media defence

Launch command:

```text
python -m mcp_servers.social_defense_server
```

Tools:

- `social.investigate_submission`: runs the existing evidence, URL-model, and
  decision agents on bounded caller-provided evidence only.
- `social.capabilities`: returns the agent and safety boundary metadata.

The social MCP server performs no platform scraping, external reputation
lookup, LLM-provider request, database persistence, report generation, email
alert, user correlation, or enforcement.

## Host configuration

Register the appropriate command in an MCP-capable host's local-server
configuration. Give the process only the environment variables it needs. In
particular, do not supply `VIRUSTOTAL_API_KEY` to the social MCP process: this
MCP server intentionally operates offline.

Use the authenticated Flask application for user-owned history, reports,
consent-controlled enrichment, feedback, and administration. Use these MCP
servers for safe, interoperable, read-only agent analysis.
