"""Minimal stdio JSON-RPC 2.0 MCP server exposing SOC triage tools."""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

from .deterministic import DeterministicTriageEngine
from .enrichment import EnrichmentStore
from .models import NormalizedAlert

DEFAULT_ALERTS_PATH = Path(__file__).resolve().parent.parent.parent / "samples" / "sample_alerts.json"


class SocMcpServer:
    """Local Model Context Protocol server for alert context, IOC, MITRE, and baseline tools."""

    PROTOCOL_VERSION = "2024-11-05"

    def __init__(
        self,
        alerts_path: Path | None = None,
        enrichment: EnrichmentStore | None = None,
    ) -> None:
        self.enrichment = enrichment or EnrichmentStore()
        self.deterministic = DeterministicTriageEngine(enrichment=self.enrichment)
        raw_alerts = json.loads((alerts_path or DEFAULT_ALERTS_PATH).read_text(encoding="utf-8"))
        self.alerts: dict[str, NormalizedAlert] = {
            item["alert_id"]: NormalizedAlert.from_dict(item) for item in raw_alerts
        }

    def list_tools(self) -> list[dict[str, Any]]:
        return [
            {
                "name": "get_alert_context",
                "description": "Retrieve normalized alert telemetry and asset metadata by alert_id.",
                "inputSchema": {
                    "type": "object",
                    "properties": {"alert_id": {"type": "string"}},
                    "required": ["alert_id"],
                },
            },
            {
                "name": "lookup_ioc_reputation",
                "description": "Check local threat-intel reputation for an IP address and/or SHA256 hash.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "ip": {"type": "string"},
                        "sha256": {"type": "string"},
                    },
                },
            },
            {
                "name": "get_mitre_playbook",
                "description": "Fetch MITRE ATT&CK technique context and recommended triage steps.",
                "inputSchema": {
                    "type": "object",
                    "properties": {"technique_id": {"type": "string"}},
                    "required": ["technique_id"],
                },
            },
            {
                "name": "run_deterministic_baseline",
                "description": "Run the deterministic Python triage baseline on an alert_id.",
                "inputSchema": {
                    "type": "object",
                    "properties": {"alert_id": {"type": "string"}},
                    "required": ["alert_id"],
                },
            },
        ]

    def call_tool(self, name: str, arguments: dict[str, Any]) -> dict[str, Any]:
        if name == "get_alert_context":
            alert_id = str(arguments.get("alert_id", ""))
            alert = self.alerts.get(alert_id)
            if alert is None:
                return {"error": f"Unknown alert_id: {alert_id}"}
            return {
                "alert": alert.__dict__,
                "asset": self.enrichment.lookup_asset(alert.host),
            }

        if name == "lookup_ioc_reputation":
            return self.enrichment.lookup_ioc(
                ip=str(arguments.get("ip", "")),
                sha256=str(arguments.get("sha256", "")),
            )

        if name == "get_mitre_playbook":
            return self.enrichment.get_mitre_playbook(str(arguments.get("technique_id", "")))

        if name == "run_deterministic_baseline":
            alert_id = str(arguments.get("alert_id", ""))
            alert = self.alerts.get(alert_id)
            if alert is None:
                return {"error": f"Unknown alert_id: {alert_id}"}
            return self.deterministic.triage(alert).to_dict()

        raise ValueError(f"Unsupported tool: {name}")

    def handle_request(self, request: dict[str, Any]) -> dict[str, Any] | None:
        req_id = request.get("id")
        method = request.get("method")
        params = request.get("params") or {}

        if method == "notifications/initialized":
            return None

        if method == "initialize":
            result = {
                "protocolVersion": self.PROTOCOL_VERSION,
                "capabilities": {"tools": {}},
                "serverInfo": {"name": "soc-mcp-triage-server", "version": "1.0.0"},
            }
            return {"jsonrpc": "2.0", "id": req_id, "result": result}

        if method == "tools/list":
            return {"jsonrpc": "2.0", "id": req_id, "result": {"tools": self.list_tools()}}

        if method == "tools/call":
            tool_name = str(params.get("name", ""))
            arguments = params.get("arguments") or {}
            try:
                payload = self.call_tool(tool_name, arguments)
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {
                        "content": [{"type": "text", "text": json.dumps(payload, indent=2)}],
                        "isError": "error" in payload,
                    },
                }
            except Exception as exc:
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "error": {"code": -32602, "message": str(exc)},
                }

        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "error": {"code": -32601, "message": f"Method not found: {method}"},
        }


def serve_stdio() -> None:
    server = SocMcpServer()
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        req = json.loads(line)
        resp = server.handle_request(req)
        if resp is not None:
            sys.stdout.write(json.dumps(resp) + "\n")
            sys.stdout.flush()


if __name__ == "__main__":
    serve_stdio()
