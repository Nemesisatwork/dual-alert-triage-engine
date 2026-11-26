"""Local stdio JSON-RPC 2.0 MCP server exposing read-only SOC triage and thread-reply tools."""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

from .deterministic import DeterministicTriageEngine
from .enrichment import EnrichmentStore
from .guardrails import defang_text, sanitize_untrusted_text
from .models import NormalizedAlert

DEFAULT_ALERTS_PATH = Path(__file__).resolve().parent.parent.parent / "samples" / "sample_alerts.json"


class SocMcpServer:
    """Local Model Context Protocol server for Sentinel/XDR triage and deterministic baselines."""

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
        self._queue: list[str] = list(self.alerts.keys())
        self._in_flight: set[str] = set()
        self._processed: set[str] = set()
        self._posted_threads: list[dict[str, str]] = []

    def list_tools(self) -> list[dict[str, Any]]:
        return [
            {
                "name": "wait_for_next_incident",
                "description": "Receive the next queued incident ID or return idle status.",
                "inputSchema": {
                    "type": "object",
                    "properties": {"max_wait_seconds": {"type": "integer"}},
                },
            },
            {
                "name": "get_incident_details",
                "description": "Fetch normalized incident/alert details, asset context, and untrusted-text safety flags.",
                "inputSchema": {
                    "type": "object",
                    "properties": {"incident_id": {"type": "string"}},
                    "required": ["incident_id"],
                },
            },
            {
                "name": "run_kql",
                "description": "Run a read-only query against local normalized telemetry tables.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "query": {"type": "string"},
                        "timespan_hours": {"type": "integer"},
                    },
                    "required": ["query"],
                },
            },
            {
                "name": "post_analysis_to_thread",
                "description": "Post a sanitized, defanged analysis summary to the incident Teams thread (write-once per incident).",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "incident_id": {"type": "string"},
                        "analysis_markdown": {"type": "string"},
                    },
                    "required": ["incident_id", "analysis_markdown"],
                },
            },
            {
                "name": "abandon_incident",
                "description": "Release an in-flight incident lock back onto the queue for redelivery.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "incident_id": {"type": "string"},
                        "reason": {"type": "string"},
                    },
                    "required": ["incident_id"],
                },
            },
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
        if name == "wait_for_next_incident":
            if not self._queue:
                return {"status": "idle"}
            next_id = self._queue.pop(0)
            self._in_flight.add(next_id)
            return {"status": "received", "incident_id": next_id}

        if name == "get_incident_details":
            incident_id = str(arguments.get("incident_id", ""))
            alert = self.alerts.get(incident_id)
            if alert is None:
                return {"error": f"Unknown incident_id: {incident_id}"}
            clean_cmd, flagged = sanitize_untrusted_text(alert.command_line)
            return {
                "incident_id": incident_id,
                "alert": {**alert.__dict__, "command_line": clean_cmd},
                "asset": self.enrichment.lookup_asset(alert.host),
                "prompt_injection_flagged": flagged,
            }

        if name == "run_kql":
            query = str(arguments.get("query", "")).strip()
            lowered = query.lower()
            for forbidden in ("drop ", "delete ", "alter ", ".set ", ".append "):
                if forbidden in lowered:
                    return {"error": "Write or administrative commands are blocked in read-only KQL mode."}
            matching = [
                a.__dict__
                for a in self.alerts.values()
                if a.host.lower() in lowered or a.account.lower() in lowered or a.remote_ip in lowered or "*" in lowered or "take" in lowered
            ]
            return {"row_count": len(matching), "rows": matching}

        if name == "post_analysis_to_thread":
            incident_id = str(arguments.get("incident_id", ""))
            if incident_id in self._processed:
                return {"error": f"Duplicate write prevented: {incident_id} was already processed."}
            markdown = str(arguments.get("analysis_markdown", ""))
            sanitized, _ = sanitize_untrusted_text(markdown)
            defanged = defang_text(sanitized)
            self._in_flight.discard(incident_id)
            self._processed.add(incident_id)
            record = {"incident_id": incident_id, "posted_markdown": defanged}
            self._posted_threads.append(record)
            return {"status": "posted", **record}

        if name == "abandon_incident":
            incident_id = str(arguments.get("incident_id", ""))
            reason = str(arguments.get("reason", "unspecified"))
            if incident_id in self._in_flight:
                self._in_flight.remove(incident_id)
                self._queue.append(incident_id)
            return {"status": "abandoned", "incident_id": incident_id, "reason": reason}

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
                "serverInfo": {"name": "soc-mcp-triage-server", "version": "1.1.0"},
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
