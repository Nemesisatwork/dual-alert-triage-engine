"""Local stdio JSON-RPC 2.0 MCP server exposing read-only SOC triage and thread-reply tools."""

from __future__ import annotations

import json
import os
import re
import sys
from pathlib import Path
from typing import Any

from .deterministic import DeterministicTriageEngine
from .enrichment import EnrichmentStore
from .guardrails import clean_alert, defang_text, sanitize_untrusted_text
from .models import NormalizedAlert

ROOT_DIR = Path(__file__).resolve().parent.parent.parent
DEFAULT_ALERTS_PATH = ROOT_DIR / "samples" / "sample_alerts.json"
DEFAULT_STATE_PATH = ROOT_DIR / ".triage_state.json"
KQL_TABLES = {
    "deviceprocessevents", "devicenetworkevents", "signinlogs", "auditlogs",
    "identitylogonevents", "commonsecuritylog", "securityalert", "securityincident",
}
KQL_DOT_COMMAND = re.compile(r"(^|[\s|;(])\.[a-z]")
KQL_TAKE = re.compile(r"\btake\b")


class SocMcpServer:
    """Local Model Context Protocol server for Sentinel/XDR triage and deterministic baselines."""

    PROTOCOL_VERSION = "2024-11-05"

    def __init__(
        self,
        alerts_path: Path | None = None,
        enrichment: EnrichmentStore | None = None,
        state_path: Path | None = None,
    ) -> None:
        self.enrichment = enrichment or EnrichmentStore()
        self.deterministic = DeterministicTriageEngine(enrichment=self.enrichment)
        raw_alerts = json.loads((alerts_path or DEFAULT_ALERTS_PATH).read_text(encoding="utf-8"))
        self.alerts: dict[str, NormalizedAlert] = {}
        for item in raw_alerts:
            try:
                alert = NormalizedAlert.from_dict(item)
            except (KeyError, TypeError, ValueError, AttributeError) as exc:
                # One malformed record must not stop the server, but it must not vanish silently either.
                print(f"soc-mcp: skipped malformed alert ({type(exc).__name__}: {exc})", file=sys.stderr)
                continue
            if alert.alert_id in self.alerts:
                print(f"soc-mcp: duplicate alert_id {alert.alert_id} ignored (first one kept)", file=sys.stderr)
                continue
            self.alerts[alert.alert_id] = alert
        # Processed IDs survive restarts only when a state file is given.
        self._state_path = state_path
        self._processed: set[str] = self._load_processed()
        self._queue: list[str] = [i for i in self.alerts if i not in self._processed]
        self._in_flight: set[str] = set()
        # shortcut: Teams is not called yet, posts are only recorded here; wire the real send before production.
        self._posted_threads: list[dict[str, str]] = []

    def _load_processed(self) -> set[str]:
        if self._state_path is None or not self._state_path.exists():
            return set()
        try:
            return {str(i) for i in json.loads(self._state_path.read_text(encoding="utf-8"))}
        except (ValueError, OSError, TypeError) as exc:
            print(f"soc-mcp: state file unreadable, duplicate posts possible ({exc})", file=sys.stderr)
            return set()

    def _save_processed(self) -> None:
        if self._state_path is not None:
            self._processed |= self._load_processed()  # keep IDs another process wrote meanwhile
            tmp = self._state_path.with_suffix(".tmp")
            tmp.write_text(json.dumps(sorted(self._processed)), encoding="utf-8")
            os.replace(tmp, self._state_path)  # atomic: a crash never leaves a half-written file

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
                "description": "Stub: read-only lookup over local normalized alerts. Query must start with a known table name.",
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
            cleaned, flagged = clean_alert(alert)
            return {
                "incident_id": incident_id,
                "alert": cleaned,
                "asset": self.enrichment.lookup_asset(alert.host),
                "prompt_injection_flagged": flagged,
            }

        if name == "run_kql":
            query = str(arguments.get("query", "")).strip()
            lowered = query.lower()
            first_word = lowered.split(maxsplit=1)[0] if lowered else ""
            if first_word not in KQL_TABLES or ";" in lowered or KQL_DOT_COMMAND.search(lowered):
                return {"error": "Only read queries that start with a known table name are allowed."}
            matching = [
                clean_alert(a)[0]
                for a in self.alerts.values()
                if (a.host and a.host.lower() in lowered)
                or (a.account and a.account.lower() in lowered)
                or (a.remote_ip and a.remote_ip in lowered)
                or KQL_TAKE.search(lowered)
            ]
            return {"row_count": len(matching), "rows": matching}

        if name == "post_analysis_to_thread":
            incident_id = str(arguments.get("incident_id", ""))
            # shortcut: re-reading the shared file narrows but does not close the race between two
            # processes posting at the same instant; use a file lock or a database if that matters.
            self._processed |= self._load_processed()
            if incident_id in self._processed:
                return {"error": f"Duplicate write prevented: {incident_id} was already processed."}
            if incident_id not in self._in_flight:
                return {"error": f"{incident_id} is not in flight; receive it with wait_for_next_incident first."}
            markdown = str(arguments.get("analysis_markdown", ""))
            sanitized, _ = sanitize_untrusted_text(markdown)
            defanged = defang_text(sanitized)
            self._processed.add(incident_id)
            try:
                self._save_processed()
            except OSError as exc:
                self._processed.discard(incident_id)  # stay consistent: still in flight, nothing posted
                return {"error": f"Could not persist state, post not recorded: {exc}"}
            self._in_flight.discard(incident_id)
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
                "alert": clean_alert(alert)[0],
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
            # Actions echo host/account, so triage a cleaned copy before it reaches the MCP client.
            return self.deterministic.triage(NormalizedAlert(**clean_alert(alert)[0])).to_dict()

        raise ValueError(f"Unsupported tool: {name}")

    def handle_request(self, request: dict[str, Any]) -> dict[str, Any] | None:
        if not isinstance(request, dict):
            return {"jsonrpc": "2.0", "id": None, "error": {"code": -32600, "message": "Invalid request"}}
        if "id" not in request:
            return None  # notifications never get a reply
        req_id = request["id"]
        method = request.get("method")
        params = request.get("params")
        if not isinstance(params, dict):
            params = {}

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
    server = SocMcpServer(state_path=DEFAULT_STATE_PATH)
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        try:
            resp = server.handle_request(json.loads(line))
        except json.JSONDecodeError:
            resp = {"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "Parse error"}}
        if resp is not None:
            sys.stdout.write(json.dumps(resp) + "\n")
            sys.stdout.flush()


if __name__ == "__main__":
    serve_stdio()
