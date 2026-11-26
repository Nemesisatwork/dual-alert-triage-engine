"""MCP-assisted LLM triage adapter (live API hook + offline replay fixture mode)."""

from __future__ import annotations

import json
import os
import urllib.request
from pathlib import Path
from typing import Any

from .mcp_server import SocMcpServer
from .models import NormalizedAlert, TriageResult

DEFAULT_SLA_MAP = {"High": 15, "Medium": 60, "Low": 240}
DEFAULT_REPLAY_PATH = Path(__file__).resolve().parent.parent.parent / "samples" / "sample_llm_responses.json"


class McpClaudeTriageEngine:
    """Executes alert root-cause analysis using MCP-gathered context and Claude (or replay fixtures)."""

    def __init__(
        self,
        mcp_server: SocMcpServer | None = None,
        replay_path: Path | None = None,
        api_key: str | None = None,
        model: str = "claude-sonnet-4-20250514",
    ) -> None:
        self.mcp = mcp_server or SocMcpServer()
        self.api_key = api_key if api_key is not None else os.getenv("ANTHROPIC_API_KEY", "")
        self.model = model
        self._replay: dict[str, dict[str, Any]] = {}
        r_path = replay_path or DEFAULT_REPLAY_PATH
        if r_path.exists():
            items = json.loads(r_path.read_text(encoding="utf-8"))
            self._replay = {item["alert_id"]: item for item in items}

    def _gather_mcp_bundle(self, alert: NormalizedAlert) -> dict[str, Any]:
        ioc = self.mcp.call_tool("lookup_ioc_reputation", {"ip": alert.remote_ip, "sha256": alert.file_sha256})
        playbooks = {
            tech: self.mcp.call_tool("get_mitre_playbook", {"technique_id": tech})
            for tech in alert.mitre_techniques
        }
        return {
            "alert": alert.__dict__,
            "asset": self.mcp.enrichment.lookup_asset(alert.host),
            "ioc_reputation": ioc,
            "mitre_playbooks": playbooks,
        }

    def _invoke_claude_api(self, bundle: dict[str, Any]) -> dict[str, Any]:
        prompt = (
            "You are a Tier 2 SOC analyst. Return strict JSON with keys: "
            "verdict (True Positive | Suspicious - Investigate | Benign Positive), "
            "severity (High | Medium | Low), confidence (0..1 float), "
            "mitre_techniques (list[str]), root_cause_summary (str), recommended_actions (list[str]).\n\n"
            f"Context:\n{json.dumps(bundle, indent=2)}"
        )
        body = json.dumps(
            {
                "model": self.model,
                "max_tokens": 600,
                "messages": [{"role": "user", "content": prompt}],
            }
        ).encode("utf-8")
        req = urllib.request.Request(
            "https://api.anthropic.com/v1/messages",
            data=body,
            headers={
                "x-api-key": self.api_key,
                "anthropic-version": "2023-06-01",
                "content-type": "application/json",
            },
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=30) as resp:
            raw = json.loads(resp.read().decode("utf-8"))
        text = raw["content"][0]["text"]
        return json.loads(text)

    def triage(self, alert: NormalizedAlert, use_live_api: bool = False) -> TriageResult:
        bundle = self._gather_mcp_bundle(alert)
        if use_live_api:
            if not self.api_key:
                raise RuntimeError("ANTHROPIC_API_KEY is required when use_live_api=True")
            parsed = self._invoke_claude_api(bundle)
            engine_name = f"mcp-claude:{self.model}"
        else:
            if alert.alert_id not in self._replay:
                raise KeyError(f"No offline replay entry for alert_id={alert.alert_id}")
            parsed = self._replay[alert.alert_id]
            engine_name = "mcp-claude-replay"

        severity = str(parsed["severity"])
        return TriageResult(
            alert_id=alert.alert_id,
            engine=engine_name,
            verdict=str(parsed["verdict"]),
            severity=severity,
            sla_minutes=DEFAULT_SLA_MAP.get(severity, 60),
            confidence=float(parsed["confidence"]),
            risk_score=int(round(float(parsed["confidence"]) * 100)),
            matched_signals=[f"mcp_ioc({bundle['ioc_reputation']['ip']['reputation']})"],
            mitre_techniques=[str(t) for t in parsed.get("mitre_techniques", alert.mitre_techniques)],
            root_cause_summary=str(parsed["root_cause_summary"]),
            recommended_actions=[str(a) for a in parsed.get("recommended_actions", [])],
        )
