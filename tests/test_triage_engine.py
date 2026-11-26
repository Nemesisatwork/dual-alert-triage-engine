"""Unit tests for deterministic triage, MCP JSON-RPC server, and drift comparator."""

from __future__ import annotations

import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))

from triage_engine import (
    DeterministicTriageEngine,
    McpClaudeTriageEngine,
    NormalizedAlert,
    SocMcpServer,
    TriageResult,
    compare_results,
)


class TestDualTriageEngine(unittest.TestCase):
    def setUp(self) -> None:
        raw = json.loads((ROOT / "samples" / "sample_alerts.json").read_text(encoding="utf-8"))
        self.alerts = [NormalizedAlert.from_dict(item) for item in raw]
        self.det = DeterministicTriageEngine()
        self.llm = McpClaudeTriageEngine()

    def test_deterministic_classifications(self) -> None:
        results = {a.alert_id: self.det.triage(a) for a in self.alerts}
        self.assertEqual(results["ALT-1001"].verdict, "True Positive")
        self.assertEqual(results["ALT-1001"].severity, "High")
        self.assertEqual(results["ALT-1002"].verdict, "Benign Positive")
        self.assertEqual(results["ALT-1002"].severity, "Low")
        self.assertEqual(results["ALT-1003"].verdict, "Suspicious - Investigate")
        self.assertEqual(results["ALT-1003"].severity, "Medium")

    def test_dual_engine_parity_on_samples(self) -> None:
        det_results = [self.det.triage(a) for a in self.alerts]
        llm_results = [self.llm.triage(a, use_live_api=False) for a in self.alerts]
        report = compare_results(det_results, llm_results)

        self.assertEqual(report["total_alerts"], 3)
        self.assertEqual(report["drift_count"], 0)
        self.assertEqual(report["parity_percent"], 100.0)

    def test_drift_detection_flags_mismatch(self) -> None:
        det = TriageResult(
            alert_id="ALT-X",
            engine="deterministic-python",
            verdict="True Positive",
            severity="High",
            sla_minutes=15,
            confidence=0.9,
            risk_score=90,
            matched_signals=[],
            mitre_techniques=["T1059.001"],
            root_cause_summary="",
            recommended_actions=[],
        )
        llm = TriageResult(
            alert_id="ALT-X",
            engine="mcp-claude",
            verdict="Suspicious - Investigate",
            severity="Medium",
            sla_minutes=60,
            confidence=0.7,
            risk_score=70,
            matched_signals=[],
            mitre_techniques=["T1059.001"],
            root_cause_summary="",
            recommended_actions=[],
        )
        report = compare_results([det], [llm])
        self.assertEqual(report["drift_count"], 1)
        self.assertEqual(report["parity_percent"], 0.0)

    def test_mcp_server_protocol_and_tools(self) -> None:
        server = SocMcpServer()
        init_resp = server.handle_request({"jsonrpc": "2.0", "id": 1, "method": "initialize"})
        self.assertEqual(init_resp["result"]["serverInfo"]["name"], "soc-mcp-triage-server")

        list_resp = server.handle_request({"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
        tool_names = {t["name"] for t in list_resp["result"]["tools"]}
        self.assertEqual(
            tool_names,
            {"get_alert_context", "lookup_ioc_reputation", "get_mitre_playbook", "run_deterministic_baseline"},
        )

        call_resp = server.handle_request(
            {
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {"name": "run_deterministic_baseline", "arguments": {"alert_id": "ALT-1001"}},
            }
        )
        payload = json.loads(call_resp["result"]["content"][0]["text"])
        self.assertEqual(payload["verdict"], "True Positive")


if __name__ == "__main__":
    unittest.main()
