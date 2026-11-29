"""CLI runner for deterministic triage, MCP/LLM replay triage, and drift evaluation."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any, Callable

from .comparator import compare_results
from .deterministic import DeterministicTriageEngine
from .enrichment import EnrichmentStore
from .llm_triage import McpClaudeTriageEngine
from .mcp_server import SocMcpServer
from .models import NormalizedAlert, TriageResult

DEFAULT_ALERTS = Path(__file__).resolve().parent.parent.parent / "samples" / "sample_alerts.json"


def _triage_each(
    triage: Callable[[NormalizedAlert], TriageResult],
    alerts: list[NormalizedAlert],
    engine: str,
    errors: list[dict[str, Any]],
) -> list[TriageResult]:
    """Triage every alert; a failure on one alert is recorded and the rest still run."""
    results: list[TriageResult] = []
    for alert in alerts:
        try:
            results.append(triage(alert))
        except Exception as exc:  # noqa: BLE001 - per-alert isolation is the point
            errors.append({"alert_id": alert.alert_id, "engine": engine, "error": f"{type(exc).__name__}: {exc}"})
    return results


def main() -> int:
    parser = argparse.ArgumentParser(description="Run dual alert triage and drift comparison.")
    parser.add_argument("--alerts", type=Path, default=DEFAULT_ALERTS, help="Path to normalized alerts JSON.")
    parser.add_argument(
        "--mode",
        choices=["deterministic", "dual"],
        default="dual",
        help="Run only deterministic engine or both engines with drift report.",
    )
    parser.add_argument("--live-claude", action="store_true", help="Call live Anthropic API instead of replay fixtures.")
    args = parser.parse_args()

    errors: list[dict[str, Any]] = []
    alerts: list[NormalizedAlert] = []
    seen: set[str] = set()
    for index, item in enumerate(json.loads(args.alerts.read_text(encoding="utf-8"))):
        try:
            alert = NormalizedAlert.from_dict(item)
            if alert.alert_id in seen:
                raise ValueError(f"duplicate alert_id {alert.alert_id} (first one kept)")
            seen.add(alert.alert_id)
            alerts.append(alert)
        except (KeyError, TypeError, ValueError, AttributeError) as exc:
            errors.append({"index": index, "engine": "input", "error": f"{type(exc).__name__}: {exc}"})

    store = EnrichmentStore()
    det_engine = DeterministicTriageEngine(enrichment=store)
    det_results = _triage_each(det_engine.triage, alerts, "deterministic-python", errors)

    if args.mode == "deterministic":
        print(json.dumps([r.to_dict() for r in det_results], indent=2))
    else:
        llm_engine = McpClaudeTriageEngine(mcp_server=SocMcpServer(alerts_path=args.alerts, enrichment=store))
        llm_results = _triage_each(
            lambda a: llm_engine.triage(a, use_live_api=args.live_claude), alerts, "mcp-claude", errors
        )
        output = {
            "deterministic_results": [r.to_dict() for r in det_results],
            "llm_results": [r.to_dict() for r in llm_results],
            "drift_report": compare_results(det_results, llm_results),
            "errors": errors,
        }
        print(json.dumps(output, indent=2))

    if errors:
        print(json.dumps({"errors": errors}, indent=2), file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
