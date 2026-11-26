"""CLI runner for deterministic triage, MCP/LLM replay triage, and drift evaluation."""

from __future__ import annotations

import argparse
import json
from pathlib import Path

from .comparator import compare_results
from .deterministic import DeterministicTriageEngine
from .llm_triage import McpClaudeTriageEngine
from .models import NormalizedAlert

DEFAULT_ALERTS = Path(__file__).resolve().parent.parent.parent / "samples" / "sample_alerts.json"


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

    raw_alerts = json.loads(args.alerts.read_text(encoding="utf-8"))
    alerts = [NormalizedAlert.from_dict(item) for item in raw_alerts]

    det_engine = DeterministicTriageEngine()
    det_results = [det_engine.triage(a) for a in alerts]

    if args.mode == "deterministic":
        print(json.dumps([r.to_dict() for r in det_results], indent=2))
        return 0

    llm_engine = McpClaudeTriageEngine()
    llm_results = [llm_engine.triage(a, use_live_api=args.live_claude) for a in alerts]
    drift_report = compare_results(det_results, llm_results)

    output = {
        "deterministic_results": [r.to_dict() for r in det_results],
        "llm_results": [r.to_dict() for r in llm_results],
        "drift_report": drift_report,
    }
    print(json.dumps(output, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
