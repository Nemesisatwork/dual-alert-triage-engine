"""Compare deterministic Python triage against MCP/LLM triage for drift and parity."""

from __future__ import annotations

from dataclasses import asdict, dataclass
from typing import Any

from .models import TriageResult


@dataclass(frozen=True)
class DriftRecord:
    alert_id: str
    verdict_match: bool
    severity_match: bool
    mitre_match: bool
    deterministic_verdict: str
    llm_verdict: str
    deterministic_severity: str
    llm_severity: str

    @property
    def has_drift(self) -> bool:
        return not (self.verdict_match and self.severity_match and self.mitre_match)


def compare_results(det_results: list[TriageResult], llm_results: list[TriageResult]) -> dict[str, Any]:
    """Produce a parity and drift summary across paired engine outputs."""
    llm_by_id = {r.alert_id: r for r in llm_results}
    records: list[DriftRecord] = []

    for det in det_results:
        llm = llm_by_id.get(det.alert_id)
        if llm is None:
            continue
        records.append(
            DriftRecord(
                alert_id=det.alert_id,
                verdict_match=(det.verdict == llm.verdict),
                severity_match=(det.severity == llm.severity),
                mitre_match=(set(det.mitre_techniques) == set(llm.mitre_techniques)),
                deterministic_verdict=det.verdict,
                llm_verdict=llm.verdict,
                deterministic_severity=det.severity,
                llm_severity=llm.severity,
            )
        )

    total = len(records)
    drifts = [r for r in records if r.has_drift]
    parity_pct = round(((total - len(drifts)) / total) * 100, 2) if total else 100.0

    return {
        "total_alerts": total,
        "exact_parity_count": total - len(drifts),
        "drift_count": len(drifts),
        "parity_percent": parity_pct,
        "comparisons": [asdict(r) for r in records],
    }
