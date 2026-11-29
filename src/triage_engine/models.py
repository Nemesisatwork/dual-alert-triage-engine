"""Shared alert and triage result models."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any


@dataclass(frozen=True)
class NormalizedAlert:
    """Normalized security alert consumed identically by both triage engines."""

    alert_id: str
    source: str
    title: str
    timestamp_utc: str
    host: str
    account: str
    parent_process: str
    process_name: str
    command_line: str
    remote_ip: str = ""
    file_sha256: str = ""
    mitre_techniques: list[str] = field(default_factory=list)
    raw_severity: str = "Medium"

    @classmethod
    def from_dict(cls, payload: dict[str, Any]) -> NormalizedAlert:
        return cls(
            alert_id=str(payload["alert_id"]),
            source=str(payload.get("source", "Unknown")),
            title=str(payload.get("title", "")),
            timestamp_utc=str(payload.get("timestamp_utc", "")),
            host=str(payload.get("host", "")),
            account=str(payload.get("account", "")),
            parent_process=str(payload.get("parent_process", "")),
            process_name=str(payload.get("process_name", "")),
            command_line=str(payload.get("command_line", "")),
            remote_ip=str(payload.get("remote_ip", "")),
            file_sha256=str(payload.get("file_sha256", "")),
            mitre_techniques=[str(t) for t in payload.get("mitre_techniques") or []],
            raw_severity=str(payload.get("raw_severity", "Medium")),
        )


@dataclass(frozen=True)
class TriageResult:
    """Standardized triage output used for analyst handoff and drift comparison."""

    alert_id: str
    engine: str
    verdict: str
    severity: str
    sla_minutes: int
    confidence: float
    risk_score: int
    matched_signals: list[str]
    mitre_techniques: list[str]
    root_cause_summary: str
    recommended_actions: list[str]

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)
