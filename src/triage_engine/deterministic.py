"""Deterministic, zero-AI Python alert triage engine."""

from __future__ import annotations

import json
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .enrichment import EnrichmentStore
from .models import NormalizedAlert, TriageResult

DEFAULT_RULES_PATH = Path(__file__).resolve().parent.parent.parent / "config" / "triage_rules.json"
ENCODED_PS_PATTERN = re.compile(r"-(?:enc|encodedcommand)\b", re.IGNORECASE)


class DeterministicTriageEngine:
    """Rule- and score-based triage engine with zero external LLM dependencies."""

    def __init__(
        self,
        rules_path: Path | None = None,
        enrichment: EnrichmentStore | None = None,
    ) -> None:
        path = rules_path or DEFAULT_RULES_PATH
        self.rules: dict[str, Any] = json.loads(path.read_text(encoding="utf-8"))
        self.enrichment = enrichment or EnrichmentStore()

    @staticmethod
    def _is_off_hours(timestamp_utc: str) -> bool:
        if not timestamp_utc:
            return False
        try:
            dt = datetime.fromisoformat(timestamp_utc.replace("Z", "+00:00"))
        except ValueError:
            return False
        # No zone means UTC, not the server's local time.
        dt = dt.replace(tzinfo=timezone.utc) if dt.tzinfo is None else dt.astimezone(timezone.utc)
        return dt.hour < 6 or dt.hour >= 22

    def triage(self, alert: NormalizedAlert) -> TriageResult:
        weights = self.rules["weights"]
        thresholds = self.rules["thresholds"]
        sla_map = self.rules["sla_minutes"]

        score = 0
        signals: list[str] = []

        ioc = self.enrichment.lookup_ioc(ip=alert.remote_ip, sha256=alert.file_sha256)
        ip_rep = ioc["ip"]["reputation"]
        hash_rep = ioc["sha256"]["reputation"]

        if ip_rep == "malicious" or hash_rep == "malicious":
            score += weights["malicious_ioc"]
            signals.append(f"malicious_ioc({alert.remote_ip or alert.file_sha256})")
        elif ip_rep == "suspicious" or hash_rep == "suspicious":
            score += weights["malicious_ioc"] // 2
            signals.append(f"suspicious_ioc({alert.remote_ip or alert.file_sha256})")

        pair = [alert.parent_process.lower(), alert.process_name.lower()]
        if pair in [[p.lower(), c.lower()] for p, c in self.rules["suspicious_parent_child_pairs"]]:
            score += weights["suspicious_process_chain"]
            signals.append(f"suspicious_lineage({pair[0]}->{pair[1]})")

        if ENCODED_PS_PATTERN.search(alert.command_line):
            score += weights["encoded_command"]
            signals.append("encoded_powershell_flag")

        # Attacker text can contain an allowlisted phrase, so the discount never applies to hostile alerts.
        hostile = bool(signals)

        asset = self.enrichment.lookup_asset(alert.host)
        if asset.get("criticality") in {"high", "critical"}:
            score += weights["critical_asset"]
            signals.append(f"asset_criticality({asset['criticality']})")

        if self._is_off_hours(alert.timestamp_utc):
            score += weights["off_hours_execution"]
            signals.append("off_hours_utc")

        cmd_lower = alert.command_line.lower()
        for allow_entry in ([] if hostile else self.rules["benign_command_allowlist"]):
            if allow_entry.lower() in cmd_lower:
                score += weights["known_benign_allowlist"]
                signals.append(f"allowlisted_command({allow_entry})")
                break

        bounded_score = max(0, min(100, score))

        if bounded_score >= thresholds["true_positive_min_score"]:
            verdict = "True Positive"
            severity = "High"
            confidence = round(min(0.99, 0.70 + (bounded_score - 70) / 100), 2)
            actions = [
                f"Contain or isolate host {alert.host} pending forensic review.",
                f"Revoke active sessions for account {alert.account}.",
            ]
            if alert.remote_ip:
                actions.append(f"Block outbound indicator {alert.remote_ip} and hunt for lateral peers.")
        elif bounded_score >= thresholds["suspicious_min_score"]:
            verdict = "Suspicious - Investigate"
            severity = "Medium"
            confidence = round(0.55 + (bounded_score - 35) / 150, 2)
            actions = [
                f"Verify authorization with asset owner ({asset.get('owner_team', 'Unassigned')}).",
                f"Inspect full process tree on {alert.host} around {alert.timestamp_utc}.",
            ]
        else:
            verdict = "Benign Positive"
            severity = "Low"
            confidence = 0.90 if any(s.startswith("allowlisted_") for s in signals) else 0.75
            actions = [
                "Close alert as Benign Positive and document matching allowlist rule.",
            ]

        summary = (
            f"Deterministic score {bounded_score}/100 on {alert.host} ({asset.get('criticality', 'standard')} asset) "
            f"from signals: {', '.join(signals) if signals else 'none'}."
        )

        return TriageResult(
            alert_id=alert.alert_id,
            engine="deterministic-python",
            verdict=verdict,
            severity=severity,
            sla_minutes=int(sla_map.get(severity, 60)),
            confidence=confidence,
            risk_score=bounded_score,
            matched_signals=signals,
            mitre_techniques=list(alert.mitre_techniques),
            root_cause_summary=summary,
            recommended_actions=actions,
        )
