"""Tier 1 -> Tier 2 structured handoff and sanitized Teams Adaptive Card output."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from .enrichment import EnrichmentStore
from .guardrails import defang_ip, defang_text, sanitize_untrusted_text
from .models import NormalizedAlert

FIVE_TIER_SEVERITY_COLORS = {
    "Information": "Default",
    "Low": "Good",
    "Medium": "Warning",
    "High": "Attention",
    "Very High": "Attention",
}


@dataclass(frozen=True)
class Tier1Handoff:
    """Compact structured entity & timeline handoff emitted by Tier 1 extraction."""

    alert_id: str
    timestamp_utc: str
    host: str
    account: str
    process_lineage: str
    defanged_remote_ip: str
    command_line_sanitized: str
    prompt_injection_flagged: bool
    recommended_tables: list[str]


def build_tier1_handoff(alert: NormalizedAlert) -> Tier1Handoff:
    """Extract normalized entities, sanitize untrusted text, and list joinable hunting tables."""
    clean_cmd, flagged = sanitize_untrusted_text(alert.command_line)
    clean_cmd = defang_text(clean_cmd)

    tables = ["DeviceProcessEvents", "DeviceNetworkEvents"]
    if alert.account:
        tables.extend(["SigninLogs", "AuditLogs", "IdentityLogonEvents"])
    if alert.remote_ip:
        tables.append("CommonSecurityLog")

    return Tier1Handoff(
        alert_id=alert.alert_id,
        timestamp_utc=alert.timestamp_utc,
        host=alert.host,
        account=alert.account,
        process_lineage=f"{alert.parent_process} -> {alert.process_name}",
        defanged_remote_ip=defang_ip(alert.remote_ip) if alert.remote_ip else "None",
        command_line_sanitized=clean_cmd,
        prompt_injection_flagged=flagged,
        recommended_tables=tables,
    )


def build_tiered_teams_card(
    handoff: Tier1Handoff,
    verdict: str,
    five_tier_severity: str,
    cross_source_correlations: list[dict[str, str]],
    recommended_actions: list[str],
    teams_thread_id: str = "",
    enrichment: EnrichmentStore | None = None,
) -> dict[str, Any]:
    """Assemble a single defanged Teams Adaptive Card combining Tier 1 + Tier 2 findings."""
    store = enrichment or EnrichmentStore()
    asset = store.lookup_asset(handoff.host)
    color = FIVE_TIER_SEVERITY_COLORS.get(five_tier_severity, "Default")

    correlation_lines = [
        f"- {defang_text(c.get('indicator', 'unknown'))}: "
        f"{defang_text(c.get('sources', 'unknown'))} -> {defang_text(c.get('outcome', 'unknown'))}"
        for c in cross_source_correlations
    ] or ["- Single-source telemetry only."]
    actions_text = "\n".join(f"- {defang_text(a)}" for a in recommended_actions)

    card_body: list[dict[str, Any]] = [
        {
            "type": "TextBlock",
            "size": "Medium",
            "weight": "Bolder",
            "color": color,
            "wrap": True,
            "text": defang_text(f"[{five_tier_severity}] {handoff.alert_id}: {verdict}"),
        },
        {
            "type": "FactSet",
            "facts": [
                {
                    "title": "Host / Criticality",
                    "value": defang_text(f"{handoff.host} ({asset.get('criticality', 'standard')})"),
                },
                {"title": "Account", "value": defang_text(handoff.account) or "None"},
                {"title": "Lineage", "value": defang_text(handoff.process_lineage)},
                {"title": "Remote IP (Defanged)", "value": handoff.defanged_remote_ip},
                {"title": "Tables Checked", "value": ", ".join(handoff.recommended_tables)},
                {"title": "Injection Guard", "value": "Flagged & Neutralized" if handoff.prompt_injection_flagged else "Clean"},
            ],
        },
        {
            "type": "TextBlock",
            "wrap": True,
            "text": "Cross-Source Correlation:\n" + "\n".join(correlation_lines),
        },
        {
            "type": "TextBlock",
            "wrap": True,
            "text": "Recommended Analyst Actions (Human-in-the-Loop):\n" + actions_text,
        },
    ]

    payload: dict[str, Any] = {
        "type": "message",
        "attachments": [
            {
                "contentType": "application/vnd.microsoft.card.adaptive",
                "content": {
                    "$schema": "http://adaptivecards.io/schemas/adaptive-card.json",
                    "type": "AdaptiveCard",
                    "version": "1.4",
                    "body": card_body,
                },
            }
        ],
    }
    if teams_thread_id:
        payload["replyToMessageId"] = teams_thread_id
    return payload
