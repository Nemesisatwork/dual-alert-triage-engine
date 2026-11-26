"""Local threat-intelligence, asset-criticality, and MITRE playbook enrichment."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

DEFAULT_DATA_DIR = Path(__file__).resolve().parent.parent.parent / "data"

MITRE_PLAYBOOKS: dict[str, dict[str, Any]] = {
    "T1059.001": {
        "name": "Command and Scripting Interpreter: PowerShell",
        "tactic": "Execution",
        "steps": [
            "Decode base64 or obfuscated script blocks if -EncodedCommand is present.",
            "Verify parent process lineage and user logon session.",
            "Capture PowerShell ScriptBlockLogging (Event ID 4104).",
        ],
    },
    "T1027": {
        "name": "Obfuscated Files or Information",
        "tactic": "Defense Evasion",
        "steps": [
            "Extract de-obfuscated payloads for IOC extraction.",
            "Check file write events immediately preceding execution.",
        ],
    },
    "T1105": {
        "name": "Ingress Tool Transfer",
        "tactic": "Command and Control",
        "steps": [
            "Inspect destination IP/URL reputation and DNS query history.",
            "Quarantine downloaded binaries and review SHA256 prevalence.",
        ],
    },
}


class EnrichmentStore:
    """Provides deterministic IOC, asset, and MITRE lookups for both engines."""

    def __init__(self, data_dir: Path | None = None) -> None:
        base = data_dir or DEFAULT_DATA_DIR
        self._ti = json.loads((base / "threat_intel.json").read_text(encoding="utf-8"))
        self._assets = json.loads((base / "assets.json").read_text(encoding="utf-8"))

    def lookup_ioc(self, ip: str = "", sha256: str = "") -> dict[str, Any]:
        ip_info = self._ti.get("ips", {}).get(ip) if ip else None
        hash_info = self._ti.get("hashes", {}).get(sha256) if sha256 else None
        return {
            "ip": ip_info or {"reputation": "unknown", "confidence": 0, "tags": []},
            "sha256": hash_info or {"reputation": "unknown", "confidence": 0, "tags": []},
        }

    def lookup_asset(self, host: str) -> dict[str, Any]:
        return self._assets.get(
            host,
            {"criticality": "standard", "owner_team": "Unassigned", "os": "Unknown"},
        )

    def get_mitre_playbook(self, technique_id: str) -> dict[str, Any]:
        return MITRE_PLAYBOOKS.get(
            technique_id,
            {
                "name": "General Technique Investigation",
                "tactic": "Unknown",
                "steps": ["Review raw telemetry and validate authorization with asset owner."],
            },
        )
