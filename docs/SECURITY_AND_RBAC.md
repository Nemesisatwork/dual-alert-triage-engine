# Security Architecture, RBAC & Guardrails

The MCP integration layer is designed so automated triage can investigate telemetry deeply while never altering production state without human sign-off.

## 1. Double Read-Only Enforcement

1. **Tool Surface:** Read-only investigation tools (`get_incident_details`, `run_kql`, `get_alert_context`, `lookup_ioc_reputation`, `get_mitre_playbook`, `run_deterministic_baseline`) have zero write paths to close incidents, isolate hosts, or disable accounts. The only outbound write tool is `post_analysis_to_thread`, which posts a single sanitized reply to the incident's Teams thread.
2. **Entra ID & Azure RBAC Scope:**

| Surface | Role / Permission | Purpose |
| --- | --- | --- |
| Azure RBAC (Workspace / RG) | `Microsoft Sentinel Reader` | Read incidents, alerts, and execute read-only KQL |
| Azure RBAC (Workspace) | `Log Analytics Reader` | Query `CommonSecurityLog`, `SigninLogs`, and `AuditLogs` |
| Microsoft Graph (Application) | `ThreatHunting.Read.All` | Query Defender XDR advanced hunting tables (`Device*`, `Identity*`) |
| Microsoft Graph (Application) | `SecurityIncident.Read.All`, `SecurityAlert.Read.All` | Read incident graph and evidence |

Do **not** grant `Microsoft Sentinel Responder` or `Microsoft Sentinel Contributor` to the triage identity.

## 2. Untrusted Incident Text & IOC Defanging

- **Prompt-Injection Defense:** Alert command lines and log fields are untrusted attacker-controlled strings. `guardrails.sanitize_untrusted_text()` flags and redacts a short list of known instruction phrases; it is a tripwire, not a complete defence. All alert text is cleaned before any MCP tool returns it or Claude sees it, and the live prompt marks it as untrusted data. The read-only RBAC above is the real protection.
- **Display Defanging:** Public IPv4 addresses and HTTP/HTTPS URLs are automatically defanged (`203[.]0[.]113[.]19`, `hxxps://...`), while internal RFC1918 addresses and SHA256 hashes remain intact for analyst pivoting.
- **Deduplication:** `post_analysis_to_thread` tracks processed incident IDs to prevent duplicate Teams notifications.
