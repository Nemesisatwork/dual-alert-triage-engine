# Dual AI (MCP) + Deterministic Python Alert Triage Engine

Two parallel triage engines operating on the exact same normalized security alert stream—combining a zero-dependency **deterministic Python scoring engine** with a **local Model Context Protocol (MCP) server** for tiered Claude root-cause analysis, double read-only guardrails, and automated drift evaluation.

---

## Architecture

```mermaid
flowchart TD
    A["Normalized SIEM/XDR Alert Stream / Queue"] --> B["Deterministic Python Engine"]
    A --> C["Local MCP Server (stdio JSON-RPC)"]
    C --> D["Tier 1 Entity Extraction + Defanging + Untrusted-Text Guard"]
    D --> E["Tier 2 Cross-Source Hunting (Read-Only KQL / IOC / MITRE)"]
    E --> F["Thread-Aware Teams Adaptive Card (Single Reply Write)"]
    B --> G["Drift & Parity Comparator"]
    E --> G
```

---

## Key Design Principles

- **Zero LLM Lock-In & Zero Cost Baseline:** The deterministic Python engine classifies alerts with explicit rule weights (`config/triage_rules.json`), producing repeatable verdicts and signal traces without external API dependencies.
- **Double Read-Only MCP Enforcement:** `SocMcpServer` exposes queue polling (`wait_for_next_incident`, `abandon_incident`), read-only investigation (`get_incident_details`, `run_kql`, `lookup_ioc_reputation`, `get_mitre_playbook`), and a single write-once thread reply (`post_analysis_to_thread`), paired with read-only Entra/Azure RBAC documented in [SECURITY_AND_RBAC.md](docs/SECURITY_AND_RBAC.md).
- **Tier 1 → Tier 2 Guardrails:** `guardrails.py` and `tiered_pipeline.py` defang public URLs/IPs (preserving internal RFC1918 IPs and hashes), sanitize prompt-injection strings inside untrusted alert fields, and prevent duplicate thread posts.
- **Drift Testing:** `comparator.py` compares verdict, severity, and MITRE ATT&CK parity between the deterministic baseline and LLM outputs.

---

## Repository Structure

```text
.
├── .github/workflows/ci.yml              # CI unit tests and CLI smoke run
├── config/triage_rules.json              # Tunable weights, thresholds, allowlists, and SLAs
├── data/
│   ├── assets.json                       # Synthetic asset criticality inventory
│   └── threat_intel.json                 # Synthetic IOC reputation lookup store
├── docs/SECURITY_AND_RBAC.md             # Double read-only RBAC and prompt-injection guardrails
├── samples/
│   ├── sample_alerts.json                # Normalized multi-SIEM/XDR alert fixtures
│   └── sample_llm_responses.json         # Offline replay fixtures for drift testing
├── src/triage_engine/
│   ├── cli.py                            # CLI runner (deterministic or dual parity mode)
│   ├── comparator.py                     # Verdict/severity/MITRE drift evaluator
│   ├── deterministic.py                  # Rule- and score-based Python triage engine
│   ├── enrichment.py                     # Shared IOC, asset, and MITRE enrichment store
│   ├── guardrails.py                     # Public IOC defanging and untrusted-text sanitization
│   ├── llm_triage.py                     # MCP-backed Claude adapter (live API + replay mode)
│   ├── mcp_server.py                     # Local stdio JSON-RPC 2.0 MCP server
│   ├── models.py                         # Shared NormalizedAlert and TriageResult dataclasses
│   └── tiered_pipeline.py                # Tier 1 handoff and sanitized Teams card builder
└── tests/test_triage_engine.py           # Unit tests for engines, guardrails, MCP server, and drift
```

---

## Quick Start

1. **Run unit tests (zero external dependencies required):**
   ```bash
   python -m unittest discover -s tests -v
   ```
2. **Run dual-engine comparison on sample alerts (offline replay mode):**
   ```bash
   python -m src.triage_engine.cli --mode dual
   ```
3. **Start the local MCP server over stdio:**
   ```bash
   python -m src.triage_engine.mcp_server
   ```
   *(Set `ANTHROPIC_API_KEY` and pass `--live-claude` to route live MCP bundles to Claude.)*

---

## License

Released under the [MIT License](LICENSE).
