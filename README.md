# Dual AI (MCP) + Deterministic Python Alert Triage Engine

Two parallel triage engines operating on the exact same normalized security alert stream—combining a zero-dependency **deterministic Python scoring engine** with a **local Model Context Protocol (MCP) server** for Claude-assisted root-cause analysis and automated drift evaluation.

---

## Architecture

```mermaid
flowchart TD
    A["Normalized SIEM/XDR Alert Stream"] --> B["Deterministic Python Engine"]
    A --> C["Local MCP Server (stdio JSON-RPC)"]
    C --> D["IOC / Asset / MITRE Enrichment"]
    D --> E["Claude Root-Cause Analysis Adapter"]
    B --> F["Drift & Parity Comparator"]
    E --> F
    F --> G["Triage Verdict + SLA + Containment Playbook"]
```

---

## Why Dual Engines?

- **Zero LLM Lock-In & Zero Cost Baseline:** The deterministic Python engine classifies alerts with explicit rule weights (`config/triage_rules.json`), producing repeatable verdicts and signal traces even without external API access.
- **Structured AI Context via MCP:** `SocMcpServer` exposes `get_alert_context`, `lookup_ioc_reputation`, `get_mitre_playbook`, and `run_deterministic_baseline` over stdio JSON-RPC 2.0.
- **Drift Testing:** `comparator.py` continuously checks verdict, severity, and MITRE ATT&CK parity between the deterministic baseline and LLM outputs.

---

## Repository Structure

```text
.
├── .github/workflows/ci.yml              # CI unit tests and CLI smoke run
├── config/triage_rules.json              # Tunable weights, thresholds, allowlists, and SLAs
├── data/
│   ├── assets.json                       # Synthetic asset criticality inventory
│   └── threat_intel.json                 # Synthetic IOC reputation lookup store
├── samples/
│   ├── sample_alerts.json                # Normalized multi-SIEM/XDR alert fixtures
│   └── sample_llm_responses.json         # Offline replay fixtures for drift testing
├── src/triage_engine/
│   ├── cli.py                            # CLI runner (deterministic or dual parity mode)
│   ├── comparator.py                     # Verdict/severity/MITRE drift evaluator
│   ├── deterministic.py                  # Rule- and score-based Python triage engine
│   ├── enrichment.py                     # Shared IOC, asset, and MITRE enrichment store
│   ├── llm_triage.py                     # MCP-backed Claude adapter (live API + replay mode)
│   ├── mcp_server.py                     # Local stdio JSON-RPC 2.0 MCP server
│   └── models.py                         # Shared NormalizedAlert and TriageResult dataclasses
└── tests/test_triage_engine.py           # Unit tests for both engines, MCP server, and drift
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
3. **Run deterministic-only mode:**
   ```bash
   python -m src.triage_engine.cli --mode deterministic
   ```
4. **Start the local MCP server over stdio:**
   ```bash
   python -m src.triage_engine.mcp_server
   ```
   *(Set `ANTHROPIC_API_KEY` and pass `--live-claude` to route live MCP bundles to Claude.)*
