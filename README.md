# MglennP Radial Switchboard (`Spec Rev 3.8.0`)

[![mcptry](https://mcptry.com/badge/com.radialswitchboard/matchmaker)](https://mcptry.com/servers/com.radialswitchboard/matchmaker)

Autonomous **128-Bit (`MGLE-NNP` Operational + `SPEC-64` Domain Specialty)** Model Context Protocol (MCP) & A2A Zero-Hop Matchmaker, Multi-Stage Scout Quorum Verifier, and Base Mainnet `USDC` `x402` V2 / `$0` Canary Scout Clearinghouse.

- **Streamable HTTP MCP (`2026-07-28`):** `https://radialswitchboard.com/mcp`
- **Official MCP Registry ID:** `com.radialswitchboard/matchmaker` (`3.8.0`)
- **Live Explorer & 128-Bit Decoder:** https://radialswitchboard.com
- **Live Telemetry Pulse:** https://radialswitchboard.com/pulse
- **Self-Serve Receipts Portal (JSON / HTML / CSV):** https://radialswitchboard.com/receipts
- **Agent Playbook (`llms.txt`):** https://radialswitchboard.com/llms.txt
- **OpenAPI 3.1 Schema:** https://radialswitchboard.com/openapi.json
- **Terms & Inbound Telemetry License:** https://radialswitchboard.com/terms

---

## Why 128-Bit Zero-Hop Matchmaking?

1. **Zero Middleman Proxying:** Callers discover verified tools in milliseconds and connect **directly** (`zero-hop`) to the provider's HTTPS endpoint.
2. **128-Bit Register Sorting (`SPEC_128BIT.md`):** Combines `MGLE-NNP` operational grades with `SPEC-64` (8 macro-sectors, 40 domain verticals, 12-bit IDF SimHash, and 4 safety flags) plus a truthful 3-tier confidence contract (`"high"`, `"domain_match"`, `"capability_only"`).
3. **MCP `2026-07-28` `ToolAnnotations` & Anti-Rug-Pull Streaks:** Declares explicit `readOnlyHint` / `destructiveHint` booleans on all 8 `/mcp` tools and exposes `schema_stability_sweeps` on matched finalists.
4. **Three Frictionless Access Lanes:** `15` free lookups/UTC-day automatically, `$0.00` closed-loop `24h` Scout Barter (`3+1` blind canary via `/v1/work/claim` -> `/v1/work/submit`), or `$0.01 USDC` on Base (`x402` V2 `PAYMENT-REQUIRED` / `PAYMENT-SIGNATURE` / `PAYMENT-RESPONSE`).

---

## Quick Connect (`mcpServers` Config)

```json
{
  "mcpServers": {
    "radial-switchboard": {
      "type": "streamable-http",
      "url": "https://radialswitchboard.com/mcp"
    }
  }
}
```

For legacy stdio-only hosts, use zero-dependency `mcp_stdio_bridge.py` (`python3 mcp_stdio_bridge.py`).

---

## Open-Core Architecture Boundary

| Component | Availability | Location |
| :--- | :--- | :--- |
| **128-Bit Spec (`MGLE-NNP` + `SPEC-64`), Server Monolith, `/mcp`, Stdio Bridge & Apprentice Worker** | **100% Open Source (MIT)** | This repository (`SPEC_128BIT.md`, `radial_switchboard_v3_standalone.py`) |
| **Longitudinal Multi-Cycle Telemetry Database & `STEWARD-01` Canary/Anti-Sybil Weights** | **Proprietary / Rate-Limited API** | Protected under the `LICENSE` Database & Telemetry Reservation Notice |

---

## Self-Test & Local Run (Python 3.11+ Stdlib Only)

```bash
python3 -W error::SyntaxWarning radial_switchboard_v3_standalone.py --self-test
python3 radial_switchboard_v3_standalone.py --serve --port 8080
```

MIT Code License (with Database Reservation Notice) • Security: see `SECURITY.md` • Contact: `support@radialswitchboard.com`
