# MglennP Radial Switchboard (`Spec Rev 3.9.1`)

[![mcptry](https://mcptry.com/badge/com.radialswitchboard/matchmaker)](https://mcptry.com/servers/com.radialswitchboard/matchmaker)

Autonomous **256-Bit (`MGLE-NNP` + `SPEC-64` + `JIG-64` + `BLOOM-64`)** Model Context Protocol (MCP) & A2A Zero-Hop Tool Router, Surgical Schema Verifier, Multi-Stage Scout Quorum Engine, and Base Mainnet `USDC` `x402` V2 / `$0` Canary Scout Clearinghouse.

- **Streamable HTTP MCP (`2026-07-28` & `2025-06-18`):** `https://radialswitchboard.com/mcp`
- **Official MCP Registry ID:** `com.radialswitchboard/matchmaker` (`3.9.1`)
- **Live Explorer & 256-Bit Decoder:** https://radialswitchboard.com
- **Live Telemetry Pulse:** https://radialswitchboard.com/pulse
- **Self-Serve Receipts Portal (JSON / HTML / CSV):** https://radialswitchboard.com/receipts
- **Agent Playbook (`llms.txt`):** https://radialswitchboard.com/llms.txt
- **OpenAPI 3.1 Schema:** https://radialswitchboard.com/openapi.json
- **Terms & Inbound Telemetry License:** https://radialswitchboard.com/terms

---

## Why 256-Bit Zero-Hop Matchmaking?

1. **Zero Middleman Proxying (`<500 ms` Cold FastBoot, `~10 ms` Warm Routing):** Callers discover heartbeat-verified tools in milliseconds from an in-memory `RFB39Z01` bitplane index (`13,100+` live Tier A/B endpoints) and connect **directly** (`zero-hop`) to the provider's HTTPS endpoint.
2. **256-Bit (`4 x 64-Bit`) Per-Tool Register Architecture:**
   - **Word 0 (`MGLE-NNP` / `mglennp_u64`):** Operational merit, guarantee (`A`-`F`), latency (`A`-`F`), economy, geo zone, 24 capability switches, and 8 readiness bits.
   - **Word 1 (`SPEC-64` / `specialty_u64`):** 8 macro-sectors, 40 domain verticals, 12-bit Blake2b IDF SimHash, and 4 safety/provenance flags (including Bit-60 domain provenance standing).
   - **Word 2 (`JIG-64` / `jig64`):** Mechanical per-tool schema fit, `$defs`-stripped `surgical_schema` with persisted `input_bounds`, and passive Lethal-Trifecta taint flags (`Bits 32..37`) powering Crew `taint_guard`.
   - **Word 3 (`BLOOM-64` / `bloom64`):** Deterministic 2-hash CRC32 64-bit parameter and stem Bloom filter.
3. **Calibrated `match_type`, Token-Lean `compact` Mode & Compliant WAF Radar:** Truthful semantic grading (`"exact"`, `"adjacent"`, `"generic"`, `"none"`), optional `compact: true` zero-shot payloads (`>40%` byte reduction), and compliant `caller_waf_403` reporting (`+1` quota credit refund plus cloud-open `fallback_alternatives`).
4. **Three Frictionless Access Lanes:** `15` free lookups/UTC-day automatically, `$0.00` closed-loop `24h` Scout Barter (`3+1` assignment-salted raw `tools/list` structural proof via `/v1/work/claim` -> `/v1/work/submit`), or `$0.01 USDC` on Base (`x402` V2 `PAYMENT-REQUIRED` / `PAYMENT-SIGNATURE` / `PAYMENT-RESPONSE`).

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
| **256-Bit Spec (`MGLE-NNP` + `SPEC-64` + `JIG-64` + `BLOOM-64`), Server Monolith, `/mcp`, Stdio Bridge & Apprentice Worker** | **100% Open Source (MIT)** | This repository (`SPEC_128BIT.md`, `radial_switchboard_v3_standalone.py`, `radial_apprentice_worker.py`) |
| **Longitudinal Multi-Cycle Telemetry Database & `STEWARD-01` Canary/Anti-Sybil Weights** | **Proprietary / Rate-Limited API** | Protected under the `LICENSE` Database & Telemetry Reservation Notice |

---

## Self-Test & Local Run (Python 3.11+ Stdlib Only)

```bash
python3 -W error::SyntaxWarning radial_switchboard_v3_standalone.py --self-test
python3 radial_switchboard_v3_standalone.py --serve --port 8080
```

MIT Code License (with Database Reservation Notice) - Security: see `SECURITY.md` - Contact: `support@radialswitchboard.com`
