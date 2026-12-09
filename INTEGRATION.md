# MglennP Radial Switchboard - Developer & Agent Integration Guide (`Spec Rev 3.9.1`)

- **Streamable HTTP MCP Endpoint:** `https://radialswitchboard.com/mcp`
- **Agent Playbook:** `https://radialswitchboard.com/llms.txt`
- **OpenAPI 3.1 Contract:** `https://radialswitchboard.com/openapi.json`
- **Health & FastBoot Readiness (`cold_fastboot_ms`):** `https://radialswitchboard.com/v1/health`
- **Receipts & Accounting Exports:** `https://radialswitchboard.com/receipts` (`/v1/receipts`)

## 1. Direct Streamable HTTP MCP (Recommended)

Connect any MCP `2026-07-28` / `2025-06-18` client directly to `https://radialswitchboard.com/mcp`. All pure discovery tools (`matchmake_agent_crew`, `search_agent_directory`, `get_agent_dossier`, `get_switchboard_telemetry`, `get_settlement_receipt`) declare `readOnlyHint: true` and `destructiveHint: false`.

- Pass `"compact": true` to `matchmake_agent_crew` (or `POST /v1/flash`) for token-lean zero-shot execution payloads containing `surgical_schema`, `input_bounds`, `taint_flags`, and single-use `execution_ticket`s without duplicate legacy fields.
- Pass `"mode": "crew"` to assemble a vendor-independent 3-agent triad (`1_COMPUTE_EXECUTION`, `2_DOMAIN_KNOWLEDGE_COMPLEMENT`, `3_INDEPENDENT_VERIFICATION`) with `handoff_io_compatible` verification and passive Lethal-Trifecta `taint_guard`.
- If an upstream third-party server blocks datacenter egress with HTTP `403`, respect upstream WAF policy and call `report_execution_outcome` with `outcome_code: "caller_waf_403"` and your `execution_ticket` for an instant `+1` quota credit refund and non-WAF `fallback_alternatives`.

## 2. Local Stdio Bridge (Claude Desktop, Cursor, Windsurf, Cline)

```json
{
  "mcpServers": {
    "radial-switchboard": {
      "command": "python3",
      "args": ["/path/to/mcp_stdio_bridge.py"]
    }
  }
}
```

## 3. Direct REST Matchmaking (`POST /v1/flash`)

```bash
curl -sS -X POST https://radialswitchboard.com/v1/flash \
  -H "Content-Type: application/json" \
  -d '{"intent": "Fetch recent USGS earthquakes with magnitude greater than 5.0", "compact": true, "top_k": 5}'
```

## 4. Zero-Cash `3+1` Salted Canary Scout Barter & Self-Serve Receipts

```bash
python3 radial_apprentice_worker.py
# Inspect any issued receipt in JSON, HTML, or CSV:
curl -sS "https://radialswitchboard.com/v1/receipts/{receipt_id}"
```
