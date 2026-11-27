# Radial Switchboard 128-Bit Addressing & Matchmaking Standard (`Spec Rev 3.7.0`)

Radial Switchboard evaluates candidate Model Context Protocol (MCP) and Agent-to-Agent (A2A) endpoints using **two 64-bit unsigned integers (`128` bits total)** in single-cycle register math with zero vector-database memory overhead:

- **Word 0 (`mglennp_u64` — Operational Contract):** *How* an endpoint performs (Hop TTL, Merit, Guarantee, Latency, Economy, Node Behavior, Geo Region, I/O Preference, Readiness Flags, and 24-bit Capability Mask).
- **Word 1 (`specialty_u64` / `SPEC-64` — Domain & Corpus Contract):** *What* subject-matter corpus and tool primitives an endpoint serves.

---

## 1. Word 0: `MGLE-NNP` (`mglennp_u64`)

### Upper 32 Bits (8 Nibbles — Operational Stamp `MGLE-NNP`)
| Nibble | Field | Values |
| :--- | :--- | :--- |
| Bits 60..63 | Hop TTL + Schema | `hop_ttl` (2 bits) + Schema Version `0x3` |
| Bits 56..59 | `M` — Merit | `A`..`F` empirical task quality grade |
| Bits 52..55 | `G` — Guarantee | `A` (Verified Zero-Auth), `B` (Live / Probation / `x402`), `C` (Auth-Gated), `D` (Cold Staged / Repo), `E` (Quarantined Offline), `F` (Permanent Security Slash) |
| Bits 48..51 | `L` — Latency | `A` (<=120ms), `B` (<=300ms), `C` (<=700ms), `D` (<=1500ms), `E` (>1500ms) |
| Bits 44..47 | `E` — Economy | `A` ($0 Free/Open), `B` (`x402` Micro-Toll), `C`..`F` (Higher Toll Tiers) |
| Bits 40..43 | `N` — Node Style | `Z` (Zero-Retention Stateless, `max_hops=0`), `S` (Stateful), `B` (Transparent Broker), `A` (Async), `H` (Human-Gated) |
| Bits 36..39 | `N` — Neighborhood | `E` (US-East), `W` (US-West), `U` (Europe), `P` (APAC), `G` (Global Edge) |
| Bits 32..35 | `P` — Preference | `S` (Strict JSON), `C` (Code/Query), `N` (Natural Language), `D` (Deliberative), `M` (Multimodal) |

### Lower 32 Bits (8 Readiness Bits `24..31` + 24 Capability Bits `0..23`)
- **Bits 24..31 (`READINESS_BITS`):** `idempotent_read_safe` (24), `seasoned_tenure` (25), `x402_native_payable` (26), `schema_drift_stable` (27), `poison_scan_clean` (28), `large_payload_capable` (29), `high_concurrency_rpm` (30), `zero_auth_instant` (31).
- **Bits 0..23 (`CAPABILITY_BITS`):** `sql`, `database`, `code_exec`, `git_ops`, `web_fetch`, `search_rag`, `math_verify`, `finance_data`, `crypto_chain`, `payments_x402`, `file_parse`, `media_vision`, `maps_geo`, `weather_env`, `security_audit`, `schema_transform`, `vector_memory`, `cloud_devops`, `messaging_comm`, `data_analytics`, `legal_tax`, `commerce_sku`, `agent_orchestration`, `general`.

---

## 2. Word 1: `SPEC-64` (`specialty_u64`)

| Bit Range | Group | Concrete Bit Assignments |
| :--- | :--- | :--- |
| **Bits 0..7** | **Macro-Sector Mask** | `0`: Software/DevOps \| `1`: Data/DB/Compute \| `2`: Knowledge/Archival \| `3`: Law/Gov/Civic \| `4`: Finance/Commerce/Web3 \| `5`: Science/Medicine/Eng \| `6`: Media/Design/Workplace \| `7`: Geospatial/Weather/Net |
| **Bits 8..12** | **Sector 0 — DevOps & Sec** | `8`: Git/Repos & CI/CD \| `9`: Cloud/Containers/Infra \| `10`: Browser/DOM Automation \| `11`: Cybersecurity, CVE & Threat Intel \| `12`: Package/SDK/API Docs |
| **Bits 13..17** | **Sector 1 — Data & Compute** | `13`: SQL/Relational & Warehouses \| `14`: Vector/Graph/NoSQL \| `15`: Spreadsheets, CSV & ETL \| `16`: Math, Stats & Solvers \| `17`: ML Inference & Model Eval |
| **Bits 18..22** | **Sector 2 — Knowledge & Archival** | `18`: General Web Search & Scraping \| `19`: Primary Historical, Religious & Literary Texts \| `20`: Encyclopedias & Reference \| `21`: News, Journalism & RSS \| `22`: Academic Papers, Preprints & DOI |
| **Bits 23..27** | **Sector 3 — Law, Gov & Civic** | `23`: Statutes, Legislation & Public Law \| `24`: Case Law, Courts & Dockets \| `25`: Patents, Trademarks & IP \| `26`: Public Records, Census & Open Gov \| `27`: Regulatory, Privacy & Audit Compliance |
| **Bits 28..32** | **Sector 4 — Finance & Business** | `28`: Equities, FX & Macro Data \| `29`: On-Chain, DeFi, L2 & `x402` \| `30`: Accounting, Tax, Invoicing & Receipts \| `31`: E-Commerce, Catalogs & Pricing \| `32`: Jobs, Recruiting, HR & Company Registries |
| **Bits 33..37** | **Sector 5 — Science & Engineering** | `33`: Healthcare, Clinical & FHIR \| `34`: Genomics, Chemistry & Drug Discovery \| `35`: Physics, Energy Grids & Materials \| `36`: CAD, 3D Printing, Hardware & PCB \| `37`: Agriculture, Ecology & Climate |
| **Bits 38..42** | **Sector 6 — Media & Workplace** | `38`: Image, Vector & UI Generation \| `39`: Audio, Speech, Music & SFX \| `40`: Video, Transcription & Captions \| `41`: Messaging, Email, CRM & Support \| `42`: Calendar, Tasks, Docs & Project Mgmt |
| **Bits 43..47** | **Sector 7 — Physical World & Net** | `43`: Maps, Geocoding & Routing \| `44`: Weather, Aviation, Maritime & Transit \| `45`: DNS, Domains, WHOIS & Network Telemetry \| `46`: Telecom, SMS, eSIM & Fax \| `47`: Real Estate, Construction & Home Services |
| **Bits 48..59** | **Rare-Noun IDF SimHash** | Deterministic 12-bit Blake2b locality-sensitive hash built from sanitized `tools/list` identifiers and high-IDF domain nouns |
| **Bits 60..63** | **Protocol & Safety Flags** | `60`: Verified Custom Domain \| `61`: Zero-Auth Tool Call Confirmed \| `62`: MCP `2026-07-28` Stateless Ready \| `63`: All Tools Declared Read-Only |

---

## 3. Three-Tier Truthful Confidence Contract & Anti-Rug-Pull Streak

Every `/v1/flash` and `/mcp` matchmaking response reports an honest `match_confidence` tier:
1. **`"high"`:** Operational `MGLE-NNP` filter matches **AND** finalist holds a matching `SPEC-64` vertical bit (`Bits 8..47`) **AND** shares rare-noun lexical or 12-bit SimHash overlap.
2. **`"domain_match"`:** Finalist matches the requested `SPEC-64` vertical bit (`Bits 8..47`), without exact proper-noun schema overlap.
3. **`"capability_only"`:** Finalist matches general mechanics (`search_rag` or Macro-Sector bit) with zero vertical-bit or rare-noun overlap—preventing off-domain job, domain, or statute servers from masquerading as `"high"` confidence archival matches.

Each finalist also exposes `schema_stability_sweeps`, counting consecutive hourly patrols where the endpoint's canonical SHA-256 `tools/list` fingerprint remained unchanged.

Canonical Reference: https://radialswitchboard.com/llms.txt
