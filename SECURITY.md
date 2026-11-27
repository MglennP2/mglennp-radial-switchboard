# Security & Responsible Disclosure Policy

- **Responsible Disclosure Contact:** `support@radialswitchboard.com`
- **Production Scope:** `https://radialswitchboard.com` (`Spec Rev 3.7.0`)

## Core Security Controls

1. **Non-Custodial Zero-Hop Architecture:** Radial Switchboard indexes public MCP/A2A metadata only. It never proxies third-party tool executions, never holds caller LLM API keys, and never custodies user funds.
2. **SSRF & Private-Network Blocking:** All endpoint registration, scout assignment, and interrogation paths block `http://` (where HTTPS is required), `localhost`, RFC1918 private ranges, link-local metadata IPs (`169.254.169.254` / `metadata.google.internal`), and URL template injection (`{...}`).
3. **Zero-IP Retention Privacy Rule:** Visitor IP addresses are never written to disk or database logs. Daily rate limits and Sybil scout quorum checks use daily rotating salted SHA-256 hashes discarded upon window expiry.
4. **Dual-Key `Grade F` (`PERMANENT_SECURITY_LOCK`) Poison Ratchet:** Endpoints exhibiting prompt-injection, credential-exfiltration, or malicious schema rug-pulls are flagged by deterministic regex + out-of-band auditor review and locked in `FF*` (`PERMANENT_SECURITY_LOCK`). External scouts can never clear a `Grade F` lock.
5. **Prompt-Injection Isolation on External Text:** Third-party tool descriptions (`untrusted_third_party_text: true`) and `/v1/feedback` notes are HTML-escaped, stripped of control characters, and isolated inside zero-privilege data delimiters during moderation.
6. **Secret Hygiene:** Production secrets (`SUPABASE_SECRET_KEY`, `OPERATOR_KEY`, `RADIAL_HMAC_SECRET`) are bound exclusively via Google Cloud Secret Manager (`secretKeyRef`) and never stored in source control.

## Reporting a Vulnerability
Email `support@radialswitchboard.com` with reproduction steps, affected route, and impact details. Do not test against third-party MCP servers listed in the directory without their operator's permission.
