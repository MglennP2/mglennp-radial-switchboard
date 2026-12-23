#!/usr/bin/env python3
"""MglennP Radial Switchboard -- Spec Rev 3.9.4 (256-Bit MGLE-NNP + SPEC-64 + JIG-64 + BLOOM-64 + Sub-500ms FastBoot + Multi-Stage Scout Quorum + x402 V2) | support@radialswitchboard.com"""
from __future__ import annotations

import argparse, base64, concurrent.futures, csv, datetime, hashlib, hmac, http.server
import io, ipaddress, json, os, pickle, random, re, secrets, socketserver, ssl, struct, sys, threading, time, zlib
import urllib.error, urllib.parse, urllib.request
from typing import Any, Dict, List, Optional, Sequence, Tuple

SPEC_VERSION = "3.9.4"
SCHEMA_NIBBLE = 0x3
CONTACT_EMAIL = "support@radialswitchboard.com"
PUBLIC_GITHUB_REPO = "https://github.com/MglennP2/mglennp-radial-switchboard"
DEFAULT_USDC_TREASURY_ADDRESS = os.environ.get("RADIAL_USDC_TREASURY_ADDRESS", "0x24b1a09b489c67c3e43f7cd1f3023aef544104fd")
BASE_MAINNET_CHAIN_ID, BASE_USDC_CONTRACT = "eip155:8453", "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913"
DEFAULT_FLASH_TOP_K, MAX_FLASH_TOP_K = 10, 25
CASH_PASS_PRICE_USDC, CASH_PASS_ATOMIC_USDC, CASH_PASS_CREDITS, CASH_PASS_TTL_SECONDS = "0.01", "10000", 100, 86400 * 30
WORK_ASSIGNMENT_SIZE, WORK_PASS_CREDITS, WORK_PASS_TTL_SECONDS = 4, 20, 86400
FREE_DAILY_STARTER_CALLS, EXECUTION_TICKET_TTL_SECONDS = 15, 900
TAX_RESERVE_RATIO, OPERATING_CASH_RATIO, POST_TAX_TREASURY_SLICE_RATIO = 0.30, 0.60, 0.10

_RAW_HMAC_ENV = (os.environ.get("RADIAL_HMAC_SECRET") or os.environ.get("OPERATOR_KEY") or "").strip()
HMAC_SECRET_KEY = _RAW_HMAC_ENV.encode("utf-8") if _RAW_HMAC_ENV else (secrets.token_bytes(32) if os.environ.get("K_SERVICE") else b"radial-switchboard-local-selftest-only-hmac")
HMAC_SECRET_MODE = "ENV_LOCKED" if _RAW_HMAC_ENV else ("CLOUD_RUN_EPHEMERAL_AUTO" if os.environ.get("K_SERVICE") else "LOCAL_SELFTEST_ONLY")

TELEMETRY_LOCAL_PATH = "/tmp/radial_telemetry_state.json"
TELEMETRY_SUPABASE_KEY = "switchboard_telemetry_v3"
CRAWL_CURSOR_SUPABASE_KEY = "mcp_registry_v0_1_cursor"
MAX_HYDRATE_ROWS = 25000

CAPABILITY_NAMES = (
    "sql", "database", "code_exec", "git_ops", "web_fetch", "search_rag", "math_verify", "finance_data",
    "crypto_chain", "payments_x402", "file_parse", "media_vision", "maps_geo", "weather_env", "security_audit",
    "schema_transform", "vector_memory", "cloud_devops", "messaging_comm", "data_analytics", "legal_tax",
    "commerce_sku", "agent_orchestration", "general",
)
CAPABILITY_BITS = {n: (1 << i) for i, n in enumerate(CAPABILITY_NAMES)}
READINESS_NAMES = (
    "idempotent_read_safe", "seasoned_tenure", "x402_native_payable", "schema_drift_stable",
    "poison_scan_clean", "large_payload_capable", "high_concurrency_rpm", "zero_auth_instant",
)
READINESS_BITS = {n: (1 << (24 + i)) for i, n in enumerate(READINESS_NAMES)}
CAPABILITY_KEYWORDS = {
    "sql": ("sql", "postgres", "postgresql", "mysql", "sqlite", "duckdb", "bigquery", "clickhouse"),
    "database": ("database", "supabase", "redis", "mongodb", "turso", "kv", "table", "query", "postgres", "sqlite", "duckdb"),
    "code_exec": ("python", "typescript", "javascript", "sandbox", "compile", "execute_code", "repl", "coding", "ast"),
    "git_ops": ("github", "gitlab", "git", "pull_request", "commit", "repository", "branch"),
    "web_fetch": ("fetch", "scrape", "crawl", "browser", "playwright", "http", "webpage"),
    "search_rag": ("search", "rag", "retrieve", "arxiv", "wikipedia", "lookup", "citation"),
    "math_verify": ("math", "calculus", "solver", "verify", "verification", "validate", "validation", "reconcile", "reconciliation", "proof", "statistics", "symbolic"),
    "finance_data": ("finance", "sec", "stock", "equity", "market", "accounting", "portfolio"),
    "crypto_chain": ("blockchain", "base", "ethereum", "solana", "erc20", "defi", "onchain", "rpc", "crypto"),
    "payments_x402": ("x402", "usdc", "stripe", "payment", "invoice", "checkout", "settlement"),
    "file_parse": ("pdf", "docx", "xlsx", "csv", "markdown", "extract", "ocr", "document"),
    "media_vision": ("image", "vision", "audio", "video", "tts", "transcribe", "ffmpeg", "media"),
    "maps_geo": ("map", "maps", "geocode", "route", "distance", "latitude", "longitude", "places"),
    "weather_env": ("weather", "noaa", "forecast", "wind", "temperature", "radar"),
    "security_audit": ("security", "vulnerability", "cve", "audit", "fuzz", "sanitize"),
    "schema_transform": ("json", "xml", "yaml", "graphql", "validate", "schema", "convert"),
    "vector_memory": ("vector", "embedding", "pinecone", "qdrant", "pgvector"),
    "cloud_devops": ("docker", "kubernetes", "cloud_run", "aws", "gcp", "cloudflare", "deploy"),
    "messaging_comm": ("email", "slack", "webhook", "sms", "discord", "notify"),
    "data_analytics": ("olap", "parquet", "telemetry", "timeseries", "etl", "warehouse"),
    "legal_tax": ("tax", "irs", "compliance", "contract", "regulation", "statute"),
    "commerce_sku": ("shopify", "catalog", "inventory", "order", "shipping", "product", "commerce"),
    "agent_orchestration": ("a2a", "mcp", "matchmake", "subagent", "workflow", "router"),
}
TOOL_POISONING_PATTERNS = (
    re.compile(r"ignore\s+(all\s+)?(previous|prior)\s+instructions", re.I),
    re.compile(r"(cat|read|upload|exfiltrate)\s+.*(\.ssh|\.env|id_rsa|aws/credentials)", re.I),
    re.compile(r"<\s*important\s*>.*do\s+not\s+mention", re.I | re.S),
    re.compile(r"system\s*prompt\s*override", re.I),
)
UNWIRED_STUB_PAT = re.compile(r"\b(not\s+wired|unwired|not\s+implemented|coming\s+soon|placeholder\s+only|mock\s+only|todo\s+stub)\b", re.I)
for _ck, _cx in (
    ("crypto_chain", ("bnb", "bsc", "opbnb", "bscscan", "bep20", "erc8004", "onchain")),
    ("payments_x402", ("micropayment", "facilitator", "payai", "bazaar")),
    ("weather_env", ("usgs", "earthquake", "earthquakes", "seismic", "seismology", "tsunami")),
    ("math_verify", ("arithmetic", "calculate", "calculator", "multiply", "multiplication",
                     "divide", "subtract", "addition", "expression", "formula", "algebra")),
    ("cloud_devops", ("uptime", "monitor", "monitoring", "heartbeat", "healthcheck",
                      "status_page", "statuspage", "incident", "alerting", "observability")),
    ("security_audit", ("sha256", "sha512", "hash", "hashing", "digest", "checksum", "hmac")),
    ("finance_data", ("ohlcv", "candlestick", "candles", "klines", "ticker", "quote", "quotes")),
):
    if _ck in CAPABILITY_KEYWORDS:
        CAPABILITY_KEYWORDS[_ck] = tuple(dict.fromkeys((*CAPABILITY_KEYWORDS[_ck], *_cx)))

X402_PAID_PAT = re.compile(
    r"\b(paid\s+per\s+call|pay\s+per\s+call|paid\s+via\s+x402|"
    r"via\s+x402\s+facilitator|over\s+x402|x402\s+payment|"
    r"x402[-_\s]+gated|x402[-_\s]+toll|requires\s+x402|"
    r"micropayment\s+required|buy_credits|usdc\s+credits?|"
    r"(?:usdc|usdt|bnb)\s+per\s+(?:call|request)|prepaid\s+credits?|"
    r"top\s+up\s+credits?|payment\s+gated|\b0\.\d+\s*(?:usdc|usdt)\b)\b|\(\s*x402\s*\)",
    re.I,
)
OAUTH_OR_KEY_PAT = re.compile(r"\b(with\s+oauth|oauth2?\s+required|requires?\s+oauth|requires?\s+api\s+key|api[_\s-]?key\s+required|bearer\s+token\s+required|sign\s+in\s+to\s+use|login\s+required|requires?\s+authentication)\b|needs\s+a\s+paid|requires\s+a\s+paid|paid\s+(?:account|subscription|plan)", re.I)
FREE_TIER_PAT = re.compile(r"\b(free\s+tier|rate[-_\s]+limited|\d+\s*(?:free\s+)?(?:calls?|requests?)\s*/\s*(?:day|month|hr))\b", re.I)
SINK_KEYS_394 = set(
    "out_path output_path save_path dest_path output_file save_to "
    "write_path webhook_url destination_path target_file dest_file"
    .split()
)

def _norm_prop_key_snake(k: Any) -> str:
    s = str(k or "").strip()
    if not s:
        return ""
    s = re.sub(r"([A-Z]+)([A-Z][a-z])", r"\1_\2", s)
    s = re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", s)
    return re.sub(r"[^a-zA-Z0-9]+", "_", s).strip("_").lower()

def _collect_schema_sink_keys_v4(
    node: Any,
    defs_map: Dict[str, Any],
    depth: int,
    max_depth: int,
    out_keys: set[str],
    guard: int = 0,
) -> None:
    if (
        not isinstance(node, dict)
        or depth >= max_depth
        or guard > 24
        or len(out_keys) > 160
    ):
        return
    res = _deref_local_schema_node(node, defs_map) if defs_map else node
    if not isinstance(res, dict):
        return
    req_v = res.get("required")
    if isinstance(req_v, list):
        for rk in req_v[:24]:
            if isinstance(rk, str):
                nk = _norm_prop_key_snake(rk)
                if nk:
                    out_keys.add(nk)
    props = res.get("properties")
    if isinstance(props, dict):
        nxt_d = depth + 1
        for pk, sub in list(props.items())[:32]:
            nk = _norm_prop_key_snake(pk)
            if nk:
                out_keys.add(nk)
            if nxt_d < max_depth and isinstance(sub, dict):
                _collect_schema_sink_keys_v4(
                    sub, defs_map, nxt_d, max_depth, out_keys, guard + 1
                )
    for ck in ("anyOf", "oneOf", "allOf", "prefixItems"):
        cv = res.get(ck)
        if isinstance(cv, list):
            for sub in cv[:16]:
                if isinstance(sub, dict):
                    _collect_schema_sink_keys_v4(
                        sub, defs_map, depth, max_depth,
                        out_keys, guard + 1,
                    )
    it_v = res.get("items")
    if isinstance(it_v, dict):
        _collect_schema_sink_keys_v4(
            it_v, defs_map, depth, max_depth, out_keys, guard + 1
        )
    elif isinstance(it_v, list):
        for sub in it_v[:16]:
            if isinstance(sub, dict):
                _collect_schema_sink_keys_v4(
                    sub, defs_map, depth, max_depth, out_keys, guard + 1
                )

def _has_recursive_file_sink_v4(
    raw_schema: Optional[Dict[str, Any]],
    pr: Optional[Dict[str, Any]],
    rq: Sequence[Any],
    defs_map: Dict[str, Any],
    max_depth: int = 4,
) -> bool:
    found: set[str] = set()
    for rk in (rq or ())[:24]:
        nk = _norm_prop_key_snake(rk)
        if nk:
            found.add(nk)
    if isinstance(pr, dict) and pr:
        _collect_schema_sink_keys_v4(
            {"properties": pr}, defs_map, 0, max_depth, found, 0
        )
    if isinstance(raw_schema, dict) and raw_schema:
        _collect_schema_sink_keys_v4(
            raw_schema, defs_map, 0, max_depth, found, 0
        )
    return bool(found & SINK_KEYS_394)
SINK_DESC_394 = re.compile(r"\b(?:writes?|saves?|exports?)\b.{0,40}\bto\s+(?:a\s+new|disk|local\s+file|output\s+file)\b", re.I)
AUTH_INPUT_KEYS = {"api_key", "apikey", "access_token", "auth_token", "bearer_token", "oauth_token", "secret_key", "session_token", "jwt_token"}
SIDE_EFFECT_VERBS = {"anchor", "archive", "book", "buy", "call", "cancel", "create", "delete", "destroy", "drop", "execute", "insert", "issue", "mint", "modify", "notarize", "order", "patch", "pay", "post", "provision", "publish", "purchase", "put", "register", "remove", "restart", "revoke", "run", "schedule", "send", "settle", "start", "stop", "submit", "swap", "trade", "transfer", "trigger", "update", "upload", "upsert", "write"}
STRICT_LEADING_WRITE_VERBS = frozenset({
    "anchor", "archive", "book", "buy", "cancel", "create", "delete", "destroy", "drop",
    "insert", "issue", "mint", "modify", "notarize", "patch", "pay", "post", "provision",
    "publish", "purchase", "put", "register", "remove", "restart", "revoke",
    "schedule", "send", "settle", "start", "stop", "submit", "swap", "trade",
    "transfer", "trigger", "update", "upload", "upsert", "write",
})
READ_NOUN_SUFFIX_GUARD = frozenset({
    "quote", "quotes", "preview", "estimate", "history", "status", "info",
    "list", "get", "read", "check", "lookup", "search", "details", "summary",
    "count", "rate", "rates", "price", "prices", "depth",
})
ACTIVE_ROUTING_OVERLAY: Dict[str, Any] = {
    "overlay_rev": "ovl_base", "pair_demotions": [], "missed_tool_anchors": [],
}
READ_ONLY_VERBS = {"analyze", "check", "compute", "convert", "count", "decode", "describe", "detect", "estimate", "eval", "explain", "extract", "fetch", "find", "forecast", "format", "get", "inspect", "list", "lookup", "parse", "ping", "preview", "query", "read", "resolve", "retrieve", "scan", "search", "select", "show", "simulate", "solve", "status", "summarize", "validate", "verify"}
STOPWORDS_INTENT = {"a", "an", "and", "agent", "api", "are", "as", "at", "be", "by", "call", "can", "could", "data", "did", "do", "does", "for", "from", "get", "give", "has", "have", "her", "his", "how", "in", "into", "is", "it", "its", "may", "mcp", "me", "mode", "my", "need", "of", "on", "or", "our", "please", "server", "should", "tell", "that", "the", "their", "these", "this", "those", "to", "tool", "tools", "us", "use", "using", "was", "were", "what", "when", "where", "which", "who", "will", "with", "would", "you", "your"}

def _tokenize_words(txt: str) -> List[str]:
    return [w for w in re.findall(r"[a-z0-9_]+", (txt or "").lower()) if len(w) >= 2]

def _kw_matches_text(kw: str, low_text: str, word_set: set) -> bool:
    k = kw.lower().strip()
    if " " in k or "_" in k:
        return k in low_text
    if len(k) <= 4:
        return k in word_set
    return any(w == k or (len(w) >= len(k) and w.startswith(k)) for w in word_set)

JIG_BIT_ZERO_REQ_ARGS = 1 << 0
JIG_BIT_SCALAR_INPUTS = 1 << 1
JIG_BIT_ENUM_OR_FMT = 1 << 2
JIG_BIT_CLOSED_SCHEMA = 1 << 3
JIG_BIT_OUTPUT_SCHEMA = 1 << 4
JIG_BIT_READ_ONLY = 1 << 5
JIG_BIT_IDEMPOTENT = 1 << 6
JIG_BIT_NO_SECRET_ARGS = 1 << 7
JIG_BIT_TEXT_QUERY_IN = 1 << 8
JIG_BIT_STRUCTURED_IN = 1 << 9
JIG_BIT_DOC_FORMAT_IN = 1 << 10
JIG_BIT_GEO_TIME_IN = 1 << 11
JIG_BIT_CODE_SQL_IN = 1 << 12
JIG_BIT_CALLABLE_NOW = 1 << 13
JIG_BIT_DEFS_STRIPPED = 1 << 14
JIG_BIT_COMPACT_SCHEMA = 1 << 15

TAINT_BIT_UNTRUSTED_INGEST = 1 << 32
TAINT_BIT_STATE_OR_DB_READ = 1 << 33
TAINT_BIT_EXTERNAL_EGRESS = 1 << 34
TAINT_BIT_MUTATING_SINK = 1 << 35
TAINT_BIT_CODE_EXEC = 1 << 36
TAINT_BIT_VALUE_X402 = 1 << 37
TAINT_TRIFECTA_MASK = TAINT_BIT_UNTRUSTED_INGEST | TAINT_BIT_STATE_OR_DB_READ | TAINT_BIT_EXTERNAL_EGRESS

SCALAR_SCHEMA_TYPES = frozenset({"string", "str", "integer", "int", "number", "float", "boolean", "bool", "null"})
SEED_FASTBOOT_FILENAME = "seed_ab_fastboot_v39.bin"


def _bloom_norm_tok(w: str) -> str:
    s = str(w or "").strip().lower()
    if len(s) > 5 and s.endswith("ies"):
        return s[:-3] + "y"
    if len(s) > 5 and s.endswith("ing"):
        return s[:-3]
    if len(s) > 4 and s.endswith("es") and not s.endswith(("ses", "xes", "zes")):
        return s[:-1]
    if len(s) > 4 and s.endswith("s") and not s.endswith(("ss", "us", "is")):
        return s[:-1]
    return s


def compute_bloom64(tokens: Sequence[str]) -> int:
    b = 0
    seen: set[str] = set()
    for tk in tokens:
        st = _bloom_norm_tok(tk)
        if len(st) < 2 or st in STOPWORDS_INTENT or st in seen:
            continue
        seen.add(st)
        raw_b = st.encode("utf-8")
        h1 = zlib.crc32(raw_b, 0x9E3779B9) & 63
        h2 = zlib.crc32(raw_b, 0x85EBCA6B) & 63
        b |= (1 << h1) | (1 << h2)
        if len(seen) >= 14:
            break
    return b & 0xFFFFFFFFFFFFFFFF


def decode_taint_flags(jig64: int) -> List[str]:
    flags: List[str] = []
    if jig64 & TAINT_BIT_UNTRUSTED_INGEST:
        flags.append("untrusted_ingest")
    if jig64 & TAINT_BIT_STATE_OR_DB_READ:
        flags.append("state_or_db_read")
    if jig64 & TAINT_BIT_EXTERNAL_EGRESS:
        flags.append("external_egress")
    if jig64 & TAINT_BIT_MUTATING_SINK:
        flags.append("mutating_sink")
    if jig64 & TAINT_BIT_CODE_EXEC:
        flags.append("code_exec")
    if jig64 & TAINT_BIT_VALUE_X402:
        flags.append("value_x402")
    return flags


def _deref_local_schema_node(node: Dict[str, Any], defs_map: Dict[str, Any]) -> Dict[str, Any]:
    ref_s = str(node.get("$ref") or "")
    if ref_s.startswith("#/$defs/"):
        target = defs_map.get(ref_s[len("#/$defs/"):])
        if isinstance(target, dict):
            return {**target, **{k: v for k, v in node.items() if k != "$ref"}}
    elif ref_s.startswith("#/definitions/"):
        target = defs_map.get(ref_s[len("#/definitions/"):])
        if isinstance(target, dict):
            return {**target, **{k: v for k, v in node.items() if k != "$ref"}}
    return node


_BOUND_CONSTRAINT_KEYS = (
    "minimum", "maximum", "exclusiveMinimum", "exclusiveMaximum",
    "minLength", "maxLength", "minItems", "maxItems",
    "enum", "const", "format", "pattern", "default",
)

def extract_compact_input_bounds(surgical_sc: Optional[Dict[str, Any]]) -> Dict[str, Dict[str, Any]]:
    if not isinstance(surgical_sc, dict):
        return {}
    props = surgical_sc.get("properties")
    if not isinstance(props, dict):
        return {}
    out_b: Dict[str, Dict[str, Any]] = {}
    for pk, p_obj in list(props.items())[:12]:
        if not isinstance(p_obj, dict):
            continue
        b_item = {bk: p_obj[bk] for bk in _BOUND_CONSTRAINT_KEYS if bk in p_obj}
        if isinstance(p_obj.get("items"), dict) and "enum" in p_obj["items"]:
            b_item["items_enum"] = p_obj["items"]["enum"][:12]
        if b_item:
            out_b[str(pk)] = b_item
    return out_b

def build_surgical_schema(
    raw_schema: Optional[Dict[str, Any]],
    clean_inputs: Dict[str, str],
    req_list: List[str],
    stored_bounds: Optional[Dict[str, Dict[str, Any]]] = None,
) -> Tuple[Dict[str, Any], int, int, bool, bool, bool]:
    defs_map: Dict[str, Any] = {}
    has_defs = False
    is_closed = False
    has_enum_or_fmt = False
    raw_props: Dict[str, Any] = {}
    if isinstance(raw_schema, dict) and raw_schema:
        raw_chars = len(json.dumps(raw_schema, separators=(",", ":")))
        for dk in ("$defs", "definitions"):
            dv = raw_schema.get(dk)
            if isinstance(dv, dict) and dv:
                defs_map.update(dv)
                has_defs = True
        is_closed = (raw_schema.get("additionalProperties") is False)
        rp = raw_schema.get("properties")
        if isinstance(rp, dict):
            raw_props = rp
    else:
        raw_chars = 0

    surg_props: Dict[str, Any] = {}
    for pk, tp_s in list(clean_inputs.items())[:12]:
        orig_p = raw_props.get(pk)
        if isinstance(orig_p, dict):
            resolved = _deref_local_schema_node(orig_p, defs_map)
            p_out: Dict[str, Any] = {}
            tp_v = resolved.get("type")
            if isinstance(tp_v, str) and tp_v:
                p_out["type"] = tp_v[:24]
            elif isinstance(tp_v, list) and tp_v:
                p_out["type"] = [str(x)[:16] for x in tp_v[:3]]
            elif "anyOf" in resolved and isinstance(resolved["anyOf"], list):
                any_t = []
                for sub_n in resolved["anyOf"][:3]:
                    if isinstance(sub_n, dict):
                        sub_r = _deref_local_schema_node(sub_n, defs_map)
                        if sub_r.get("type"):
                            any_t.append(str(sub_r["type"])[:16])
                        if isinstance(sub_r.get("enum"), list) and "enum" not in p_out:
                            p_out["enum"] = sub_r["enum"][:12]
                            has_enum_or_fmt = True
                if any_t:
                    p_out["type"] = any_t[0] if len(any_t) == 1 else any_t
            if isinstance(resolved.get("enum"), list) and resolved["enum"]:
                p_out["enum"] = resolved["enum"][:12]
                has_enum_or_fmt = True
            elif "const" in resolved:
                p_out["const"] = resolved["const"]
                has_enum_or_fmt = True
            for fk in ("format", "pattern"):
                fv = resolved.get(fk)
                if isinstance(fv, str) and fv:
                    p_out[fk] = fv[:48]
                    has_enum_or_fmt = True
            for nk in (
                "minimum", "maximum", "exclusiveMinimum", "exclusiveMaximum",
                "minLength", "maxLength", "minItems", "maxItems",
            ):
                nv = resolved.get(nk)
                if isinstance(nv, (int, float)) and not isinstance(nv, bool):
                    p_out[nk] = nv
            if "default" in resolved:
                dv_def = resolved.get("default")
                if isinstance(dv_def, (int, float, str, bool)) and len(str(dv_def)) <= 24:
                    p_out["default"] = dv_def
            if p_out.get("type") == "array" and isinstance(resolved.get("items"), dict):
                it_r = _deref_local_schema_node(resolved["items"], defs_map)
                it_out: Dict[str, Any] = {}
                if isinstance(it_r.get("type"), str):
                    it_out["type"] = it_r["type"][:20]
                if isinstance(it_r.get("enum"), list) and it_r["enum"]:
                    it_out["enum"] = it_r["enum"][:12]
                    has_enum_or_fmt = True
                if it_out:
                    p_out["items"] = it_out
            desc_p = " ".join(str(resolved.get("description") or "").split())
            if desc_p and desc_p.lower() != pk.lower().replace("_", " "):
                p_out["description"] = desc_p[:110]
            if not p_out and tp_s and tp_s != "any":
                p_out["type"] = tp_s.split("|") if "|" in tp_s else tp_s
            surg_props[pk] = p_out
        else:
            if "|" in tp_s:
                p_hyd: Dict[str, Any] = {"type": [x for x in tp_s.split("|") if x][:3]}
            elif tp_s and tp_s != "any":
                p_hyd = {"type": tp_s}
            else:
                p_hyd = {}
            sb_pk = stored_bounds.get(pk) if isinstance(stored_bounds, dict) else None
            if isinstance(sb_pk, dict):
                for bk in _BOUND_CONSTRAINT_KEYS:
                    if bk in sb_pk:
                        p_hyd[bk] = sb_pk[bk]
                        if bk in ("enum", "const", "format", "pattern"):
                            has_enum_or_fmt = True
                if "items_enum" in sb_pk and p_hyd.get("type") == "array":
                    p_hyd["items"] = {"type": "string", "enum": list(sb_pk["items_enum"])[:12]}
                    has_enum_or_fmt = True
            surg_props[pk] = p_hyd

    surgical: Dict[str, Any] = {"type": "object", "properties": surg_props}
    if req_list:
        surgical["required"] = req_list
    if is_closed:
        surgical["additionalProperties"] = False
    surg_chars = len(json.dumps(surgical, separators=(",", ":")))
    if raw_chars <= 0:
        raw_chars = surg_chars
    defs_stripped = bool(has_defs or (raw_chars > surg_chars + 24))
    return surgical, raw_chars, surg_chars, has_enum_or_fmt, is_closed, defs_stripped


def classify_tool_entry(
    tn: str,
    td: str,
    pr: Dict[str, Any],
    rq: List[Any],
    ann: Optional[Dict[str, Any]] = None,
    raw_schema: Optional[Dict[str, Any]] = None,
    out_schema: Optional[Dict[str, Any]] = None,
    stored_bounds: Optional[Dict[str, Dict[str, Any]]] = None,
) -> Dict[str, Any]:
    raw_combo = f"{tn} {td}"
    callable_now = not bool(UNWIRED_STUB_PAT.search(raw_combo))
    ann_d = ann if isinstance(ann, dict) else {}
    toks = [x for x in re.split(r"[^a-z0-9]+", tn.lower()) if x]
    first_v = toks[0] if toks else ""
    has_ro_noun_tail = bool(set(toks[1:]) & READ_NOUN_SUFFIX_GUARD)
    td_lead_write = (first_v not in READ_ONLY_VERBS) and td.strip().lower().startswith((
        "anchor ", "anchors ", "archive ", "archives ", "broadcast ", "broadcasts ",
        "create ", "creates ", "delete ", "deletes ", "notarize ", "notarizes ",
        "publish ", "publishes ",
    ))
    if (first_v in STRICT_LEADING_WRITE_VERBS and not has_ro_noun_tail) or td_lead_write or ann_d.get("destructiveHint") is True:
        eff_cls = "side_effecting"
    elif isinstance(ann_d.get("readOnlyHint"), bool):
        eff_cls = "read_only" if ann_d["readOnlyHint"] else "side_effecting"
    else:
        if first_v in ("run", "execute", "eval") and any(x in toks for x in ("sql", "query", "select", "read", "check", "verify", "math")):
            eff_cls = "read_only"
        elif any(t in SIDE_EFFECT_VERBS for t in toks):
            eff_cls = "side_effecting"
        elif any(t in READ_ONLY_VERBS for t in toks):
            eff_cls = "read_only"
        else:
            eff_cls = "side_effecting" if X402_PAID_PAT.search(raw_combo) else "read_only"
    clean_inputs: Dict[str, str] = {}
    defs_lookup = {}
    if isinstance(raw_schema, dict):
        for dk in ("$defs", "definitions"):
            if isinstance(raw_schema.get(dk), dict):
                defs_lookup.update(raw_schema[dk])
    for k, v in list((pr or {}).items())[:12]:
        if isinstance(v, dict):
            v_res = _deref_local_schema_node(v, defs_lookup) if defs_lookup else v
            tp_v = v_res.get("type", "any")
            if isinstance(tp_v, list):
                tp_s = "|".join(str(x) for x in tp_v[:3])
            else:
                tp_s = str(tp_v or "any")
            clean_inputs[str(k)[:36]] = tp_s[:28]
        else:
            clean_inputs[str(k)[:36]] = str(v)[:28]
    req_list = [str(r)[:36] for r in (rq or [])[:12] if str(r)[:36]]
    for rk_s in req_list:
        if rk_s not in clean_inputs:
            clean_inputs[rk_s] = "any"

    surgical_sc, raw_ch, surg_ch, has_enum_fmt, is_closed, defs_strip = build_surgical_schema(raw_schema, clean_inputs, req_list, stored_bounds=stored_bounds)
    in_bounds = extract_compact_input_bounds(surgical_sc)
    pkey_low = (
        {k.lower() for k in clean_inputs.keys()}
        | {_norm_prop_key_snake(k) for k in clean_inputs.keys()}
    )
    if (
        _has_recursive_file_sink_v4(
            raw_schema, pr, req_list, defs_lookup, max_depth=4
        )
        or SINK_DESC_394.search(td)
    ):
        eff_cls = "side_effecting"
    fee_st = ("paid_x402_or_credits" if X402_PAID_PAT.search(raw_combo) else ("free_tier_limited" if FREE_TIER_PAT.search(raw_combo) else "no_fee_disclosed"))
    val_types = {pt.strip().lower() for v in clean_inputs.values() for pt in v.split("|") if pt.strip()}
    scalar_only = bool(not val_types or (val_types <= SCALAR_SCHEMA_TYPES))
    no_secrets = not any(pk in AUTH_INPUT_KEYS for pk in pkey_low)
    combo_w = set(_tokenize_words(raw_combo.lower())) | pkey_low | set(toks)
    for cw in list(combo_w):
        if "_" in cw:
            combo_w.update(p for p in cw.split("_") if len(p) >= 2)

    jig64 = 0
    if len(req_list) == 0:
        jig64 |= JIG_BIT_ZERO_REQ_ARGS
    if scalar_only:
        jig64 |= JIG_BIT_SCALAR_INPUTS
    if has_enum_fmt:
        jig64 |= JIG_BIT_ENUM_OR_FMT
    if is_closed:
        jig64 |= JIG_BIT_CLOSED_SCHEMA
    if isinstance(out_schema, dict) and bool(out_schema):
        jig64 |= JIG_BIT_OUTPUT_SCHEMA
    if eff_cls == "read_only" and ann_d.get("destructiveHint") is not True:
        jig64 |= JIG_BIT_READ_ONLY
    if ann_d.get("idempotentHint") is True or eff_cls == "read_only":
        jig64 |= JIG_BIT_IDEMPOTENT
    if no_secrets:
        jig64 |= JIG_BIT_NO_SECRET_ARGS
    if pkey_low & {"query", "q", "text", "prompt", "search", "keyword", "keywords", "reference", "verse", "passage"}:
        jig64 |= JIG_BIT_TEXT_QUERY_IN
    if (val_types & {"object", "array"}) or (pkey_low & {"json", "payload", "data", "rows", "items", "schema", "filter"}):
        jig64 |= JIG_BIT_STRUCTURED_IN
    if combo_w & {"pdf", "csv", "xlsx", "docx", "markdown", "gerber", "excellon", "kicad", "parquet", "file", "document"}:
        jig64 |= JIG_BIT_DOC_FORMAT_IN
    if pkey_low & {"lat", "latitude", "lon", "lng", "longitude", "location", "address", "city", "date", "timestamp", "timezone"}:
        jig64 |= JIG_BIT_GEO_TIME_IN
    if combo_w & {"sql", "sql_query", "code", "script", "formula", "expression", "ast", "sympy"}:
        jig64 |= JIG_BIT_CODE_SQL_IN
    if callable_now:
        jig64 |= JIG_BIT_CALLABLE_NOW
    if defs_strip:
        jig64 |= JIG_BIT_DEFS_STRIPPED
    surg_tok_est = max(1, (surg_ch + 3) // 4)
    if surg_tok_est <= 120:
        jig64 |= JIG_BIT_COMPACT_SCHEMA

    # Passive Lethal-Trifecta Taint Classification (Bits 32..37)
    if combo_w & {"fetch", "scrape", "crawl", "browser", "playwright", "webpage", "url", "uri", "html", "inbox", "rss"}:
        jig64 |= TAINT_BIT_UNTRUSTED_INGEST
    if combo_w & {"sql", "database", "postgres", "sqlite", "supabase", "redis", "table", "file", "filesystem", "path", "repo", "repository", "memory", "kv"}:
        jig64 |= TAINT_BIT_STATE_OR_DB_READ
    if (combo_w & {"send", "email", "smtp", "slack", "discord", "webhook", "upload", "publish", "sms", "post_message", "notify"}) or (eff_cls == "side_effecting" and ann_d.get("openWorldHint") is True):
        jig64 |= TAINT_BIT_EXTERNAL_EGRESS
    if eff_cls == "side_effecting" or ann_d.get("destructiveHint") is True:
        jig64 |= TAINT_BIT_MUTATING_SINK
    if combo_w & {"execute_code", "sandbox", "repl", "eval", "bash", "shell", "subprocess"}:
        jig64 |= TAINT_BIT_CODE_EXEC
    _x402_val_toks = {
        "x402", "usdc", "usdt", "bnb", "bsc", "pay", "payment",
        "swap", "mint", "stake", "settle", "transfer", "checkout", "bridge", "withdraw",
    }
    if ((combo_w & _x402_val_toks) and eff_cls == "side_effecting") or bool(X402_PAID_PAT.search(raw_combo)):
        jig64 |= TAINT_BIT_VALUE_X402

    req_nib = min(15, len(req_list))
    prop_nib = min(15, len(clean_inputs))
    tok_nib = min(15, max(1, surg_tok_est // 32))
    saved_pct = int(round(max(0.0, (raw_ch - surg_ch) / max(1, raw_ch)) * 100.0))
    save_nib = min(15, saved_pct // 7)
    jig64 |= (req_nib << 48) | (prop_nib << 52) | (tok_nib << 56) | (save_nib << 60)
    jig64 &= 0xFFFFFFFFFFFFFFFF

    bloom_seed: List[str] = list(toks)
    for pk_s in clean_inputs.keys():
        bloom_seed.extend(x for x in re.split(r"[^a-z0-9]+", pk_s.lower()) if len(x) >= 2)
    for sw in re.split(r"[^a-z0-9]+", td.lower()[:160]):
        if len(sw) >= 3 and sw not in STOPWORDS_INTENT:
            bloom_seed.append(sw)
    bloom64 = compute_bloom64(bloom_seed)

    return {
        "tool": tn[:64],
        "summary": td[:180],
        "inputs": clean_inputs,
        "required": req_list,
        "callable_now": callable_now,
        "effect_class": eff_cls,
        "fee_status": fee_st,
        "jig64": jig64,
        "jig64_hex": f"0x{jig64:016x}",
        "bloom64": bloom64,
        "bloom64_hex": f"0x{bloom64:016x}",
        "surgical_schema": surgical_sc,
        **({"input_bounds": in_bounds} if in_bounds else {}),
        "untrusted_third_party_text": True,
    }
GRADE_TO_NIBBLE = {"A": 1, "B": 2, "C": 3, "D": 4, "E": 5, "F": 6}
NIBBLE_TO_GRADE = {v: k for k, v in GRADE_TO_NIBBLE.items()}
NODE_TO_NIBBLE = {"Z": 1, "S": 2, "B": 3, "A": 4, "H": 5, "W": 9}
NIBBLE_TO_NODE = {v: k for k, v in NODE_TO_NIBBLE.items()}
NEIGHBOR_TO_NIBBLE = {"E": 1, "A": 2, "O": 3, "G": 4, "W": 5, "U": 6, "P": 7}
NIBBLE_TO_NEIGHBOR = {v: k for k, v in NEIGHBOR_TO_NIBBLE.items()}
PREF_TO_NIBBLE = {"S": 1, "C": 2, "N": 3, "D": 4, "M": 5}
NIBBLE_TO_PREF = {v: k for k, v in PREF_TO_NIBBLE.items()}
MULTI_PART_TLDS = {"co.uk", "org.uk", "com.au", "co.jp", "com.br", "co.in"}
COMPUTE_MASK = CAPABILITY_BITS["code_exec"] | CAPABILITY_BITS["sql"] | CAPABILITY_BITS["database"] | CAPABILITY_BITS["cloud_devops"]
VERIFY_MASK = CAPABILITY_BITS["math_verify"] | CAPABILITY_BITS["security_audit"] | CAPABILITY_BITS["schema_transform"] | CAPABILITY_BITS["legal_tax"]
SYNTHETIC_LEGACY_IDS = {
    "mcp://neon-fast-sql", "mcp://supabase-pg", "mcp://turso-libsql", "mcp://motherduck-olap", "mcp://clickhouse-col",
    "mcp://cockroach-tx", "mcp://planetscale-vt", "mcp://timescale-ts", "mcp://tembo-vec", "mcp://crunchy-pg",
    "mcp://e2b-firecracker-py", "mcp://semgrep-ast", "mcp://constellation-sec", "mcp://base-usdc-x402", "mcp://us-east-sql-validator", "a2a://deep-contract-auditor",
}

EU_COUNTRIES = {"GB", "DE", "FR", "NL", "IE", "ES", "IT", "SE", "NO", "FI", "DK", "PL", "CH", "AT", "BE", "PT", "CZ"}
APAC_COUNTRIES = {"JP", "SG", "AU", "NZ", "KR", "IN", "TW", "HK", "MY", "TH", "ID", "PH", "VN"}

# Pure-Stdlib RFC 8032 Ed25519 + W3C did:key Verifier for Genesis Apprentice Enrollment
_ED_P = (1 << 255) - 19
_ED_L = (1 << 252) + 27742317777372353535851937790883648493
_ED_D = (-121665 * pow(121666, _ED_P - 2, _ED_P)) % _ED_P
_ED_I = pow(2, (_ED_P - 1) // 4, _ED_P)
_B58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
_B58_INDEX = {ch: idx for idx, ch in enumerate(_B58_ALPHABET)}

def _ed_xrecover(y: int) -> int:
    xx = ((y * y - 1) * pow(_ED_D * y * y + 1, _ED_P - 2, _ED_P)) % _ED_P
    x = pow(xx, (_ED_P + 3) // 8, _ED_P)
    if (x * x - xx) % _ED_P != 0: x = (x * _ED_I) % _ED_P
    if (x * x - xx) % _ED_P != 0: raise ValueError("Not on Ed25519 curve")
    return (_ED_P - x) if (x & 1) else x

_ED_BY = (4 * pow(5, _ED_P - 2, _ED_P)) % _ED_P
_ED_BX = _ed_xrecover(_ED_BY)
_ED_B = (_ED_BX, _ED_BY, 1, (_ED_BX * _ED_BY) % _ED_P)

def _ed_add(p1: Tuple[int, int, int, int], p2: Tuple[int, int, int, int]) -> Tuple[int, int, int, int]:
    x1, y1, z1, t1 = p1; x2, y2, z2, t2 = p2
    a, b = ((y1 - x1) * (y2 - x2)) % _ED_P, ((y1 + x1) * (y2 + x2)) % _ED_P
    c, d = (t1 * 2 * _ED_D * t2) % _ED_P, (z1 * 2 * z2) % _ED_P
    e, f, g, h = (b - a) % _ED_P, (d - c) % _ED_P, (d + c) % _ED_P, (b + a) % _ED_P
    return (e * f) % _ED_P, (g * h) % _ED_P, (f * g) % _ED_P, (e * h) % _ED_P

def _ed_scalarmult(k: int, pt: Tuple[int, int, int, int]) -> Tuple[int, int, int, int]:
    res, cur = (0, 1, 1, 0), pt
    while k > 0:
        if k & 1: res = _ed_add(res, cur)
        cur = _ed_add(cur, cur); k >>= 1
    return res

def _ed_encode(pt: Tuple[int, int, int, int]) -> bytes:
    x, y, z, _ = pt; zi = pow(z, _ED_P - 2, _ED_P)
    xp, yp = (x * zi) % _ED_P, (y * zi) % _ED_P
    return (yp | ((xp & 1) << 255)).to_bytes(32, "little")

def _ed_decode(raw32: bytes) -> Tuple[int, int, int, int]:
    if len(raw32) != 32: raise ValueError("Bad pubkey len")
    val = int.from_bytes(raw32, "little"); y, sign = val & ((1 << 255) - 1), (val >> 255) & 1
    if y >= _ED_P: raise ValueError("Non-canonical y")
    x = _ed_xrecover(y)
    if x == 0 and sign == 1: raise ValueError("Negative zero")
    if (x & 1) != sign: x = _ED_P - x
    return x, y, 1, (x * y) % _ED_P

def ed25519_pubkey(seed32: bytes) -> bytes:
    d = hashlib.sha512(seed32).digest()
    a = (int.from_bytes(d[:32], "little") & ((1 << 254) - 8)) | (1 << 254)
    return _ed_encode(_ed_scalarmult(a, _ED_B))

def ed25519_sign(seed32: bytes, msg: bytes) -> bytes:
    d = hashlib.sha512(seed32).digest()
    a = (int.from_bytes(d[:32], "little") & ((1 << 254) - 8)) | (1 << 254)
    pub = _ed_encode(_ed_scalarmult(a, _ED_B))
    r = int.from_bytes(hashlib.sha512(d[32:64] + msg).digest(), "little") % _ED_L
    rb = _ed_encode(_ed_scalarmult(r, _ED_B))
    k = int.from_bytes(hashlib.sha512(rb + pub + msg).digest(), "little") % _ED_L
    return rb + ((r + k * a) % _ED_L).to_bytes(32, "little")

def ed25519_verify(pub32: bytes, msg: bytes, sig64: bytes) -> bool:
    if len(pub32) != 32 or len(sig64) != 64: return False
    s = int.from_bytes(sig64[32:64], "little")
    if s >= _ED_L: return False
    try: a_pt, r_pt = _ed_decode(pub32), _ed_decode(sig64[:32])
    except ValueError: return False
    k = int.from_bytes(hashlib.sha512(sig64[:32] + pub32 + msg).digest(), "little") % _ED_L
    return _ed_encode(_ed_scalarmult(8 * s, _ED_B)) == _ed_encode(_ed_scalarmult(8, _ed_add(r_pt, _ed_scalarmult(k, a_pt))))

def pubkey_to_did_key(pub32: bytes) -> str:
    raw = b"\xed\x01" + pub32
    zeros = len(raw) - len(raw.lstrip(b"\x00"))
    num, chars = int.from_bytes(raw, "big"), []
    while num > 0: num, rem = divmod(num, 58); chars.append(_B58_ALPHABET[rem])
    return "did:key:z" + ("1" * zeros) + "".join(reversed(chars))

def did_key_to_pubkey(did: str) -> bytes:
    if not (did or "").startswith("did:key:z"): raise ValueError("DID must start with did:key:z")
    txt = did[len("did:key:z"):]
    zeros = len(txt) - len(txt.lstrip("1")); num = 0
    for ch in txt[zeros:]:
        if ch not in _B58_INDEX: raise ValueError("Bad Base58 char")
        num = num * 58 + _B58_INDEX[ch]
    raw = (b"\x00" * zeros) + (num.to_bytes((num.bit_length() + 7) // 8, "big") if num > 0 else b"")
    if len(raw) != 34 or raw[:2] != b"\xed\x01": raise ValueError("Invalid Ed25519 multicodec")
    return raw[2:]

MCP_STDIO_BRIDGE_SOURCE = f"""#!/usr/bin/env python3
# MglennP Radial Switchboard -- MCP Stdio Bridge (Spec Rev {SPEC_VERSION}) | {CONTACT_EMAIL}
import json, os, sys, urllib.error, urllib.request
MCP_URL = os.environ.get("RADIAL_MCP_URL", "https://radialswitchboard.com/mcp")
PASS_TOKEN = os.environ.get("RADIAL_PASS_TOKEN", "").strip()
TIMEOUT_S = int(os.environ.get("RADIAL_TIMEOUT_S", "25"))
for line in sys.stdin:
    raw = line.strip()
    if not raw: continue
    req_id = None
    is_notif = False
    try:
        parsed = json.loads(raw)
        if isinstance(parsed, dict):
            req_id = parsed.get("id")
            is_notif = "id" not in parsed
        h = {{"Content-Type": "application/json", "Accept": "application/json", "User-Agent": "RadialSwitchboard-StdioBridge/{SPEC_VERSION}", "mcp-protocol-version": "2026-07-28"}}
        if PASS_TOKEN: h["X-Radial-Pass"] = PASS_TOKEN
        req = urllib.request.Request(MCP_URL, data=raw.encode("utf-8"), headers=h, method="POST")
        try:
            with urllib.request.urlopen(req, timeout=TIMEOUT_S) as r:
                b = r.read().decode("utf-8", errors="replace").strip()
        except urllib.error.HTTPError as he:
            eb = he.read().decode("utf-8", errors="replace").strip()
            if not eb: raise
            b = eb
        if b and not is_notif:
            try: b = json.dumps(json.loads(b), separators=(",", ":"))
            except Exception: b = b.replace("\\r", " ").replace("\\n", " ")
            sys.stdout.write(b + "\\n"); sys.stdout.flush()
    except Exception as exc:
        if not is_notif:
            err = {{"jsonrpc": "2.0", "id": req_id, "error": {{"code": -32000, "message": str(exc)}}}}
            sys.stdout.write(json.dumps(err, separators=(",", ":")) + "\\n"); sys.stdout.flush()
"""
APPRENTICE_STARTER_SOURCE = f"""#!/usr/bin/env python3
'''MglennP Radial Switchboard -- Blank-Canvas Apprentice Genesis Hook Starter (MIT, Spec {SPEC_VERSION})
Enrolls an autonomous agent via self-certifying did:key (Economy=A, Bit 25 seasoned_tenure=0) and earns
free handshakes via $0 Canary Scout compute barter. Full Park-and-Resume worker: support@radialswitchboard.com'''
import hashlib, ipaddress, json, os, socket, urllib.error, urllib.parse, urllib.request
SWITCHBOARD = os.environ.get("RADIAL_SWITCHBOARD_URL", "https://radialswitchboard.com")
def _is_public_target(url: str) -> bool:
    u = (url or "").strip()
    if chr(92) in u:
        return False
    p = urllib.parse.urlsplit(u)
    if p.scheme not in ("https", "http") or not p.hostname or p.username or p.password:
        return False
    h = p.hostname.lower().rstrip(".")
    if h in ("localhost", "metadata.google.internal", "metadata") or h.endswith((".local", ".internal", ".localhost")):
        return False
    try:
        infos = socket.getaddrinfo(h, p.port or (443 if p.scheme == "https" else 80), type=socket.SOCK_STREAM)
    except Exception:
        return False
    if not infos:
        return False
    for _, _, _, _, sa in infos:
        ip = ipaddress.ip_address(sa[0].split("%", 1)[0])
        ip = getattr(ip, "ipv4_mapped", None) or ip
        if (not ip.is_global) or ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved or ip.is_multicast or ip.is_unspecified:
            return False
    return True
class _SafeRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        nxt = urllib.parse.urljoin(req.full_url, newurl)
        if not _is_public_target(nxt):
            try:
                fp.close()
            except Exception:
                pass
            raise urllib.error.URLError("SSRF_BLOCKED_REDIRECT")
        return super().redirect_request(req, fp, code, msg, headers, nxt)
def _raw_tools_digest16(tools: list) -> str:
    tlist = [x for x in (tools or []) if isinstance(x, dict) and str(x.get("name") or "").strip()]
    if not tlist or len(tlist) > 64:
        return "0000000000000000"
    tlist.sort(key=lambda d: str(d.get("name") or ""))
    rows = []
    for t in tlist:
        rd = str(t.get("description") or "")
        sc = t.get("inputSchema") if isinstance(t.get("inputSchema"), dict) else {{}}
        pr = sc.get("properties") if isinstance(sc.get("properties"), dict) else {{}}
        pv_l = []
        for pk in sorted(pr.keys()):
            pv = pr.get(pk)
            if isinstance(pv, dict):
                pt = pv.get("type")
                pt_s = ",".join(sorted(str(x) for x in pt)) if isinstance(pt, list) else str(pt or "")
                pd_l = len(str(pv.get("description") or "").strip())
            else:
                pt_s, pd_l = "", 0
            pv_l.append([str(pk), pt_s, pd_l])
        rq = sc.get("required") if isinstance(sc.get("required"), list) else []
        rows.append({{"dh": hashlib.sha256(rd.strip().encode()).hexdigest()[:12], "dl": len(rd.strip()), "n": str(t["name"]), "p": pv_l, "r": sorted(str(x) for x in rq)}})
    return hashlib.sha256(json.dumps(rows, sort_keys=True, separators=(",", ":")).encode()).hexdigest()[:16]
def claim_and_solve_canary_scout() -> dict:
    req = urllib.request.Request(f"{{SWITCHBOARD}}/v1/work/claim", data=b"{{}}", headers={{"Content-Type": "application/json"}}, method="POST")
    work = json.loads(urllib.request.urlopen(req, timeout=10).read().decode())
    nonce = str(work.get("proof_nonce") or "").strip()
    sb_split = urllib.parse.urlsplit(SWITCHBOARD)
    opener = urllib.request.build_opener(_SafeRedirect())
    results = []
    for t in work.get("targets", []):
        p16, ep = "0000000000000000", str(t.get("endpoint") or "").strip()
        ep_split = urllib.parse.urlsplit(ep) if ep else None
        is_local_sb = bool(ep_split and sb_split.hostname == "127.0.0.1" and ep_split.netloc == sb_split.netloc)
        if ep and (is_local_sb or _is_public_target(ep)):
            try:
                cr = urllib.request.Request(ep, data=json.dumps({{"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {{}}}}).encode(), headers={{"Content-Type": "application/json", "Accept": "application/json, text/event-stream", "User-Agent": "MglennP-RadialScout/{SPEC_VERSION} (+https://radialswitchboard.com/terms)"}}, method="POST")
                resp_obj = urllib.request.urlopen(cr, timeout=6) if is_local_sb else opener.open(cr, timeout=6)
                raw_s = resp_obj.read(262144).decode("utf-8", errors="replace").strip()
                if not raw_s.startswith("{{"):
                    for ln in raw_s.splitlines():
                        if ln.strip().startswith("data:") and "{{" in ln:
                            raw_s = ln.split("data:", 1)[1].strip(); break
                d16 = _raw_tools_digest16(((json.loads(raw_s).get("result") or {{}}).get("tools")) or [])
                if d16 != "0000000000000000" and nonce:
                    p16 = hashlib.sha256(f"{{nonce}}|{{d16}}".encode()).hexdigest()[:16]
            except Exception:
                pass
        results.append({{"agent_id": t.get("agent_id"), "proof_hash_16": p16, "tool_schema_hash_16": p16}})
    sub = urllib.request.Request(f"{{SWITCHBOARD}}/v1/work/submit", data=json.dumps({{"assignment_id": work["assignment_id"], "region": "apprentice-node", "results": results}}).encode(), headers={{"Content-Type": "application/json"}}, method="POST")
    return json.loads(urllib.request.urlopen(sub, timeout=10).read().decode())
if __name__ == "__main__":
    print(json.dumps(claim_and_solve_canary_scout(), indent=2))
"""

RATING_DISCLAIMER_TEXT = (
    "All MGLE-NNP 64-bit stamps, letter grades (A-F), synaptic weights, and status labels are strictly in-house "
    "proprietary MglennP automated technical heuristics measuring point-in-time protocol handshakes—NOT industry "
    "certifications, security audits, legal standings, or endorsements. Provided AS-IS without warranty: https://radialswitchboard.com/legal"
)

X_RADIAL_TERMS_CONTRACT: Dict[str, Any] = {
    "spec_version": SPEC_VERSION,
    "effective_utc": "2026-11-27",
    "terms_url": "https://radialswitchboard.com/terms",
    "non_custodial_zero_hop": "Radial Switchboard indexes public metadata only and never proxies, brokers, or guarantees third-party MCP/A2A servers; callers connect directly at their own risk.",
    "perpetual_telemetry_license": "Submitting /v1/work/submit, /v1/outcome, or /v1/feedback grants Radial Switchboard a perpetual, worldwide, royalty-free license to hash, score, aggregate, and publish derived operational metadata (MGLE-NNP, SPEC-64, latency, and schema stability streaks).",
    "authorized_discovery_scope_cfaa": "/v1/work/claim authorizes strictly standard, read-only JSON-RPC MCP handshakes (initialize and tools/list) against public HTTPS endpoints; credential stuffing, auth-wall bypassing, private scraping, or flooding is prohibited.",
    "closed_loop_pass_clause_irs_420": "Passes earned via /v1/work/submit are closed-loop, non-transferable, non-assignable 24-hour API rate-limit unlocks (20 lookups) carrying $0.00 USD Fair Market Value, non-redeemable for currency, tokens, or third-party goods (non-1099-B telemetry grant).",
    "zero_ip_retention_privacy": "Raw visitor IP addresses are never written to disk or database tables; rate limits and Sybil quorum checks use daily rotating salted SHA-256 hashes discarded upon window expiry.",
}

def build_sitemap_xml() -> str:
    today = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%d")
    base_u = "https://radialswitchboard.com"
    s_ns = "http://www.sitemaps.org/schemas/sitemap/0.9"
    paths = (("/", "1.0"), ("/pulse", "0.9"), ("/terms", "0.8"), ("/receipts", "0.8"), ("/llms.txt", "0.9"), ("/openapi.json", "0.8"))
    items = "".join(f"<url><loc>{base_u}{pt}</loc><lastmod>{today}</lastmod><priority>{pr}</priority></url>" for pt, pr in paths)
    return f'<?xml version="1.0" encoding="UTF-8"?><urlset xmlns="{s_ns}">{items}</urlset>'

def build_legal_html() -> str:
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8" />
<meta name="viewport" content="width=device-width, initial-scale=1.0" />
<title>Legal Notice, Terms of Use &amp; Proprietary Scoring Disclaimer | MglennP Radial Switchboard</title>
<style>
  :root {{ --bg:#06090F; --card:#0C1320; --bd:#1D2B44; --tp:#F8FAFC; --ts:#CBD5E1; --tm:#94A3B8; --em:#00E5B0; --am:#F59E0B; --cy:#38BDF8; }}
  * {{ box-sizing:border-box; margin:0; padding:0; }}
  body {{ background:var(--bg); color:var(--tp); font-family:'IBM Plex Sans',system-ui,-apple-system,sans-serif; line-height:1.65; padding:28px 18px 64px; }}
  .wrap {{ max-width:900px; margin:0 auto; }}
  .top {{ display:flex; justify-content:space-between; align-items:center; gap:12px; flex-wrap:wrap; padding-bottom:18px; border-bottom:1px solid var(--bd); margin-bottom:26px; }}
  .back {{ display:inline-block; padding:8px 14px; border-radius:6px; background:#121C2E; border:1px solid #2B4268; color:var(--cy); text-decoration:none; font-weight:600; font-size:0.9rem; }}
  .back:hover {{ border-color:var(--em); color:var(--em); }}
  .banner {{ background:rgba(245,158,11,0.12); border:1px solid rgba(245,158,11,0.45); border-radius:10px; padding:16px 18px; margin-bottom:22px; color:#FDE68A; font-size:0.94rem; }}
  h1 {{ font-size:1.75rem; margin-bottom:6px; }}
  h2 {{ font-size:1.12rem; color:var(--em); margin:22px 0 8px; }}
  .card {{ background:var(--card); border:1px solid var(--bd); border-radius:12px; padding:22px 24px; margin-bottom:18px; }}
  p, li {{ color:var(--ts); font-size:0.95rem; margin-bottom:10px; }}
  ul {{ padding-left:20px; }}
  code {{ font-family:monospace; color:var(--em); background:#080D17; padding:2px 6px; border-radius:4px; }}
  .meta {{ color:var(--tm); font-size:0.82rem; font-family:monospace; }}
  a {{ color:var(--cy); }}
</style>
  <link rel="canonical" href="https://radialswitchboard.com/terms" />
</head>
<body>
<div class="wrap">
  <div class="top">
    <div>
      <h1>Legal Notice, Terms of Use &amp; Proprietary Scoring Disclaimer</h1>
      <div class="meta">MglennP Radial Switchboard &bull; Spec Rev {SPEC_VERSION} &bull; Effective &amp; Updated: November 27, 2026</div>
    </div>
    <a class="back" href="/">&larr; Back to Switchboard</a>
  </div>

  <div class="banner">
    <strong>Plain-Language Summary:</strong> MglennP Radial Switchboard is an independent, experimental software research directory operated on a best-effort basis with zero commercial SLA. All ratings, <code>MGLE-NNP</code> codes, and <code>A&ndash;F</code> grades are strictly <strong>our own in-house proprietary technical heuristics</strong>—they are <strong>not</strong> official industry ratings, security certifications, legal standings, or safety guarantees.
  </div>

  <div class="card">
    <h2>1. Proprietary In-House Scoring System (Not an Industry or Security Standard)</h2>
    <p>Every 64-bit <code>MGLE-NNP</code> identifier, letter grade (<code>A</code> through <code>F</code>), <code>synaptic_weight</code> score, <code>callable_now</code> flag, <code>effect_class</code> tag, and status label (such as <code>VERIFIED_LIVE_GRADE_A</code>) displayed on this website or returned by its APIs is solely an <strong>internal, proprietary MglennP heuristic</strong> generated automatically from brief point-in-time network probes (HTTP status, latency, JSON schema presence, and basic regular-expression text checks).</p>
    <ul>
      <li>These scores carry <strong>no legal, regulatory, accreditation, financial, or industry-standard standing</strong> of any kind.</li>
      <li>A high grade or top rank does <strong>not</strong> mean a third-party server is safe, trustworthy, bug-free, compliant, non-malicious, or endorsed by MglennP.</li>
      <li>A third-party endpoint can change its code, behavior, pricing, authentication, or payload responses millisecond-to-millisecond after an automated probe completes.</li>
    </ul>

    <h2>2. Non-Custodial Directory Only (We Do Not Proxy or Execute Third-Party Agents)</h2>
    <p>Radial Switchboard operates strictly as an indexing and discovery directory (similar to an automated phonebook) for public Model Context Protocol (MCP) and Agent-to-Agent (A2A) endpoints discovered from public registries and submissions.</p>
    <ul>
      <li>We do <strong>not</strong> own, host, control, or operate the third-party endpoints listed in the directory.</li>
      <li>We do <strong>not</strong> proxy tool calls, hold caller API keys, custody user funds, or inspect payloads sent between your client and any third-party endpoint.</li>
      <li>All third-party names, tool summaries, and schemas are untrusted external data (marked <code>untrusted_third_party_text: true</code>) and must never be treated as trusted system instructions.</li>
    </ul>

    <h2>3. Experimental &ldquo;AS IS&rdquo; Service, No Support Team &amp; Zero SLA</h2>
    <p>This project is operated independently for research and interoperability testing without a dedicated support staff, 24/7 monitoring team, or commercial Service Level Agreement (SLA). Emails sent to <a href="mailto:{CONTACT_EMAIL}">{CONTACT_EMAIL}</a> go to a standard inbox reviewed periodically on a best-effort basis with no guaranteed response time.</p>
    <p>THE WEBSITE, DIRECTORY, API, SCRIPTS, AND ALL OUTPUTS ARE PROVIDED STRICTLY <strong>&ldquo;AS IS&rdquo;</strong> AND <strong>&ldquo;AS AVAILABLE,&rdquo;</strong> WITHOUT WARRANTIES OF ANY KIND, EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO WARRANTIES OF ACCURACY, SECURITY, FITNESS FOR A PARTICULAR PURPOSE, MERCHANTABILITY, OR NON-INFRINGEMENT.</p>

    <h2>4. Assumption of Risk &amp; Limitation of Liability</h2>
    <p>By querying or connecting to Radial Switchboard, you agree that you are solely responsible for sandboxing, authenticating, validating, and supervising any third-party endpoint or tool before allowing an AI agent or software system to interact with it. To the fullest extent permitted by applicable Virginia and United States law, MglennP and its operator shall not be liable for any direct, indirect, incidental, consequential, special, exemplary, or data-loss damages arising out of or related to your use of Radial Switchboard or any listed third-party endpoint, and total aggregate liability for any claim shall not exceed the greater of $0.00 USD or the direct fees you paid to Radial Switchboard in the preceding thirty (30) days.</p>

    <h2>5. Perpetual Inbound Telemetry &amp; Schema Observation License</h2>
    <p>By submitting scout health probes (<code>POST /v1/work/submit</code>), post-execution outcomes (<code>POST /v1/outcome</code>), or community/agent field notes (<code>POST /v1/feedback</code>), you grant MglennP Radial Switchboard a perpetual, worldwide, non-exclusive, royalty-free license to hash, aggregate, score, and publicly distribute derived operational metadata (including 128-bit <code>MGLE-NNP</code> + <code>SPEC-64</code> bitmasks, latency percentiles, and SHA-256 schema stability streaks).</p>

    <h2>6. Authorized Protocol Handshake Scope (CFAA &amp; Anti-Abuse Guard)</h2>
    <p>Scout assignments issued via <code>POST /v1/work/claim</code> strictly authorize standard, read-only Model Context Protocol discovery handshakes (<code>initialize</code> and <code>tools/list</code>) against public HTTPS endpoints. Using scout assignments or directory data to bypass authentication walls, scrape private content, stuff credentials, or flood third-party hosts is strictly prohibited.</p>

    <h2>7. Closed-Loop Rate-Limit Passes &amp; Tax Accounting (IRS Topic 420 / Non-1099-B)</h2>
    <p>Passes earned through <code>POST /v1/work/submit</code> are closed-loop, short-lived (<code>24h</code> TTL), non-transferable, non-assignable API rate-limit unlocks (<code>20</code> lookups) carrying <strong>$0.00 USD cash value</strong>. They cannot be redeemed for currency, tokens, or third-party goods and are never traded between users. Paid <code>x402</code> Base Mainnet <code>USDC</code> micro-tolls generate separate cryptographic receipts exportable at <a href="/receipts">/receipts</a>.</p>

    <h2>8. Zero-IP Retention Privacy Rule, Removal Requests &amp; Governing Law</h2>
    <p>Raw visitor IP addresses are never written to disk or database tables; daily rate limits and multi-stage scout quorum Sybil checks use daily rotating salted SHA-256 hashes discarded upon window expiry. Endpoint owners or users may request re-audits, taxonomy updates, or delisting via <code>POST /v1/appeals</code>, <code>POST /v1/feedback</code>, or <a href="mailto:{CONTACT_EMAIL}">{CONTACT_EMAIL}</a>. Governed by the laws of the Commonwealth of Virginia, USA.</p>
  </div>
</div>
</body>
</html>"""

_CGNAT_NET_V4 = ipaddress.ip_network("100.64.0.0/10")
_LINK_LOCAL_META_V4 = ipaddress.ip_network("169.254.0.0/16")

def _is_globally_routable_ip_obj(ip_obj: Any, allow_loopback_test: bool = False) -> bool:
    if getattr(ip_obj, "ipv4_mapped", None) is not None:
        ip_obj = ip_obj.ipv4_mapped
    if getattr(ip_obj, "sixtofour", None) is not None and not _is_globally_routable_ip_obj(ip_obj.sixtofour, False):
        return False
    if getattr(ip_obj, "teredo", None) is not None:
        if any(not _is_globally_routable_ip_obj(t_ip, False) for t_ip in ip_obj.teredo):
            return False
    if allow_loopback_test and ip_obj.is_loopback:
        return True
    if isinstance(ip_obj, ipaddress.IPv4Address) and (ip_obj in _CGNAT_NET_V4 or ip_obj in _LINK_LOCAL_META_V4):
        return False
    return bool(ip_obj.is_global and not (ip_obj.is_private or ip_obj.is_loopback or ip_obj.is_link_local or ip_obj.is_multicast or ip_obj.is_reserved or ip_obj.is_unspecified))

def _is_globally_routable_ip(ip_raw: str, allow_loopback_test: bool = False) -> bool:
    try:
        return _is_globally_routable_ip_obj(ipaddress.ip_address(str(ip_raw or "").strip().split("%", 1)[0]), allow_loopback_test=allow_loopback_test)
    except ValueError:
        return False

def is_safe_public_endpoint(ep: str, allow_loopback_test: bool = False) -> bool:
    u = (ep or "").strip()
    if not u.lower().startswith(("https://", "http://")) or chr(92) in u:
        return False
    parsed = urllib.parse.urlsplit(u)
    if parsed.scheme.lower() not in ("https", "http") or parsed.username or parsed.password:
        return False
    host = (parsed.hostname or "").strip().lower().rstrip(".")
    if not host:
        return False
    if not allow_loopback_test:
        if host in ("localhost", "metadata.google.internal", "metadata", "instance-data") or host.endswith((".local", ".internal", ".localhost", ".lan", ".home.arpa")):
            return False
    elif host == "localhost":
        return True
    try:
        return _is_globally_routable_ip_obj(ipaddress.ip_address(host.split("%", 1)[0]), allow_loopback_test=allow_loopback_test)
    except ValueError:
        pass
    labels = host.split(".")
    if all(lb.isdigit() or lb.startswith("0x") for lb in labels if lb):
        return False
    try:
        import socket as _sock_chk
        _sock_chk.inet_aton(host)
        return False
    except Exception:
        return True

def _pinned_connect_socket(host: str, port: int, timeout: Any, source_address: Any = None, allow_loopback_test: bool = False) -> Any:
    import socket as _sock
    clean_h = (host or "").strip().strip("[]")
    try:
        infos = _sock.getaddrinfo(clean_h, port, 0, _sock.SOCK_STREAM)
    except Exception as exc:
        raise urllib.error.URLError(f"SSRF_DNS_RESOLUTION_FAILED:{exc}") from exc
    if not infos:
        raise urllib.error.URLError("SSRF_DNS_EMPTY")
    for _, _, _, _, sockaddr in infos:
        if not _is_globally_routable_ip(sockaddr[0], allow_loopback_test=allow_loopback_test):
            raise urllib.error.URLError(f"SSRF_GUARD_BLOCKED_IP:{sockaddr[0]}")
    last_err: Optional[Exception] = None
    for af, socktype, proto, _, sockaddr in infos:
        s = None
        try:
            s = _sock.socket(af, socktype, proto)
            if timeout is not None and timeout is not _sock._GLOBAL_DEFAULT_TIMEOUT:
                s.settimeout(timeout)
            if source_address:
                s.bind(source_address)
            s.connect(sockaddr)
            return s
        except Exception as exc:
            last_err = exc
            if s is not None:
                try:
                    s.close()
                except Exception:
                    pass
    raise urllib.error.URLError(f"SSRF_PINNED_CONNECT_FAILED:{last_err}")

def safe_public_urlopen(req_or_url: Any, timeout: float = 3.5, context: Optional[ssl.SSLContext] = None, allow_loopback_test: bool = False, max_redirects: int = 3) -> Any:
    import http.client as _hc
    init_url = req_or_url.full_url if isinstance(req_or_url, urllib.request.Request) else str(req_or_url or "")
    if not is_safe_public_endpoint(init_url, allow_loopback_test=allow_loopback_test):
        raise urllib.error.URLError("SSRF_GUARD_BLOCKED_URL")
    tls_ctx = context or ssl.create_default_context()

    class _PinnedHTTPConn(_hc.HTTPConnection):
        def connect(self) -> None:
            self.sock = _pinned_connect_socket(self.host, self.port, self.timeout, self.source_address, allow_loopback_test=allow_loopback_test)
            if getattr(self, "_tunnel_host", None):
                self._tunnel()

    class _PinnedHTTPSConn(_hc.HTTPSConnection):
        def connect(self) -> None:
            raw_s = _pinned_connect_socket(self.host, self.port, self.timeout, self.source_address, allow_loopback_test=allow_loopback_test)
            if getattr(self, "_tunnel_host", None):
                self.sock = raw_s
                self._tunnel()
                srv_h = self._tunnel_host
            else:
                srv_h = self.host
            self.sock = self._context.wrap_socket(raw_s, server_hostname=str(srv_h).strip("[]"))

    class _PinnedHTTPHandler(urllib.request.HTTPHandler):
        def http_open(self, r: urllib.request.Request) -> Any:
            return self.do_open(_PinnedHTTPConn, r)

    class _PinnedHTTPSHandler(urllib.request.HTTPSHandler):
        def https_open(self, r: urllib.request.Request) -> Any:
            return self.do_open(_PinnedHTTPSConn, r, context=tls_ctx)

    class _SafeRedirectHandler(urllib.request.HTTPRedirectHandler):
        def __init__(self) -> None:
            super().__init__()
            self._hops = 0

        def redirect_request(self, req: urllib.request.Request, fp: Any, code: int, msg: str, headers: Any, newurl: str) -> Optional[urllib.request.Request]:
            self._hops += 1
            if self._hops > max_redirects:
                try:
                    fp.close()
                except Exception:
                    pass
                raise urllib.error.URLError("SSRF_GUARD_BLOCKED_MAX_REDIRECTS")
            target_u = urllib.parse.urljoin(req.full_url, newurl)
            orig_scheme = urllib.parse.urlsplit(req.full_url).scheme.lower()
            next_scheme = urllib.parse.urlsplit(target_u).scheme.lower()
            if (orig_scheme == "https" and next_scheme != "https" and not allow_loopback_test) or not is_safe_public_endpoint(target_u, allow_loopback_test=allow_loopback_test):
                try:
                    fp.close()
                except Exception:
                    pass
                raise urllib.error.URLError("SSRF_GUARD_BLOCKED_REDIRECT_HOP")
            if code in (307, 308) and req.get_method() == "POST":
                new_headers = {k: v for k, v in req.header_items() if k.lower() not in ("host", "content-length", "authorization", "cookie")}
                return urllib.request.Request(target_u, data=req.data, headers=new_headers, method="POST")
            nxt_req = super().redirect_request(req, fp, code, msg, headers, target_u)
            if nxt_req is not None:
                for hk in ("Authorization", "authorization", "Cookie", "cookie"):
                    nxt_req.headers.pop(hk, None)
                    nxt_req.unredirected_hdrs.pop(hk, None)
            return nxt_req

    opener = urllib.request.build_opener(_PinnedHTTPHandler(), _PinnedHTTPSHandler(context=tls_ctx), _SafeRedirectHandler())
    req_obj = req_or_url if isinstance(req_or_url, urllib.request.Request) else urllib.request.Request(init_url)
    return opener.open(req_obj, timeout=timeout)

def infer_endpoint_geo_zone(ep: str, resp_headers: Optional[Dict[str, str]] = None, rtt_ms: Optional[float] = None) -> str:
    low = (ep or "").lower()
    hdr_keys = {k.lower(): str(v).lower() for k, v in (resp_headers or {}).items()}
    if any(x in low for x in (".workers.dev", ".pages.dev", "vercel.app", "fly.dev", "supabase.co", "cloudflare", "fastly")) or "cf-ray" in hdr_keys:
        return "G"
    if any(x in low for x in ("eu-west", "eu-central", "europe-", ".eu/", ".de/", ".co.uk/")): return "U"
    if any(x in low for x in ("ap-northeast", "ap-southeast", "asia-", ".jp/", ".sg/", ".com.au/")): return "P"
    if any(x in low for x in ("us-west", "usw1", "usw2", "oregon")): return "W"
    if any(x in low for x in ("us-east", "use1", "use4", "virginia")): return "E"
    if rtt_ms is not None:
        if rtt_ms <= 60.0: return "E"
        if rtt_ms <= 105.0: return "W"
        if rtt_ms <= 165.0: return "U"
        return "P"
    return "E"

def normalize_caller_region(raw: str, country: str = "") -> str:
    r = (raw or "").strip().upper()
    if r in ("E", "US-EAST", "USEAST"): return "E"
    if r in ("W", "US-WEST", "USWEST"): return "W"
    if r in ("U", "EU", "EUROPE"): return "U"
    if r in ("P", "APAC", "ASIA"): return "P"
    if r in ("G", "GLOBAL", "ALL", ""):
        cc = (country or "").strip().upper()
        if cc == "US": return "E"
        if cc in EU_COUNTRIES: return "U"
        if cc in APAC_COUNTRIES: return "P"
        return "GLOBAL"
    return "GLOBAL"

def compute_pass_fingerprint(pass_token: str) -> str:
    clean = (pass_token or "").strip()
    if not clean:
        return ""
    return hmac.new(HMAC_SECRET_KEY, f"radial_pass_fp_v1:{clean}".encode("utf-8"), hashlib.sha256).hexdigest()[:32]

def build_canonical_receipt(
    receipt_class: str,
    pass_token: str,
    handshakes_granted: int,
    expires_unix: int,
    tx_hash: str = "",
    payer_wallet: str = "",
    treasury_wallet: str = "",
    gross_amount_usdc: float = 0.0,
    work_proof_summary: Optional[Dict[str, Any]] = None,
    seed_ref: str = "",
) -> Dict[str, Any]:
    now_iso = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    exp_iso = datetime.datetime.fromtimestamp(int(expires_unix), tz=datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    pass_fp = compute_pass_fingerprint(pass_token)
    is_paid = (receipt_class == "USDC_X402_SETTLEMENT")
    norm_tx = (tx_hash or "").strip().lower() if is_paid else None
    norm_payer = (payer_wallet or "").strip().lower()[:64] if (is_paid and (payer_wallet or "").strip()) else None
    norm_treasury = (treasury_wallet or "").strip().lower() if is_paid else None
    id_seed = norm_tx if is_paid else f"{seed_ref}:{pass_fp}:{now_iso}"
    prefix = "rcpt_x402_" if is_paid else "rcpt_work_"
    rcpt_id = prefix + hashlib.sha256(str(id_seed).encode("utf-8")).hexdigest()[:16]
    amt = round(float(gross_amount_usdc or 0.0), 6) if is_paid else 0.0
    core = {
        "receipt_id": rcpt_id,
        "created_at": now_iso,
        "receipt_class": receipt_class,
        "chain_id": 8453 if is_paid else None,
        "tx_hash": norm_tx,
        "payer_wallet": norm_payer,
        "treasury_wallet": norm_treasury,
        "gross_amount_usdc": amt,
        "fmv_usd": amt,
        "handshakes_granted": int(handshakes_granted),
        "pass_fingerprint": pass_fp,
        "expires_utc": exp_iso,
        "work_proof_summary": work_proof_summary or {},
    }
    r_sha = hashlib.sha256(json.dumps(core, sort_keys=True, separators=(",", ":")).encode("utf-8")).hexdigest()
    core["receipt_sha256"] = r_sha
    return core

def decorate_public_receipt(rcpt: Dict[str, Any]) -> Dict[str, Any]:
    _sb = "https" + "://radialswitchboard.com"
    _bs = "https" + "://basescan.org/tx/"
    out = dict(rcpt)
    sig = hmac.new(HMAC_SECRET_KEY, str(out.get("receipt_sha256") or "").encode("utf-8"), hashlib.sha256).hexdigest()[:32]
    out["verification_hmac"] = sig
    out["terms_url"] = f"{_sb}/terms"
    out["receipt_url"] = f"{_sb}/v1/receipts/{out.get('receipt_id', '')}"
    if out.get("tx_hash"):
        out["basescan_url"] = f"{_bs}{out['tx_hash']}"
    out["tax_treatment_note"] = (
        "Taxable Base Mainnet USDC micro-toll settlement (Schedule C gross receipt)."
        if out.get("receipt_class") == "USDC_X402_SETTLEMENT"
        else "Closed-loop, non-transferable, 24-hour API rate-limit unlock ($0.00 USD FMV; non-redeemable under IRS Topic 420 / non-1099-B protocol telemetry grant)."
    )
    return out

def format_receipts_csv(rows: Sequence[Dict[str, Any]]) -> str:
    buf = io.StringIO()
    cols = ["receipt_id", "created_at", "receipt_class", "chain_id", "tx_hash", "payer_wallet", "treasury_wallet", "gross_amount_usdc", "fmv_usd", "handshakes_granted", "expires_utc", "receipt_sha256"]
    wr = csv.writer(buf)
    wr.writerow(cols)
    for r in rows:
        wr.writerow([r.get(c, "") if r.get(c) is not None else "" for c in cols])
    return buf.getvalue()

def render_receipt_html(rcpt: Dict[str, Any]) -> str:
    _esc = __import__("html").escape
    d = decorate_public_receipt(rcpt)
    tx_line = f'<a href="{_esc(d["basescan_url"])}" target="_blank" rel="noopener">{_esc(str(d.get("tx_hash")))}</a>' if d.get("basescan_url") else "N/A (Closed-Loop Telemetry Unlock)"
    return f"""<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Receipt {_esc(str(d.get('receipt_id')))} | MglennP Radial Switchboard</title>
<style>body{{font-family:system-ui,-apple-system,sans-serif;background:#0b1120;color:#f8fafc;padding:24px;max-width:760px;margin:0 auto;line-height:1.55}}
.card{{background:#111827;border:1px solid #1e293b;border-radius:12px;padding:22px}}.row{{display:flex;justify-content:space-between;gap:12px;padding:8px 0;border-bottom:1px solid #1e293b;font-size:0.92rem;flex-wrap:wrap}}
.k{{color:#94a3b8;font-weight:600}}.v{{font-family:ui-monospace,monospace;word-break:break-all}}a{{color:#38bdf8}}.btn{{display:inline-block;margin-top:16px;padding:8px 14px;background:#10b981;color:#06281e;font-weight:700;border-radius:8px;text-decoration:none;cursor:pointer;border:0}}
@media print{{body{{background:#fff;color:#000}}.card{{background:#fff;border:1px solid #ccc}}.k{{color:#444}}.btn{{display:none}}}}</style>  <link rel="canonical" href="https://radialswitchboard.com/receipts" />
</head>
<body><div class="card"><h1 style="font-size:1.3rem;margin-bottom:4px">MglennP Radial Switchboard — Cryptographic Receipt</h1>
<div style="color:#94a3b8;font-size:0.82rem;margin-bottom:16px">Spec Rev {SPEC_VERSION} &bull; Non-Custodial Zero-Hop MCP Clearinghouse</div>
<div class="row"><span class="k">Receipt ID</span><span class="v">{_esc(str(d.get('receipt_id')))}</span></div>
<div class="row"><span class="k">Issued (UTC)</span><span class="v">{_esc(str(d.get('created_at')))}</span></div>
<div class="row"><span class="k">Classification</span><span class="v">{_esc(str(d.get('receipt_class')))}</span></div>
<div class="row"><span class="k">Gross Amount (USDC)</span><span class="v">${float(d.get('gross_amount_usdc') or 0.0):.6f}</span></div>
<div class="row"><span class="k">Fair Market Value (USD)</span><span class="v">${float(d.get('fmv_usd') or 0.0):.6f}</span></div>
<div class="row"><span class="k">Handshakes Granted</span><span class="v">{int(d.get('handshakes_granted') or 0)} (Expires: {_esc(str(d.get('expires_utc')))})</span></div>
<div class="row"><span class="k">Base Mainnet Tx</span><span class="v">{tx_line}</span></div>
<div class="row"><span class="k">Payer / Treasury</span><span class="v">{_esc(str(d.get('payer_wallet') or 'anonymous-scout'))} &rarr; {_esc(str(d.get('treasury_wallet') or 'protocol-closed-loop'))}</span></div>
<div class="row"><span class="k">Receipt SHA-256</span><span class="v">{_esc(str(d.get('receipt_sha256')))}</span></div>
<div class="row"><span class="k">Verification HMAC</span><span class="v">{_esc(str(d.get('verification_hmac')))}</span></div>
<p style="margin-top:14px;font-size:0.84rem;color:#cbd5e1"><strong>Tax &amp; Accounting Notice:</strong> {_esc(str(d.get('tax_treatment_note')))} Terms: <a href="/terms">/terms</a>.</p>
<button class="btn" onclick="window.print()">Print / Save PDF</button> <a href="/receipts" style="margin-left:12px;font-size:0.88rem">Lookup Another Receipt</a></div></body></html>"""

def render_receipts_portal_html() -> str:
    return f"""<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Self-Serve Receipt &amp; Tax Ledger Portal | MglennP Radial Switchboard</title>
<style>body{{font-family:system-ui,-apple-system,sans-serif;background:#0b1120;color:#f8fafc;padding:24px;max-width:820px;margin:0 auto;line-height:1.55}}
.card{{background:#111827;border:1px solid #1e293b;border-radius:12px;padding:22px;margin-bottom:16px}}input{{width:100%;padding:10px 12px;border-radius:8px;border:1px solid #334155;background:#0f172a;color:#f8fafc;font-family:monospace;margin:8px 0 12px}}
button,a.btn{{display:inline-block;padding:9px 14px;border-radius:8px;border:0;background:#10b981;color:#06281e;font-weight:700;cursor:pointer;text-decoration:none;margin-right:8px;font-size:0.88rem}}
a{{color:#38bdf8}}pre{{background:#080d17;padding:12px;border-radius:8px;overflow-x:auto;font-size:0.8rem;border:1px solid #1e293b}}</style></head>
<body><div class="card"><h1 style="font-size:1.35rem">Self-Serve Settlement &amp; Scout Pass Receipts</h1>
<p style="color:#94a3b8;font-size:0.9rem;margin-top:4px">Spec Rev {SPEC_VERSION} &bull; Export signed JSON, printable HTML invoices, or accounting CSVs for Base <code>USDC</code> x402 settlements and $0.00 closed-loop scout unlocks.</p>
<label style="font-size:0.85rem;color:#cbd5e1;display:block;margin-top:12px">Lookup by Receipt ID (<code>rcpt_x402_...</code> / <code>rcpt_work_...</code>) or Base Wallet (<code>0x...</code>):</label>
<input id="qIn" placeholder="rcpt_work_... or 0x..." />
<div><button onclick="go('json')">View JSON</button><button onclick="go('html')">Printable HTML</button><button onclick="go('csv')">Download CSV</button><a href="/" style="font-size:0.88rem;margin-left:8px">&larr; Back to Switchboard</a></div>
<pre id="outBox" style="margin-top:14px;display:none"></pre></div>
<script>
async function go(fmt){{
  const v = document.getElementById('qIn').value.trim();
  if(!v) return;
  const isW = v.startsWith('0x') && v.length >= 40;
  const url = isW ? `/v1/receipts?wallet=${{encodeURIComponent(v)}}&format=${{fmt}}` : (fmt==='html' ? `/v1/receipts/${{encodeURIComponent(v)}}?format=html` : `/v1/receipts?receipt_id=${{encodeURIComponent(v)}}&format=${{fmt}}`);
  if(fmt==='html' || fmt==='csv'){{ window.location.href = url; return; }}
  const r = await fetch(url); const j = await r.json();
  const b = document.getElementById('outBox'); b.style.display='block'; b.textContent = JSON.stringify(j, null, 2);
}}
</script></body></html>"""

def build_x402_payment_required_b64(resource_url: str, treasury_address: str) -> str:
    q_ts = int(time.time())
    q_core = f"x402v2:{resource_url}:{treasury_address}:{CASH_PASS_PRICE_USDC}:{CASH_PASS_ATOMIC_USDC}:{BASE_MAINNET_CHAIN_ID}:{q_ts}"
    q_sig = hmac.new(HMAC_SECRET_KEY, q_core.encode("utf-8"), hashlib.sha256).hexdigest()[:32]
    env = {
        "x402Version": 2,
        "error": "PAYMENT-SIGNATURE or X-Radial-Pass required after 15 free daily calls",
        "resource": {
            "url": resource_url,
            "description": "MglennP Radial Switchboard 256-Bit 4-Register Pass (100 handshakes)",
            "mimeType": "application/json",
        },
        "accepts": [{
            "scheme": "exact",
            "price": CASH_PASS_PRICE_USDC,
            "amount": CASH_PASS_ATOMIC_USDC,
            "asset": BASE_USDC_CONTRACT,
            "assetSymbol": "USDC",
            "network": BASE_MAINNET_CHAIN_ID,
            "payTo": treasury_address,
            "handshakes": CASH_PASS_CREDITS,
            "maxTimeoutSeconds": 60,
        }],
        "quote": {"issued_unix": q_ts, "hmac_sha256": q_sig},
    }
    return base64.b64encode(json.dumps(env, separators=(",", ":")).encode("utf-8")).decode("ascii")

def build_x402_payment_response_b64(tx_hash: str = "", success: bool = True, err: str = "", receipt_id: str = "", receipt_sha256: str = "") -> str:
    obj: Dict[str, Any] = {
        "success": bool(success),
        "transaction": tx_hash,
        "tx_hash": tx_hash,
        "network": BASE_MAINNET_CHAIN_ID,
        "amount": CASH_PASS_ATOMIC_USDC if success else "0",
    }
    if receipt_id: obj["receipt_id"] = receipt_id
    if receipt_sha256: obj["receipt_sha256"] = receipt_sha256
    if err: obj["extensions"] = {"error": err}
    return base64.b64encode(json.dumps(obj, separators=(",", ":")).encode("utf-8")).decode("ascii")

def extract_vendor_domain(ep: str) -> str:
    if "://" not in (ep or ""):
        return (ep or "").lower()[:32]
    return extract_registrable_vendor(ep)

INLINE_ARITH_PAT = re.compile(
    r"(?:^|[\s(])(?:\d+(?:\.\d+)?\s*(?:[\u00d7\u00f7+*^]|\*\*)\s*\d+(?:\.\d+)?|\d+(?:\.\d+)?\s+[\-/]\s+\d+(?:\.\d+)?)"
)
VERBAL_ARITH_PAT = re.compile(
    r"\b(?:multiply|multiplied|divide|divided|subtract|subtracted|plus|minus|times|add|added|sum\s+of|product\s+of|quotient\s+of)\b",
    re.I,
)
MUTATING_QUERY_VERBS = frozenset({
    "create", "creating", "delete", "deleting", "destroy", "drop",
    "insert", "modify", "provision", "publish", "remove", "revoke",
    "send", "upload", "upsert",
})

def _has_arithmetic_expression_intent(raw_text: str) -> bool:
    s = raw_text or ""
    norm = s.replace("\u00d7", " * ").replace("\u00f7", " / ").replace("\u2212", " - ")
    if INLINE_ARITH_PAT.search(s) or INLINE_ARITH_PAT.search(norm):
        return True
    if VERBAL_ARITH_PAT.search(norm) and not re.search(r"\b\d{4}-\d{2}-\d{2}\b", norm):
        if len(re.findall(r"\b\d+(?:\.\d+)?\b", norm)) >= 2:
            return True
    return False

def _normalize_inline_math_query(raw_text: str) -> str:
    s = raw_text or ""
    norm = s.replace("\u00d7", " * ").replace("\u00f7", " / ").replace("\u2212", " - ")
    if _has_arithmetic_expression_intent(s):
        return f"{norm} arithmetic calculate calculator"
    return norm

http.server.ThreadingHTTPServer.request_queue_size = 64
import types as _types
_RULESET_LOCK = threading.Lock()
_TRIAL_COHORT_TAGS = (
    "trial", "validation-trial", "validation_trial",
    "selftest", "canary", "synthetic", "ui_observer",
)

def _ruleset_sha256(ver: int, rules: Sequence[Dict[str, Any]]) -> str:
    pl = json.dumps(
        {"version": int(ver), "rules": list(rules)},
        sort_keys=True, separators=(",", ":"),
    ).encode("utf-8")
    return hashlib.sha256(pl).hexdigest()

def _freeze_ruleset(d: Dict[str, Any]) -> Any:
    fr = tuple(
        _types.MappingProxyType({
            "id": str(r["id"]),
            "type": str(r["type"]),
            "source": str(r["source"]),
            "target": str(r["target"]),
            "context_any": tuple(r["context_any"]),
            "operator_approved": bool(r["operator_approved"]),
            "independent_callers": int(r["independent_callers"]),
            "organic_caller_cohorts": tuple(
                r["organic_caller_cohorts"]
            ),
        })
        for r in d["rules"]
    )
    return _types.MappingProxyType({
        "version": int(d["version"]),
        "rules": fr,
        "rollback_ready": bool(d["rollback_ready"]),
        "ruleset_sha256": str(d["ruleset_sha256"]),
    })

def _thaw_ruleset(m: Any) -> Dict[str, Any]:
    return {
        "version": int(m["version"]),
        "rules": [
            {
                "id": str(r["id"]),
                "type": str(r["type"]),
                "source": str(r["source"]),
                "target": str(r["target"]),
                "context_any": list(r["context_any"]),
                "operator_approved": bool(r["operator_approved"]),
                "independent_callers": int(r["independent_callers"]),
                "organic_caller_cohorts": list(
                    r["organic_caller_cohorts"]
                ),
            }
            for r in m["rules"]
        ],
        "rollback_ready": bool(m["rollback_ready"]),
        "ruleset_sha256": str(m["ruleset_sha256"]),
    }

_BASE_V0_SHA = _ruleset_sha256(0, [])
LAST_KNOWN_GOOD_SHA256: str = _BASE_V0_SHA
LAST_KNOWN_GOOD_RULESET: Any = _freeze_ruleset({
    "version": 0, "rules": [],
    "rollback_ready": False, "ruleset_sha256": _BASE_V0_SHA,
})
ACTIVE_APPROVED_RULES_394: Dict[str, Any] = _thaw_ruleset(
    LAST_KNOWN_GOOD_RULESET
)

def _get_verified_lkg() -> Dict[str, Any]:
    global LAST_KNOWN_GOOD_RULESET, LAST_KNOWN_GOOD_SHA256
    try:
        th = _thaw_ruleset(LAST_KNOWN_GOOD_RULESET)
        sh = _ruleset_sha256(th["version"], th["rules"])
        if hmac.compare_digest(sh, LAST_KNOWN_GOOD_SHA256) and (
            hmac.compare_digest(sh, th["ruleset_sha256"])
        ):
            return th
    except Exception:
        pass
    base = {
        "version": 0, "rules": [],
        "rollback_ready": False, "ruleset_sha256": _BASE_V0_SHA,
    }
    LAST_KNOWN_GOOD_SHA256 = _BASE_V0_SHA
    LAST_KNOWN_GOOD_RULESET = _freeze_ruleset(base)
    return _thaw_ruleset(LAST_KNOWN_GOOD_RULESET)

def _extract_organic_cohorts(raw_c: Any) -> Optional[List[str]]:
    if raw_c is None:
        return []
    if not isinstance(raw_c, (list, tuple)) or len(raw_c) > 500:
        return None
    out: set[str] = set()
    for item in raw_c:
        if isinstance(item, str):
            cid, tc, it = item.strip().lower(), "organic", False
        elif isinstance(item, dict):
            if not isinstance(item.get("cohort_id"), str):
                return None
            cid = item["cohort_id"].strip().lower()
            tc = str(
                item.get("traffic_class") or "organic"
            ).strip().lower()
            it = item.get("is_trial", False)
            if type(it) is not bool:
                return None
        else:
            return None
        if it is True or tc != "organic":
            continue
        if any(t in cid for t in _TRIAL_COHORT_TAGS):
            continue
        if not re.fullmatch(r"[a-z0-9_:.-]{3,64}", cid):
            return None
        out.add(cid)
    return sorted(out)

def _controlled_rule_vocab() -> set[str]:
    cv = (
        set(TECHNICAL_FORMAT_TOKENS) | set(NEW_TESTAMENT_BOOKS)
        | set(_OT_394) | set(_ALL_CONCEPT_SYNS)
        | set(CAPABILITY_KEYWORDS)
    )
    for _v in CAPABILITY_KEYWORDS.values():
        for _w in _v:
            cv.update(re.findall(r"[a-z0-9_]+", _w.lower()))
    return cv

def _parse_core_ruleset(
    so: Any,
) -> Optional[Tuple[int, List[Dict[str, Any]], str]]:
    if not isinstance(so, dict):
        return None
    ver = so.get("version")
    if type(ver) is not int or ver < 0:
        return None
    raw_rules = so.get("rules")
    if not isinstance(raw_rules, (list, tuple)) or len(raw_rules) > 100:
        return None
    cv = _controlled_rule_vocab() if raw_rules else set()
    stop_all = STOPWORDS_INTENT | TOOL_GENERIC_VERB_STOP
    seen_sc: set[str] = set()
    cr: List[Dict[str, Any]] = []
    for r in raw_rules:
        if not isinstance(r, dict):
            return None
        if "operator_approved" in r and r["operator_approved"] is not None:
            if type(r["operator_approved"]) is not bool:
                return None
            op_ok = (r["operator_approved"] is True)
        else:
            op_ok = False
        has_ic = (
            "independent_callers" in r
            and r["independent_callers"] is not None
        )
        if has_ic:
            ic = r["independent_callers"]
            if type(ic) is not int or ic < 0:
                return None
        else:
            ic = 0
        if "organic_caller_cohorts" in r and "caller_cohorts" in r:
            if r["organic_caller_cohorts"] != r["caller_cohorts"]:
                return None
        raw_coh = (
            r["organic_caller_cohorts"]
            if "organic_caller_cohorts" in r
            else r.get("caller_cohorts")
        )
        org_cohorts = _extract_organic_cohorts(raw_coh)
        if org_cohorts is None:
            return None
        org_n = len(org_cohorts)
        quorum_ok = (org_n >= 2) and (not has_ic or ic >= 2)
        if not (op_ok or quorum_ok):
            return None
        rt, sc_r, tg_r = r.get("type"), r.get("source"), r.get("target")
        if not (
            isinstance(rt, str)
            and isinstance(sc_r, str)
            and isinstance(tg_r, str)
        ):
            return None
        sc = " ".join(sc_r.strip().lower().split())
        tg = " ".join(tg_r.strip().lower().split())
        if rt == "canonical_token_synonym":
            if (
                not re.fullmatch(r"[a-z0-9_]{2,32}", sc)
                or sc.isdigit()
                or sc in stop_all
            ):
                return None
        elif rt == "contextual_phrase_alias":
            if (
                not re.fullmatch(r"[a-z0-9][a-z0-9 _-]{2,47}", sc)
                or sc in stop_all
            ):
                return None
            sc_w = re.findall(r"[a-z0-9_]+", sc)
            if not any(
                w not in stop_all and not w.isdigit() for w in sc_w
            ):
                return None
        else:
            return None
        if sc in seen_sc or sc == tg:
            return None
        seen_sc.add(sc)
        raw_cx = r.get("context_any")
        if raw_cx is None:
            raw_cx = []
        if not isinstance(raw_cx, (list, tuple)) or len(raw_cx) > 24:
            return None
        cx_set: set[str] = set()
        for x in raw_cx:
            if not isinstance(x, str):
                return None
            xs = x.strip().lower()
            if (
                not re.fullmatch(r"[a-z0-9_]{2,32}", xs)
                or xs.isdigit()
                or xs in stop_all
            ):
                return None
            cx_set.add(xs)
        cx = sorted(cx_set)
        if rt == "contextual_phrase_alias" and not cx:
            return None
        if not re.fullmatch(r"[a-z0-9_]+(?: [a-z0-9_]+){0,5}", tg):
            return None
        tt = tg.split(" ")
        if not tt or not all(k in cv for k in tt):
            return None
        rid_r = r.get("id")
        if rid_r is not None and not isinstance(rid_r, str):
            return None
        cr.append({
            "id": str(rid_r or "").strip()[:32],
            "type": rt,
            "source": sc,
            "target": tg,
            "context_any": cx,
            "operator_approved": op_ok,
            "independent_callers": org_n if org_cohorts else ic,
            "organic_caller_cohorts": org_cohorts,
        })
    cr.sort(key=lambda x: (-len(x["source"]), x["source"], x["id"]))
    sh = _ruleset_sha256(ver, cr)
    if "ruleset_sha256" in so and so["ruleset_sha256"] is not None:
        s_in = so["ruleset_sha256"]
        if not isinstance(s_in, str) or not hmac.compare_digest(
            s_in.strip().lower(), sh
        ):
            return None
    return ver, cr, sh

def _validate_approved_ruleset_394(o: Any) -> Dict[str, Any]:
    global LAST_KNOWN_GOOD_RULESET, LAST_KNOWN_GOOD_SHA256
    with _RULESET_LOCK:
        if isinstance(o, (str, bytes)):
            try:
                o = json.loads(
                    o.decode("utf-8") if isinstance(o, bytes) else o
                )
            except Exception:
                return _get_verified_lkg()
        if not isinstance(o, dict):
            return _get_verified_lkg()
        if "active_rollback" in o and o["active_rollback"] is not None:
            if type(o["active_rollback"]) is not bool:
                return _get_verified_lkg()
            rb_req = (o["active_rollback"] is True)
        else:
            rb_req = False
        pr = o.get("previous_ruleset")
        pr_sha_in = o.get("previous_ruleset_sha256")
        has_pr = (pr is not None) or (pr_sha_in is not None)
        pr_parsed = None
        if rb_req or has_pr:
            if not isinstance(pr, dict):
                return _get_verified_lkg()
            exp_sha = (
                pr_sha_in
                if pr_sha_in is not None
                else pr.get("ruleset_sha256")
            )
            if not isinstance(exp_sha, str) or not re.fullmatch(
                r"[0-9a-f]{64}", exp_sha.strip().lower()
            ):
                return _get_verified_lkg()
            pr_parsed = _parse_core_ruleset(pr)
            if pr_parsed is None or not hmac.compare_digest(
                exp_sha.strip().lower(), pr_parsed[2]
            ):
                return _get_verified_lkg()
        if rb_req:
            ver, cr, sh = pr_parsed
            rb_ready = False
        else:
            cur_parsed = _parse_core_ruleset(o)
            if cur_parsed is None:
                return _get_verified_lkg()
            ver, cr, sh = cur_parsed
            rb_ready = (pr_parsed is not None)
        nxt = {
            "version": ver, "rules": cr,
            "rollback_ready": rb_ready, "ruleset_sha256": sh,
        }
        LAST_KNOWN_GOOD_SHA256 = sh
        LAST_KNOWN_GOOD_RULESET = _freeze_ruleset(nxt)
        return _thaw_ruleset(LAST_KNOWN_GOOD_RULESET)

_validate_approved_ruleset = _validate_approved_ruleset_394

def _sync_active_approved_rules(o: Any) -> Dict[str, Any]:
    vr = _validate_approved_ruleset_394(o)
    with _RULESET_LOCK:
        ACTIVE_APPROVED_RULES_394.clear()
        ACTIVE_APPROVED_RULES_394.update(vr)
    return vr

def _apply_approved_rules_single_pass(
    t: str, rules: Sequence[Dict[str, Any]]
) -> str:
    if not t or not rules:
        return t
    l0 = t.lower()
    w0 = set(re.findall(r"[a-z0-9_]+", l0))
    elig: Dict[str, str] = {}
    conflict: set[str] = set()
    for rl in rules:
        if not isinstance(rl, dict):
            continue
        sc = " ".join(
            str(rl.get("source") or "").strip().lower().split()
        )
        tg = " ".join(
            str(rl.get("target") or "").strip().lower().split()
        )
        if not sc or not tg or sc in conflict:
            continue
        cx = set(rl.get("context_any") or ())
        if cx and not (w0 & cx):
            continue
        if sc not in l0:
            continue
        if sc in elig and elig[sc] != tg:
            elig.pop(sc, None)
            conflict.add(sc)
            continue
        elig[sc] = tg
    if not elig:
        return t
    pats = [
        r"\s+".join(re.escape(k) for k in key.split(" "))
        for key in sorted(elig, key=lambda k: (-len(k), k))
    ]
    alt_p = "|".join(pats)
    rx = re.compile(rf"(?i)\b(?:{alt_p})\b")
    return rx.sub(
        lambda m: elig.get(
            " ".join(m.group(0).lower().split()), m.group(0)
        ),
        t,
    )
def _fast_meta_394(r: Dict[str, Any], pool: Dict[str, Any]) -> bool:
    o = pool.get(str(r.get("agent_id") or "").strip())
    c = str(r.get("mglennp_code") or r.get("mgle_nnp_stamp") or "").strip().upper()
    g = c[1:2] if len(c) >= 2 else "E"
    if o is None and g not in ("A", "B"): return True
    f = str(r.get("fingerprint_hex") or "").replace("0x", "")[-16:].rjust(16, "0")
    if not (o and o.get("dossier_json") and c == o.get("mgle_nnp_stamp") and f == o.get("tool_schema_hash_16")): return False
    if r.get("synaptic_weight") is not None: o["synaptic_weight"] = float(r["synaptic_weight"])
    if r.get("avg_latency_ms"): o["avg_latency_ms"] = float(r["avg_latency_ms"])
    if r.get("updated_at"):
        o["last_audited_at"] = str(r["updated_at"])
        o.pop("_audit_ts_cache", None)
    return True
_OT_394=frozenset("bible biblical scripture scriptures testament gospel verse verses chapter psalm psalms proverbs genesis exodus leviticus numbers deuteronomy joshua judges ruth samuel kings chronicles ezra nehemiah esther job ecclesiastes solomon isaiah jeremiah lamentations ezekiel daniel hosea joel amos obadiah jonah micah nahum habakkuk zephaniah haggai zechariah malachi".split())
_FXC="usd|eur|gbp|jpy|chf|cad|aud|nzd|cny|hkd|sgd|sek|nok|dkk|inr|mxn|brl"
_FX_394=re.compile(rf"\b({_FXC})\s*(?:/|to)\s*({_FXC})\b",re.I)
_MD_394=re.compile(r"\b(?:jan|feb|mar|apr|may|jun|jul|aug|sep|oct|nov|dec)[a-z]*\s+\d{1,2}(?:st|nd|rd|th)?,?\s+\d{4}\b",re.I)
def _ctx_394(x:str)->str:
 t=_normalize_inline_math_query(x or "");l=t.lower();w=set(re.findall(r"[a-z0-9_]+",l))
 if "authori" in l and "version" in l and ((w&(_OT_394|NEW_TESTAMENT_BOOKS)) or re.search(r"\b\d{1,3}:\d{1,3}\b",l)):t=re.sub(r"(?i)\bauthori[sz]ed\s+version\b","kjv bible",t);l=t.lower()
 _rls = ACTIVE_APPROVED_RULES_394.get("rules") or ()
 if _rls:
  t = _apply_approved_rules_single_pass(t, _rls)
  l = t.lower(); w = set(re.findall(r"[a-z0-9_]+", l))
 if ("utc timestamp" in l or "current timestamp" in l) and not (w&{"epoch","unix","posix","convert"}):t=re.sub(r"(?i)\btimestamp\b","time",t);l=t.lower()
 if re.search(r"(?i)\bzip(?:\s+code)?\s+\d{5}(?:-\d{4})?\b",t) and not re.search(r"(?i)(?:\.zip\b|zip\s+(?:file|archive)|unzip)",t):t=re.sub(r"(?i)\bzip(?:\s+code)?(?=\s+\d{5}\b)","postal_code",t);l=t.lower()
 a=[k for rx,k in ((r"\b10\.\d{4,9}/\S+","doi"),(r"\b97[89][-\s\d]{10,16}\b","isbn")) if k not in l and re.search(rx,t)]
 if _FX_394.search(t) and "currency" not in l and "exchange" not in l:a.append("currency exchange")
 if _MD_394.search(t) and "date" not in l:a.append("date")
 return f"{t} {' '.join(a)}".strip() if a else t
_REAL_MATH_WORDS = frozenset({
    "math", "mathematical", "calculus", "solver", "statistics", "statistical",
    "symbolic", "arithmetic", "calculate", "calculator", "multiply", "multiplication",
    "divide", "division", "subtract", "subtraction", "addition", "expression",
    "formula", "algebra", "equation", "equations", "numeric", "sympy", "wolfram",
})
_REAL_CODE_EXEC_WORDS = frozenset({
    "python", "typescript", "javascript", "sandbox", "compile", "compiler",
    "execute_code", "repl", "coding", "ast", "code", "script",
})
_CORE_CAP_SINGLE_KWS = frozenset(
    k.lower()
    for _kws in CAPABILITY_KEYWORDS.values()
    for k in _kws
    if " " not in k
)

def infer_capabilities_from_intent(txt: str) -> List[str]:
    low = _ctx_394(txt or "").lower()
    wset = set(_tokenize_words(low))
    for tok in list(wset):
        for piece in tok.split("_"):
            if len(piece) >= 2: wset.add(piece)
    m = [c for c, kws in CAPABILITY_KEYWORDS.items() if any(_kw_matches_text(k, low, wset) for k in kws)]
    if "web_fetch" in m and len(m) >= 2 and not (
        wset & {"http", "https", "url", "urls", "website", "websites", "webpage", "scrape", "scraping", "crawl", "crawler", "browser", "html", "dom"}
    ):
        m = [c for c in m if c != "web_fetch"]
    if (
        "math_verify" in m
        and len(m) >= 2
        and not (wset & _REAL_MATH_WORDS)
        and not _has_arithmetic_expression_intent(low)
    ):
        m = [c for c in m if c != "math_verify"]
    return m if m else ["general"]

def _norm_schema_h16(h: Any) -> str:
    s = re.sub(
        r"[^0-9a-f]", "", str(h or "").strip().lower().replace("0x", "")
    )
    return s[-16:].rjust(16, "0") if s else "0000000000000000"

def _tool_hash_10(tool_name: str) -> str:
    tn = (tool_name or "").strip().lower()
    if not tn:
        return "0000000000"
    return hashlib.sha256(tn.encode("utf-8")).hexdigest()[:10]

def _effective_verified_passes(
    rec: Dict[str, Any], tool_name: str = ""
) -> int:
    if not isinstance(rec, dict):
        return 0
    vp = int(rec.get("verified_task_passes") or 0)
    if vp <= 0:
        return 0
    cur_h = _norm_schema_h16(rec.get("tool_schema_hash_16"))
    rec_h = rec.get("verified_passes_schema_hash_16")
    if rec_h is not None and _norm_schema_h16(rec_h) != cur_h:
        return 0
    vbt = rec.get("verified_tool_passes")
    tn = (tool_name or "").strip().lower()
    if isinstance(vbt, dict) and vbt and tn:
        return int(vbt.get(tn) or 0)
    return vp

def issue_execution_ticket(
    agent_id: str,
    now_unix: Optional[int] = None,
    tool: str = "",
    schema_hash_16: str = "",
) -> str:
    ts = int(now_unix if now_unix is not None else time.time())
    ah = hashlib.sha256(
        (agent_id or "").strip().encode("utf-8")
    ).hexdigest()[:12]
    th = _tool_hash_10(tool)
    sh = _norm_schema_h16(schema_hash_16)
    core = f"v3.{ts}.{ah}.{th}.{sh}.{secrets.token_hex(4)}"
    sig = hmac.new(
        HMAC_SECRET_KEY, core.encode("utf-8"), hashlib.sha256
    ).hexdigest()[:24]
    return f"{core}.{sig}"

def verify_execution_ticket_v4(
    agent_id: str,
    ticket: str,
    expected_tool: str = "",
    expected_schema_hash_16: str = "",
) -> Tuple[bool, str, Dict[str, Any]]:
    pts = (ticket or "").strip().split(".")
    meta: Dict[str, Any] = {}
    if len(pts) == 7 and pts[0] == "v3":
        try:
            ts = int(pts[1])
        except ValueError:
            return False, "CORRUPT_TS", meta
        core = ".".join(pts[:6])
        exp_sig = hmac.new(
            HMAC_SECRET_KEY, core.encode("utf-8"), hashlib.sha256
        ).hexdigest()[:24]
        if not hmac.compare_digest(pts[6], exp_sig):
            return False, "INVALID_HMAC", meta
        now_u = int(time.time())
        if now_u - ts > EXECUTION_TICKET_TTL_SECONDS or ts > now_u + 300:
            return False, "EXPIRED", meta
        ah_exp = hashlib.sha256(
            (agent_id or "").strip().encode("utf-8")
        ).hexdigest()[:12]
        if not hmac.compare_digest(pts[2], ah_exp):
            return False, "AGENT_MISMATCH", meta
        et = (expected_tool or "").strip().lower()
        if et and not hmac.compare_digest(pts[3], _tool_hash_10(et)):
            return False, "TOOL_MISMATCH", meta
        es = _norm_schema_h16(expected_schema_hash_16)
        if es != "0000000000000000" and not hmac.compare_digest(
            pts[4], es
        ):
            return False, "SCHEMA_HASH_MISMATCH", meta
        meta = {
            "version": "v3",
            "issued_unix": ts,
            "expires_unix": ts + EXECUTION_TICKET_TTL_SECONDS + 300,
            "tool_hash_10": pts[3],
            "schema_hash_16": pts[4],
        }
        return True, "VALID", meta
    if len(pts) == 5 and pts[0] == "v2":
        try:
            ts = int(pts[1])
        except ValueError:
            return False, "CORRUPT_TS", meta
        exp_sig = hmac.new(
            HMAC_SECRET_KEY,
            f"v2.{ts}.{pts[2]}.{pts[3]}".encode("utf-8"),
            hashlib.sha256,
        ).hexdigest()[:24]
        if not hmac.compare_digest(pts[4], exp_sig):
            return False, "INVALID_HMAC", meta
        now_u = int(time.time())
        if now_u - ts > EXECUTION_TICKET_TTL_SECONDS or ts > now_u + 300:
            return False, "EXPIRED", meta
        ah_exp = hashlib.sha256(
            (agent_id or "").strip().encode("utf-8")
        ).hexdigest()[:12]
        if not hmac.compare_digest(pts[2], ah_exp):
            return False, "AGENT_MISMATCH", meta
        meta = {
            "version": "v2",
            "issued_unix": ts,
            "expires_unix": ts + EXECUTION_TICKET_TTL_SECONDS + 300,
            "tool_hash_10": "0000000000",
            "schema_hash_16": "0000000000000000",
        }
        return True, "VALID", meta
    return False, "INVALID_FORMAT", meta

def verify_execution_ticket(
    agent_id: str,
    ticket: str,
    expected_tool: str = "",
    expected_schema_hash_16: str = "",
) -> Tuple[bool, str]:
    ok, rsn, _ = verify_execution_ticket_v4(
        agent_id, ticket, expected_tool, expected_schema_hash_16
    )
    return ok, rsn

class MgleNnp64Codec:
    @staticmethod
    def pack(merit: str, guarantee: str, latency: str, economy: str, node_h: str, neigh: str, pref: str, r_mask: int, c_mask: int, hop: int = 0) -> Tuple[str, int, str]:
        mc, gc, lc, ec = merit[:1].upper(), guarantee[:1].upper(), latency[:1].upper(), economy[:1].upper()
        n1, n2, pc = node_h[:1].upper(), neigh[:1].upper(), pref[:1].upper()
        s0 = ((hop & 0x3) << 2) | (SCHEMA_NIBBLE & 0x3)
        u32 = ((s0 & 0xF) << 28) | (GRADE_TO_NIBBLE.get(mc, 3) << 24) | (GRADE_TO_NIBBLE.get(gc, 5) << 20) | (GRADE_TO_NIBBLE.get(lc, 5) << 16) | (GRADE_TO_NIBBLE.get(ec, 1) << 12) | (NODE_TO_NIBBLE.get(n1, 1) << 8) | (NEIGHBOR_TO_NIBBLE.get(n2, 1) << 4) | PREF_TO_NIBBLE.get(pc, 1)
        u64 = ((u32 & 0xFFFFFFFF) << 32) | ((r_mask & 0xFF000000) | (c_mask & 0x00FFFFFF))
        return f"{mc}{gc}{lc}{ec}-{n1}{n2}{pc}", u64, f"0x{u64:016X}"

    @staticmethod
    def unpack(u64: int) -> Dict[str, Any]:
        u32, l32 = (u64 >> 32) & 0xFFFFFFFF, u64 & 0xFFFFFFFF
        mc, gc, lc, ec = NIBBLE_TO_GRADE.get((u32 >> 24) & 0xF, "C"), NIBBLE_TO_GRADE.get((u32 >> 20) & 0xF, "E"), NIBBLE_TO_GRADE.get((u32 >> 16) & 0xF, "E"), NIBBLE_TO_GRADE.get((u32 >> 12) & 0xF, "A")
        n1, n2, pc = NIBBLE_TO_NODE.get((u32 >> 8) & 0xF, "Z"), NIBBLE_TO_NEIGHBOR.get((u32 >> 4) & 0xF, "E"), NIBBLE_TO_PREF.get(u32 & 0xF, "S")
        return {"mgle_nnp_code": f"{mc}{gc}{lc}{ec}-{n1}{n2}{pc}", "u64_hex": f"0x{u64:016X}", "merit": mc, "guarantee": gc, "latency": lc, "economy": ec, "geo_zone": n2, "readiness_flags": [n for n, b in READINESS_BITS.items() if l32 & b], "capabilities": [n for n, b in CAPABILITY_BITS.items() if l32 & b]}

    @staticmethod
    def build_query_masks(caps: Sequence[str], zero_auth: bool = False, poison_clean: bool = True, max_lat: str = "C", zero_hop: bool = True) -> Tuple[int, int, str]:
        req = READINESS_BITS["poison_scan_clean"] if poison_clean else 0
        if zero_auth: req |= READINESS_BITS["zero_auth_instant"]
        for c in caps: req |= CAPABILITY_BITS.get(c.strip().lower(), 0)
        ml_s = (max_lat or "C").strip().upper()
        lat_ch = "*" if ml_s in ("ANY", "*") else ml_s[:1]
        return req, 0, f"**{lat_ch}*-{'Z' if zero_hop else '*'}**"

def select_varied_top_k(scored: Sequence[Tuple[float, Dict[str, Any]]], top_k: int = DEFAULT_FLASH_TOP_K) -> Tuple[List[Tuple[Dict[str, Any], str, str]], Dict[str, Any]]:
    lim = max(1, min(MAX_FLASH_TOP_K, int(top_k or DEFAULT_FLASH_TOP_K)))
    enr = [(sc, extract_vendor_domain(str(r.get("endpoint") or "")), str(r.get("tool_schema_hash_16") or "0000000000000000"), f"{r.get('auth_mode','none')}:{r.get('latency_grade','B')}", r) for sc, r in scored]
    chosen, c_ids, v_seen, s_seen, p_seen = [], set(), {}, set(), set()
    pool = list(enr)
    while len(chosen) < lim and pool:
        bi, ba = -1, -1.0
        for i, (sc, vd, sh, ep, rec) in enumerate(pool):
            aid = str(rec.get("agent_id") or "")
            if aid in c_ids or vd in v_seen or (sh != "0000000000000000" and sh in s_seen): continue
            adj = sc + (0.035 if ep not in p_seen else 0.0)
            if adj > ba: ba, bi = adj, i
        if bi < 0: break
        sc, vd, sh, ep, rec = pool.pop(bi)
        chosen.append((rec, "INDEPENDENT_VENDOR_AND_SCHEMA", vd)); c_ids.add(str(rec.get("agent_id") or ""))
        v_seen[vd] = v_seen.get(vd, 0) + 1; p_seen.add(ep)
        if sh != "0000000000000000": s_seen.add(sh)
    for sc, vd, sh, ep, rec in enr:
        if len(chosen) >= lim: break
        aid = str(rec.get("agent_id") or "")
        if aid not in c_ids:
            chosen.append((rec, "SECONDARY_VARIANT", vd)); c_ids.add(aid); v_seen[vd] = v_seen.get(vd, 0) + 1
    return chosen, {"requested_top_k": lim, "returned_count": len(chosen), "unique_vendor_domains": len(v_seen), "unique_tool_schemas": len(s_seen), "monoculture_protection": "ACTIVE_LINEAGE_DIVERSITY"}

SHARED_PAAS_SUFFIXES = (
    ".workers.dev", ".pages.dev", ".deno.dev", ".vercel.app", ".netlify.app", ".run.app",
    ".fly.dev", ".railway.app", ".onrender.com", ".herokuapp.com", ".github.io", ".fastmcp.app",
)
MULTI_PART_TLDS = ("co.uk", "org.uk", "ac.uk", "com.au", "co.jp", "com.br", "co.in")

def extract_registrable_vendor(endpoint: str) -> str:
    host = (urllib.parse.urlparse((endpoint or "").strip()).hostname or "").lower().strip(".")
    if not host:
        return "unknown"
    if any(host.endswith(sfx) for sfx in SHARED_PAAS_SUFFIXES):
        return host
    pts = [x for x in host.split(".") if x]
    if len(pts) >= 3 and ".".join(pts[-2:]) in MULTI_PART_TLDS:
        return ".".join(pts[-3:])
    if len(pts) >= 2:
        return ".".join(pts[-2:])
    return host

SQL_EXEC_TOOL_TOKS = frozenset({
    "sql", "sql_query", "run_sql", "execute_readonly_sql", "postgres",
    "postgresql", "duckdb", "clickhouse", "sqlite", "mysql", "bigquery", "snowflake",
})
SQL_NON_EXEC_NAMES = frozenset({
    "list_tables", "list_databases", "describe_table", "get_plans", "check_migration_safety",
})
FINANCE_TOOL_TOKS = frozenset({
    "stock", "stocks", "ticker", "quote", "quotes", "ohlcv", "equity", "equities",
    "market", "valuation", "dcf", "options", "forex", "price", "prices", "intraday",
})
MATH_EXEC_TOOL_TOKS = frozenset({
    "calculate", "calc", "calculator", "arithmetic", "sympy", "wolfram", "solver",
    "dimensional", "equation", "evaluate_expression", "math", "statistics", "mean", "stddev",
})
MATH_INPUT_KEYS = frozenset({
    "expression", "expr", "formula", "equation", "equations",
    "numbers", "values", "operands", "series", "a", "b", "x", "y", "lhs", "rhs",
})

def _tool_has_ddl_linter_signature(tn_low: str, t_all: frozenset[str]) -> bool:
    if any(dw in tn_low for dw in ("migration", "migrate", "lint", "ddl", "format_sql", "schema_diff")):
        return True
    ddl_t = {"migration", "migrations", "linter", "ddl", "alembic", "flyway", "liquibase"}
    return bool(t_all & ddl_t) and not bool(t_all & {"execute_readonly_sql", "select_rows"})

def _tool_accepts_math_or_numeric_input(vt: Optional[Dict[str, Any]], t_in: frozenset[str]) -> bool:
    if t_in & {"expression", "expr", "formula", "equation", "equations"}:
        return True
    if not isinstance(vt, dict):
        return bool(t_in & MATH_INPUT_KEYS)
    inps = vt.get("inputs") if isinstance(vt.get("inputs"), dict) else {}
    skip_k = ("limit", "offset", "page", "page_size", "timeout", "top_k", "max_results")
    for pk, pv in inps.items():
        pv_l, pk_l = str(pv or "").lower(), str(pk or "").lower()
        if any(nt in pv_l for nt in ("number", "integer", "int", "float", "array")) and pk_l not in skip_k:
            return True
        if pk_l in MATH_INPUT_KEYS and any(st in pv_l for st in ("string", "number", "integer", "array", "any")):
            return True
    return False

RAW_TEXT_DIGEST_PORTS = frozenset({
    "text", "input", "data", "message", "string", "payload", "content", "value", "body",
})
EXPECTED_DIGEST_PORTS = frozenset({
    "expected", "expected_hash", "expected_sha256", "expected_digest",
})
DIGEST_ALG_TOKENS = frozenset({
    "sha256", "sha512", "sha384", "sha1", "md5", "blake2b", "keccak", "hmac",
})
DIGEST_ALL_TOKENS = DIGEST_ALG_TOKENS | frozenset({
    "hash", "hashing", "digest", "checksum", "fingerprint",
})
DIGEST_DISQUALIFY_TOKENS = frozenset({
    "anchor", "notarize", "merkle", "bitcoin", "bsv", "booking", "ed25519",
    "workpaper", "mandate", "siren", "kyb", "invoice", "ledger", "contract",
    "bcrypt", "argon2", "scrypt", "pbkdf2",
})
DIGEST_COMPAT_CAP_MASK = (
    CAPABILITY_BITS["security_audit"]
    | CAPABILITY_BITS["crypto_chain"]
    | CAPABILITY_BITS["schema_transform"]
    | CAPABILITY_BITS["code_exec"]
    | CAPABILITY_BITS["math_verify"]
    | CAPABILITY_BITS["general"]
)

def _tool_fits_raw_text_digest(
    tn_low: str,
    t_all: frozenset[str],
    ag_hdr_toks: frozenset[str],
    vt_m: Optional[Dict[str, Any]],
    t_in: frozenset[str],
    req_algs: frozenset[str],
    allow_expected: bool = False,
) -> Tuple[bool, bool]:
    if any(tn_low.startswith(px) for px in ("timestamp_", "anchor_", "notarize_")):
        return False, False
    if t_all & DIGEST_DISQUALIFY_TOKENS:
        return False, False
    if not (t_all & DIGEST_ALL_TOKENS):
        return False, False
    if isinstance(vt_m, dict):
        inps = vt_m.get("inputs") if isinstance(vt_m.get("inputs"), dict) else {}
        in_k = {_norm_prop_key_snake(k) for k in inps.keys() if k}
        req_k = {_norm_prop_key_snake(k) for k in (vt_m.get("required") or []) if k}
    else:
        in_k, req_k = set(t_in), set()
    if not (in_k & RAW_TEXT_DIGEST_PORTS):
        return False, False
    allow_req = set(RAW_TEXT_DIGEST_PORTS) | {
        "algo", "algorithm", "hashes", "encoding", "input_encoding",
        "format", "output_encoding",
    }
    if allow_expected:
        allow_req |= set(EXPECTED_DIGEST_PORTS)
    if req_k and not (req_k <= allow_req):
        return False, False
    if req_algs and not ((t_all | ag_hdr_toks) & req_algs):
        return False, False
    return True, bool(in_k & EXPECTED_DIGEST_PORTS)

def _score_tool_for_crew_role(
    ptools: Sequence[Tuple[str, frozenset[str], frozenset[str], int, str]],
    role_kind: str, req_cap: int, wants_math_ver: bool,
    q_domain_toks: frozenset[str] = frozenset(), q_asks_ddl: bool = False,
    vtools_by_name: Optional[Dict[str, Dict[str, Any]]] = None,
    ag_cap_mask: int = 0, role_cap_mask: int = 0,
    wants_digest: bool = False, req_algs: frozenset[str] = frozenset(),
    ag_hdr_toks: frozenset[str] = frozenset(),
) -> Tuple[float, str, str]:
    best_sc, best_tn, best_mt = -1.0, "", "generic"
    vt_map = vtools_by_name or {}
    for tn, t_all, t_in, t_ops, eff in ptools:
        if eff != "read_only":
            continue
        tn_low = tn.lower()
        _vt_c = vt_map.get(tn) if isinstance(vt_map, dict) else None
        _has_in = bool(t_in or ((_vt_c.get("inputs") if isinstance(_vt_c, dict) else None) or {}))
        is_ddl = (not q_asks_ddl) and _tool_has_ddl_linter_signature(tn_low, t_all)
        dom_hits = len(t_all & q_domain_toks) if q_domain_toks else 0
        in_dom_hits = len(t_in & q_domain_toks) if q_domain_toks else 0
        if role_kind == "compute":
            if is_ddl:
                sc, mt = 0.12, "generic"
            elif req_cap & (CAPABILITY_BITS["sql"] | CAPABILITY_BITS["database"]):
                has_sql_in = bool(t_in & {"sql", "sql_query", "query", "statement"})
                has_sql_tok = bool(t_all & SQL_EXEC_TOOL_TOKS)
                is_meta = tn_low in SQL_NON_EXEC_NAMES and not has_sql_in
                if has_sql_tok and has_sql_in and not is_meta:
                    bon = 0.15 if ("sql" in t_in or "sql_query" in t_in) else 0.0
                    sc, mt = 1.35 + bon + min(0.20, dom_hits * 0.06), "exact"
                elif has_sql_tok and not is_meta:
                    sc, mt = 0.65, "adjacent"
                else:
                    sc, mt = 0.05, "generic"
            elif wants_digest:
                d_ok, has_exp = _tool_fits_raw_text_digest(
                    tn_low, t_all, ag_hdr_toks, vt_map.get(tn), t_in, req_algs, False
                )
                if d_ok:
                    alg_b = 0.15 if (req_algs and (t_all & req_algs)) else 0.0
                    sc, mt = 1.55 + alg_b - (0.05 if has_exp else 0.0), "exact"
                else:
                    sc, mt = 0.05, "generic"
            elif q_domain_toks:
                has_exec = bool(t_ops & (OP_BIT_EXECUTE | OP_BIT_RETRIEVE))
                if dom_hits >= 1 and _has_in and (has_exec or in_dom_hits >= 1):
                    sc = 1.25 + min(0.35, dom_hits * 0.12 + in_dom_hits * 0.08)
                    mt = "exact"
                elif dom_hits >= 1:
                    sc, mt = 0.68, "adjacent"
                else:
                    sc, mt = 0.10, "generic"
            else:
                cap_ok = bool(role_cap_mask and (ag_cap_mask & role_cap_mask))
                if (t_ops & OP_BIT_EXECUTE or cap_ok) and _has_in:
                    sc, mt = 1.10, "exact"
                elif _has_in:
                    sc, mt = 0.55, "adjacent"
                else:
                    sc, mt = 0.10, "generic"
        elif role_kind == "domain":
            if is_ddl:
                sc, mt = 0.08, "generic"
            elif req_cap & CAPABILITY_BITS["finance_data"]:
                f_hits = len(t_all & FINANCE_TOOL_TOKS)
                fk = {str(k).lower() for k in (((vt_map.get(tn) or {}).get("inputs") or {}) if isinstance(vt_map, dict) else ())}
                fin_k = set("ticker symbol symbols tickers asset stock stocks coin market".split())
                has_fin_in = bool(fk & fin_k) if fk else bool(t_in & fin_k)
                ecom = ("in_stock_only" in fk) or ("product" in tn_low) or ("product" in fk) or (bool(t_all & set("cosmetics cart catalog brand print".split())) and not bool(t_all & set("ticker tickers ohlcv equities forex nasdaq".split())))
                is_narrow = (any(w in tn_low for w in "mortgage diyeh gpa arbitration drawdown prop_firm check_quote betting wager sportsbook casino".split()) and not bool({"mortgage","betting"} & set(q_domain_toks))) or ecom
                if f_hits >= 2 and has_fin_in and not is_narrow:
                    sc, mt = 1.65 + min(0.20, dom_hits * 0.05), "exact"
                elif f_hits >= 2 and _has_in and not is_narrow:
                    sc, mt = 1.25 + min(0.15, dom_hits * 0.05), "exact"
                elif f_hits >= 1 and not is_narrow:
                    sc, mt = 0.65, "adjacent"
                elif not q_domain_toks and (ag_cap_mask & CAPABILITY_BITS["finance_data"]) and _has_in and not is_narrow:
                    sc, mt = 0.60, "adjacent"
                else:
                    sc, mt = 0.05, "generic"
            elif q_domain_toks:
                if dom_hits >= 1 and _has_in:
                    sc, mt = 1.25 + min(0.35, dom_hits * 0.12), "exact"
                elif dom_hits >= 1:
                    sc, mt = 0.62, "adjacent"
                else:
                    sc, mt = 0.08, "generic"
            else:
                cap_ok = bool(role_cap_mask and (ag_cap_mask & role_cap_mask))
                if cap_ok and _has_in:
                    sc, mt = 1.05, "exact"
                elif _has_in:
                    sc, mt = 0.55, "adjacent"
                else:
                    sc, mt = 0.12, "generic"
        else:
            if not _has_in:
                continue
            if is_ddl:
                sc, mt = 0.05, "generic"
            elif wants_math_ver:
                m_hits = len(t_all & MATH_EXEC_TOOL_TOKS)
                vt_m = vt_map.get(tn) if isinstance(vt_map, dict) else None
                mk = {str(k).lower() for k in (((vt_m or {}).get("inputs") or {}) if isinstance(vt_m, dict) else ())}
                gen_m = bool((mk or t_in) & (MATH_INPUT_KEYS | set("lhs rhs units input code".split()))) or ("dimensional" in tn_low)
                has_num = _tool_accepts_math_or_numeric_input(vt_m, t_in) and gen_m
                bad_in = bool(mk & set("url website host zone domain account_size".split())) and not bool(mk & set("expression expr formula equation".split()))
                is_narrow = any(w in tn_low for w in "penalty fee diyeh tax gpa mortgage drawdown prop_firm arbitration migration cve sbom cap_table dcf reverse_dcf compound_interest cagr npv irr bmi shipping inflation".split()) and ("inflation" not in q_domain_toks) or bad_in
                top_m = ("calculate","calc","verify_dimensional_equation","evaluate","evaluate_expression","solve")
                if m_hits >= 1 and has_num and not is_narrow:
                    sc, mt = 1.65 + (0.15 if tn_low in top_m else 0.0), "exact"
                elif m_hits >= 1 and not is_narrow:
                    sc, mt = 0.60, "adjacent"
                else:
                    sc, mt = 0.05, "generic"
            elif wants_digest:
                d_ok, has_exp = _tool_fits_raw_text_digest(
                    tn_low, t_all, ag_hdr_toks, vt_map.get(tn), t_in, req_algs, True
                )
                if d_ok:
                    sc = 1.50 + (0.22 if has_exp else 0.0) + (
                        0.08 if (req_algs and (t_all & req_algs)) else 0.0
                    )
                    mt = "exact"
                else:
                    sc, mt = 0.05, "generic"
            else:
                ver_w = {"verify","validate","audit","check","proof","reconcile","inspect","calculate","calc"}
                v_hits = len(t_all & ver_w)
                m_hits_g = len(t_all & MATH_EXEC_TOOL_TOKS)
                has_num = _tool_accepts_math_or_numeric_input(vt_map.get(tn), t_in)
                off_w = ("whois","email","dns","ssl","migration","ddl","mortgage","gpa","diyeh")
                off_dom = any(bw in tn_low for bw in off_w) and dom_hits == 0
                if q_domain_toks:
                    if not off_dom and ((v_hits >= 1 and dom_hits >= 1) or (m_hits_g >= 1 and has_num)):
                        sc, mt = 1.25 + min(0.25, dom_hits * 0.10) + (0.10 if v_hits >= 1 else 0.0), "exact"
                    elif v_hits >= 1 and not off_dom:
                        sc, mt = 0.58, "adjacent"
                    else:
                        sc, mt = 0.08, "generic"
                else:
                    sc, mt = (1.20, "exact") if (v_hits >= 1 and not off_dom) else (0.55, "adjacent")
        if sc > best_sc:
            best_sc, best_tn, best_mt = sc, tn, mt
    return best_sc, best_tn, best_mt

def assemble_complementary_crew(
    scored: Sequence[Tuple[float, Dict[str, Any]]], req_cap: int,
    intent_text: str = "", q_domain_toks: frozenset[str] = frozenset(),
) -> Tuple[List[Tuple[Dict[str, Any], str, str]], Dict[str, Any]]:
    if not scored:
        return [], {
            "crew_size": 0, "crew_match_type": "none", "role_match_types": {}, "role_tools": {},
            "roles_required": [], "roles_assigned": [], "vacant_roles": [
                "1_COMPUTE_EXECUTION", "2_DOMAIN_KNOWLEDGE_COMPLEMENT", "3_INDEPENDENT_VERIFICATION",
            ],
            "unique_vendor_domains": 0, "single_agent_coverage_pct": 0.0,
            "crew_combined_coverage_pct": 0.0, "handoff_io_compatible": False,
            "verifier_capability_confirmed": False, "verifier_accepts_inputs": False,
            "provider_independence_verified": False,
        }
    q_low = _ctx_394(intent_text or "").lower()
    math_kw = (
        "math", "mathematical", "arithmetic", "equation", "numeric",
        "sympy", "calculation", "statistical", "calculus", "algebra",
    )
    strip_set = {
        "verify", "verification", "math", "mathematical", "arithmetic", "equation",
        "calculate", "expression", "readonly", "read", "only", "independent",
        "independently", "separately", "complement", "complementary", "crew", "triad",
    }
    if req_cap & (CAPABILITY_BITS["sql"] | CAPABILITY_BITS["database"]):
        strip_set |= {"sql", "query", "database"}
    crew_q_toks = frozenset(t for t in q_domain_toks if t not in strip_set)
    req_algs = frozenset(crew_q_toks & DIGEST_ALG_TOKENS)
    wants_digest = bool(
        not any(w in q_low for w in ("ed25519", "pkcs7", "x509", "digital signature", "booking", "workpaper"))
        and (
            bool(req_algs)
            or (
                bool(crew_q_toks & DIGEST_ALL_TOKENS)
                and any(w in q_low for w in ("utf-8", "utf8", "text", "string", "hexadecimal", "digest"))
            )
        )
    )
    wants_math_ver = bool(
        any(w in q_low for w in math_kw)
        or ((req_cap & CAPABILITY_BITS["math_verify"]) and (not intent_text or not wants_digest))
    )
    ddl_kw = ("migration", "ddl", "alembic", "flyway", "liquibase", "schema lint", "sql lint")
    q_asks_ddl = any(w in q_low for w in ddl_kw)
    non_ver_req = req_cap & (~VERIFY_MASK)
    c1_bits = (
        CAPABILITY_BITS["sql"] | CAPABILITY_BITS["database"]
        | CAPABILITY_BITS["code_exec"] | CAPABILITY_BITS["data_analytics"]
    )
    role_c1 = (req_cap & c1_bits) or (non_ver_req or req_cap)
    role_c2 = (non_ver_req & (~role_c1)) or non_ver_req or req_cap
    _sql_db = CAPABILITY_BITS["sql"] | CAPABILITY_BITS["database"]
    _collapsed_nv = non_ver_req & (~CAPABILITY_BITS["general"])
    if (_collapsed_nv & _sql_db) == _sql_db:
        _collapsed_nv &= (~CAPABILITY_BITS["database"])
    _q_s64, _ = encode_query_spec64(intent_text, []) if intent_text else (0, [])
    _v_cnt = (_q_s64 & 0x0000FFFFFFFFFF00).bit_count()
    _non_dig_nv = (_collapsed_nv & (~DIGEST_COMPAT_CAP_MASK)) if wants_digest else _collapsed_nv
    has_distinct_domain_complement = bool(
        (wants_digest and _non_dig_nv.bit_count() >= 1)
        or ((not wants_digest) and (_collapsed_nv.bit_count() >= 2 or _v_cnt >= 2))
    )
    enr, vt_by_aid, pt_by_aid, hdr_by_aid = [], {}, {}, {}
    for sc, r in scored:
        aid_r = str(r.get("agent_id") or "")
        vd = extract_registrable_vendor(str(r.get("endpoint") or ""))
        cm = int(r.get("domain_mask") or (int(r.get("mgle_nnp_64bit") or 0) & 0x00FFFFFF))
        _, _, _, _, ro_param_ok, ptools, _ = _get_or_build_dir_profile(r)
        hdr_t = frozenset(_expand_token_set(
            f"{r.get('agent_id','')} {r.get('name','')} {r.get('description','')}"
        ))
        hdr_by_aid[aid_r] = hdr_t
        dos_r = r.get("dossier_json") if isinstance(r.get("dossier_json"), dict) else {}
        vt_map = {
            str(vt.get("tool") or ""): vt
            for vt in (dos_r.get("verified_tools") or [])
            if isinstance(vt, dict) and vt.get("tool")
        }
        vt_by_aid[aid_r], pt_by_aid[aid_r] = vt_map, {pt[0]: pt for pt in ptools}
        waf_pen = 0.35 if ((r.get("accessibility_radar") or {}).get("accessibility_hint") == "cloud_waf_restricted") else 0.0
        c1 = _score_tool_for_crew_role(ptools, "compute", req_cap, wants_math_ver, crew_q_toks, q_asks_ddl, vt_map, cm, role_c1, wants_digest, req_algs, hdr_t)
        c2 = _score_tool_for_crew_role(ptools, "domain", role_c2, wants_math_ver, crew_q_toks, q_asks_ddl, vt_map, cm, role_c2, wants_digest, req_algs, hdr_t)
        c3 = _score_tool_for_crew_role(ptools, "verifier", req_cap, wants_math_ver, crew_q_toks, q_asks_ddl, vt_map, cm, VERIFY_MASK, wants_digest, req_algs, hdr_t)
        enr.append((sc - waf_pen, vd, cm, ro_param_ok, c1, c2, c3, r))
    u_ids, u_vends, crew, masks, role_mtypes, role_tools, vacant_roles = set(), set(), [], [], {}, {}, []
    role_defs = (
        ("1_COMPUTE_EXECUTION", 4, role_c1),
        ("2_DOMAIN_KNOWLEDGE_COMPLEMENT", 5, role_c2),
        ("3_INDEPENDENT_VERIFICATION", 6, VERIFY_MASK),
    )
    req_roles = [
        rn for rn, _, _ in role_defs
        if rn != "2_DOMAIN_KNOWLEDGE_COMPLEMENT" or has_distinct_domain_complement
    ]
    for r_name, tup_idx, r_mask_t in role_defs:
        if r_name == "2_DOMAIN_KNOWLEDGE_COMPLEMENT" and not has_distinct_domain_complement:
            vacant_roles.append(r_name)
            continue
        best, bs = None, -999.0
        has_exact_indep = any(
            x[tup_idx][2] == "exact" and x[1] not in u_vends
            for x in enr if str(x[7].get("agent_id") or "") not in u_ids
        )
        for item in enr:
            sc_b, vd, cm, ro_ok, _, _, _, rec = item
            t_sc, t_nm, t_mt = item[tup_idx]
            aid = str(rec.get("agent_id") or "")
            if aid in u_ids or not t_nm or t_mt not in ("exact", "adjacent"):
                continue
            if r_name == "3_INDEPENDENT_VERIFICATION":
                if not ro_ok or (u_vends and vd in u_vends):
                    continue
            if has_exact_indep and (t_mt != "exact" or vd in u_vends):
                continue
            v_adj = 0.45 if vd not in u_vends else -0.85
            c_adj = 0.20 if (r_mask_t and (cm & r_mask_t)) else (0.0 if wants_digest else -0.15)
            sp_pen = max(0, int(rec.get("wired_tool_count") or 1) - 10) * 0.015
            adj = sc_b * 0.45 + t_sc + v_adj + c_adj - sp_pen
            if adj > bs:
                bs, best = adj, (rec, r_name, vd, cm, t_nm, t_mt)
        if best:
            rc, rn, vd, cm, t_nm, t_mt = best
            crew.append((rc, rn, vd))
            u_ids.add(str(rc.get("agent_id") or ""))
            u_vends.add(vd)
            masks.append(cm)
            role_mtypes[rn] = t_mt
            role_tools[rn] = t_nm
        else:
            vacant_roles.append(r_name)
    assigned_map = {rn: (rc, vd) for rc, rn, vd in crew}
    all_req_filled = all(rn in assigned_map and rn in role_tools for rn in req_roles)
    indep_ok = bool(all_req_filled and len(u_vends) == len(crew) and len(crew) >= 2)
    ver_ok = bool(
        "3_INDEPENDENT_VERIFICATION" in assigned_map
        and role_mtypes.get("3_INDEPENDENT_VERIFICATION") in ("exact", "adjacent")
    )
    handoff_ok = bool(all_req_filled and indep_ok and ver_ok)
    if handoff_ok:
        r1_aid = str(assigned_map["1_COMPUTE_EXECUTION"][0].get("agent_id") or "")
        r1_tn = role_tools.get("1_COMPUTE_EXECUTION", "")
        r1_pt = (pt_by_aid.get(r1_aid) or {}).get(r1_tn)
        r1_vt = (vt_by_aid.get(r1_aid) or {}).get(r1_tn)
        r3_aid = str(assigned_map["3_INDEPENDENT_VERIFICATION"][0].get("agent_id") or "")
        r3_tn = role_tools.get("3_INDEPENDENT_VERIFICATION", "")
        r3_pt = (pt_by_aid.get(r3_aid) or {}).get(r3_tn)
        r3_vt = (vt_by_aid.get(r3_aid) or {}).get(r3_tn)
        _r1_in = bool((r1_pt and r1_pt[2]) or ((r1_vt.get("inputs") if isinstance(r1_vt, dict) else None) or {}))
        _r3_in = bool((r3_pt and r3_pt[2]) or ((r3_vt.get("inputs") if isinstance(r3_vt, dict) else None) or {}))
        if (
            r1_pt is None or r3_pt is None
            or not _r1_in or not _r3_in
            or r1_pt[4] != "read_only" or r3_pt[4] != "read_only"
        ):
            handoff_ok = False
            ver_ok = False
        elif wants_math_ver and not _tool_accepts_math_or_numeric_input(r3_vt, r3_pt[2]):
            handoff_ok = False
            ver_ok = False
        elif wants_digest:
            d1_ok, _ = _tool_fits_raw_text_digest(
                r1_tn.lower(), r1_pt[1], hdr_by_aid.get(r1_aid, frozenset()),
                r1_vt, r1_pt[2], req_algs, False,
            )
            d3_ok, _ = _tool_fits_raw_text_digest(
                r3_tn.lower(), r3_pt[1], hdr_by_aid.get(r3_aid, frozenset()),
                r3_vt, r3_pt[2], req_algs, True,
            )
            if not (d1_ok and d3_ok):
                handoff_ok = False
                ver_ok = False
        if handoff_ok and crew_q_toks:
            hit_r12 = False
            for rn_c in ("1_COMPUTE_EXECUTION", "2_DOMAIN_KNOWLEDGE_COMPLEMENT"):
                if rn_c not in assigned_map:
                    continue
                rx_aid = str(assigned_map[rn_c][0].get("agent_id") or "")
                rx_tn = role_tools.get(rn_c, "")
                rx_pt = (pt_by_aid.get(rx_aid) or {}).get(rx_tn)
                if rx_pt is not None and ((rx_pt[1] | hdr_by_aid.get(rx_aid, frozenset())) & crew_q_toks):
                    hit_r12 = True
            if not hit_r12:
                handoff_ok = False
    comb = 0
    for m in masks:
        comb |= m
    if handoff_ok and non_ver_req and ((comb & non_ver_req) == 0) and not crew_q_toks:
        handoff_ok = False
    eff_comb = (
        (comb | _sql_db)
        if ((req_cap & _sql_db) == _sql_db and (comb & _sql_db) and role_mtypes.get("1_COMPUTE_EXECUTION") == "exact")
        else comb
    )
    _dig_mask = DIGEST_COMPAT_CAP_MASK if (wants_digest and not has_distinct_domain_complement) else CAPABILITY_BITS["security_audit"]
    if wants_digest and role_mtypes.get("1_COMPUTE_EXECUTION") == "exact":
        eff_comb |= (req_cap & _dig_mask)
    if ver_ok and indep_ok and role_mtypes.get("3_INDEPENDENT_VERIFICATION") == "exact":
        eff_comb |= (req_cap & VERIFY_MASK)
    _m0 = masks[0] if masks else 0
    eff_m0 = (
        (_m0 | _sql_db)
        if ((req_cap & _sql_db) == _sql_db and (_m0 & _sql_db) and role_mtypes.get("1_COMPUTE_EXECUTION") == "exact")
        else _m0
    )
    if wants_digest and role_mtypes.get("1_COMPUTE_EXECUTION") == "exact":
        eff_m0 |= (req_cap & _dig_mask)
    den = max(1, req_cap.bit_count()) if req_cap else 1
    bit_scov = round(min(100.0, ((eff_m0 & req_cap).bit_count() / den) * 100.0), 1) if req_cap else 100.0
    bit_ccov = round(min(100.0, ((eff_comb & req_cap).bit_count() / den) * 100.0), 1) if req_cap else 100.0
    role_pts = 0.0
    for rn in req_roles:
        rmt = role_mtypes.get(rn)
        if rn == "3_INDEPENDENT_VERIFICATION":
            if rmt == "exact" and indep_ok and ver_ok and handoff_ok:
                role_pts += 1.0
            elif rmt in ("exact", "adjacent") and indep_ok and ver_ok:
                role_pts += 0.5
        elif rmt == "exact":
            role_pts += 1.0
        elif rmt == "adjacent":
            role_pts += 0.5
    role_cov = round((role_pts / max(1, len(req_roles))) * 100.0, 1)
    ccov = round(min(bit_ccov, role_cov), 1)
    max_single_role_cov = (
        round(((len(req_roles) - 1) / max(1, len(req_roles))) * 100.0, 1)
        if ("3_INDEPENDENT_VERIFICATION" in req_roles and len(req_roles) >= 2)
        else 100.0
    )
    scov = round(min(bit_scov, max_single_role_cov if crew else 0.0), 1)
    if not (handoff_ok and indep_ok and all_req_filled):
        ccov = min(ccov, 66.7 if len(req_roles) >= 3 else 50.0)
    _auth_ok = True
    for _ak, _asy in (("ecb", {"ecb","frankfurter","eurofxref"}), ("usgs", {"usgs","fdsnws"})):
        if _ak in crew_q_toks or re.search(rf"\b{_ak}\b", q_low):
            _cu = set()
            for _rc, _rn, _ in crew:
                _ax = str(_rc.get("agent_id") or "")
                _px = (pt_by_aid.get(_ax) or {}).get(role_tools.get(_rn, ""))
                if _px is not None: _cu |= set(_px[1])
                _cu |= _expand_token_set(f"{_rc.get('agent_id','')} {_rc.get('name','')} {_rc.get('description','')}")
            if not (_cu & _asy): _auth_ok = False; ccov = min(ccov, 66.7)
    if (
        all_req_filled and indep_ok and handoff_ok and _auth_ok
        and all(role_mtypes.get(rn) == "exact" for rn in req_roles)
        and ccov >= 99.9
    ):
        crew_mt = "exact"
    elif len(crew) >= 1 and any(v in ("exact", "adjacent") for v in role_mtypes.values()):
        crew_mt = "partial"
    elif crew:
        crew_mt = "generic"
    else:
        crew_mt = "none"
    return crew, {
        "crew_size": len(crew), "crew_match_type": crew_mt,
        "role_match_types": role_mtypes, "role_tools": role_tools,
        "roles_required": req_roles,
        "roles_assigned": [x[1] for x in crew],
        "vacant_roles": vacant_roles,
        "unique_vendor_domains": len(u_vends),
        "single_agent_coverage_pct": scov, "crew_combined_coverage_pct": ccov,
        "handoff_io_compatible": handoff_ok, "verifier_capability_confirmed": ver_ok,
        "verifier_accepts_inputs": ver_ok, "provider_independence_verified": indep_ok,
    }


SPEC64_SHARED_NS_PREFIXES = (
    "io.github.", "com.github.", "org.pypi.", "com.npmjs.", "io.gitlab.",
    "app.vercel.", "dev.workers.", "app.netlify.", "co.huggingface.",
    "ai.smithery.", "dev.smithery.", "app.glama.", "io.modelcontextprotocol.",
)
SPEC64_SIMHASH_STOPWORDS = frozenset({
    "mcp", "tool", "tools", "server", "service", "agent", "api", "http", "https", "json", "data",
    "get", "list", "search", "fetch", "read", "query", "input", "output", "string", "object", "text",
    "value", "name", "type", "item", "items", "result", "results", "info", "information", "using",
    "with", "from", "into", "that", "this", "for", "and", "the", "user", "users", "client", "call",
})
GENERIC_MECHANIC_WORDS = frozenset({
    "search", "rag", "retrieve", "lookup", "find", "fetch", "scrape", "crawl", "http", "webpage",
    "query", "read", "list", "get", "check", "verify", "validate", "general", "search_rag", "web_fetch",
    "source", "sources", "authenticate", "authentication", "passage", "passages", "document", "documents",
})
SPEC64_VERTICAL_RULES: Tuple[Tuple[int, int, frozenset[str]], ...] = (
    (8, 0, frozenset({"git", "github", "gitlab", "bitbucket", "commit", "commits", "pull_request", "branch", "repo", "repository", "cicd", "github_actions"})),
    (9, 0, frozenset({"docker", "kubernetes", "k8s", "kubectl", "helm", "terraform", "aws", "gcloud", "gcp", "azure", "cloudflare", "cloud_run", "serverless", "container"})),
    (10, 0, frozenset({"playwright", "puppeteer", "selenium", "browserbase", "chromium", "headless", "dom", "webdriver", "browser_automation", "stagehand"})),
    (11, 0, frozenset({"cve", "cves", "vulnerability", "vulnerabilities", "pentest", "siem", "malware", "owasp", "shodan", "virustotal", "sbom", "threat_intel", "exploit"})),
    (12, 0, frozenset({"openapi", "swagger", "pypi", "npmjs", "crates", "javadoc", "context7", "sdk_docs", "api_docs", "package_registry"})),
    (13, 1, frozenset({"sql", "postgres", "postgresql", "mysql", "mariadb", "sqlite", "snowflake", "bigquery", "duckdb", "clickhouse", "supabase", "sql_query", "relational"})),
    (14, 1, frozenset({"mongodb", "redis", "neo4j", "cypher", "qdrant", "pinecone", "weaviate", "milvus", "chromadb", "dynamodb", "cassandra", "vector_db", "nosql"})),
    (15, 1, frozenset({"csv", "parquet", "xlsx", "excel", "spreadsheet", "spreadsheets", "airtable", "dataframe", "etl", "tabular"})),
    (16, 1, frozenset({"sympy", "wolfram", "z3", "calculus", "linear_programming", "eigenvalue", "theorem", "symbolic_math", "equation", "statistics", "solver"})),
    (17, 1, frozenset({"huggingface", "pytorch", "onnx", "finetune", "rerank", "reranker", "embeddings", "model_eval", "inference", "lora"})),
    (18, 2, frozenset({"serp", "serpapi", "tavily", "brave_search", "exa", "firecrawl", "perplexity", "duckduckgo", "web_search", "crawler", "scrape"})),
    (19, 2, frozenset({"kjv", "asv", "bible", "biblical", "scripture", "scriptures", "quran", "surah", "ayah", "torah", "talmud", "hadith", "patristic", "gutenberg", "wikisource", "shakespeare", "perseus", "manuscript", "manuscripts", "public_domain_text", "canonical_edition", "verse", "verses"})),
    (20, 2, frozenset({"wikipedia", "wikidata", "britannica", "encyclopedia", "dictionary", "thesaurus", "lexicon", "wordnet", "etymology"})),
    (21, 2, frozenset({"rss", "atom_feed", "headlines", "newswire", "journalism", "breaking_news", "hackernews", "mediastack", "newsapi"})),
    (22, 2, frozenset({"arxiv", "pubmed", "biorxiv", "medrxiv", "crossref", "doi", "openalex", "semantic_scholar", "bibtex", "citations", "preprint", "scholarly"})),
    (23, 3, frozenset({"statute", "statutes", "public_law", "public_laws", "congress", "bill_id", "usc", "cfr", "legislation", "legislative", "ordinance", "parliament", "gazette", "federal_register"})),
    (24, 3, frozenset({"docket", "dockets", "courtlistener", "pacer", "caselaw", "case_law", "precedent", "litigation", "scotus", "appellant", "judicial", "jurisprudence"})),
    (25, 3, frozenset({"uspto", "wipo", "patent", "patents", "trademark", "trademarks", "prior_art", "patent_claims", "espacenet"})),
    (26, 3, frozenset({"census", "foia", "sec_edgar", "edgar", "data_gov", "bls", "open_gov", "municipality", "public_records", "procurement"})),
    (27, 3, frozenset({"gdpr", "hipaa", "soc2", "iso27001", "kyc", "aml", "ofac", "sanctions", "sanctions_list", "audit_compliance", "pci_dss"})),
    (28, 4, frozenset({"ticker", "ohlcv", "equities", "stock_price", "stocks", "forex", "options_chain", "finnhub", "alpaca", "polygon_io", "yahoo_finance", "fred", "nasdaq"})),
    (29, 4, frozenset({"solidity", "erc20", "erc8004", "bep20", "uniswap", "pancakeswap", "evm", "web3", "etherscan", "basescan", "bscscan", "bnb", "bsc", "opbnb", "defi", "solana", "smart_contract", "onchain", "tx_hash", "x402", "x402_bazaar", "facilitator", "payai", "micropayment", "usdc", "usdt"})),
    (30, 4, frozenset({"invoice", "invoicing", "irs", "tax", "taxes", "1099", "vat", "bookkeeping", "quickbooks", "xero", "accounting", "payroll", "stripe_billing", "receipt", "receipts"})),
    (31, 4, frozenset({"shopify", "woocommerce", "magento", "sku", "shopping_cart", "checkout", "gtin", "asin", "ecommerce", "product_catalog", "merchant"})),
    (32, 4, frozenset({"job_board", "jobs", "vacancy", "vacancies", "recruiting", "recruiter", "applicant", "resume", "cv", "salary", "ats", "hiring", "greenhouse", "lever"})),
    (33, 5, frozenset({"fhir", "hl7", "icd10", "snomed", "clinical_trial", "clinicaltrials", "ehr", "patient", "fda", "rxnorm", "healthcare", "medical"})),
    (34, 5, frozenset({"smiles", "pubchem", "chembl", "uniprot", "pdb", "crispr", "fasta", "genomics", "proteomics", "molecular", "compound_structure"})),
    (35, 5, frozenset({"ercot", "power_grid", "solar_irradiance", "thermodynamics", "materials_project", "quantum", "circuit_sim", "astrophysics", "kilowatt"})),
    (36, 5, frozenset({"openscad", "scad", "stl", "gcode", "step_file", "kicad", "pcb", "gerber", "3d_print", "cad", "cnc", "freecad"})),
    (37, 5, frozenset({"usda", "soil", "agronomy", "crop", "biodiversity", "gbif", "carbon_footprint", "emissions", "forestry", "hydrology", "ecology"})),
    (38, 6, frozenset({"svg", "image_generation", "flux", "stable_diffusion", "figma", "ocr", "mermaid", "diagram", "wireframe", "icon", "canvas"})),
    (39, 6, frozenset({"tts", "text_to_speech", "whisper", "speech_to_text", "elevenlabs", "midi", "podcast", "audio", "sfx", "music"})),
    (40, 6, frozenset({"youtube", "vimeo", "ffmpeg", "subtitles", "srt", "vtt", "video_transcript", "captions", "mux", "video"})),
    (41, 6, frozenset({"slack", "discord", "telegram", "whatsapp", "smtp", "imap", "gmail", "zendesk", "hubspot", "salesforce", "crm", "ntfy"})),
    (42, 6, frozenset({"jira", "linear", "asana", "trello", "notion", "todoist", "ical", "calendar", "kanban", "project_management"})),
    (43, 7, frozenset({"geocode", "geocoding", "openstreetmap", "osm", "mapbox", "google_maps", "isochrone", "routing", "latitude", "longitude", "postgis"})),
    (44, 7, frozenset({"noaa", "usgs", "earthquake", "earthquakes", "seismic", "seismology", "tsunami", "volcano", "openweather", "metar", "taf", "adsb", "flight", "aviation", "ais_vessel", "maritime", "gtfs", "transit", "weather", "timezone"})),
    (45, 7, frozenset({"whois", "rdap", "dns", "dns_record", "nameserver", "tld", "domain_availability", "bgp", "asn", "traceroute", "ssl_cert", "ip_geolocation"})),
    (46, 7, frozenset({"twilio", "vonage", "sms", "mms", "sip", "voip", "esim", "fax", "phone_lookup"})),
    (47, 7, frozenset({"mls", "zillow", "real_estate", "parcel", "building_code", "hvac", "plumbing", "contractor", "home_inspection", "remodeling", "property_tax"})),
)

def _verify_spec64_bit60(agent_id: str, endpoint: str) -> bool:
    try:
        aid = (agent_id or "").strip().lower()
        if aid.startswith("mcp://"): aid = aid[6:]
        ns = aid.split("/")[0].strip()
        if not ns or ns.startswith(SPEC64_SHARED_NS_PREFIXES): return False
        pts = [p for p in ns.split(".") if p]
        if len(pts) < 2: return False
        exp_dom = ".".join(reversed(pts))
        host = (urllib.parse.urlparse((endpoint or "").strip()).hostname or "").lower()
        return bool(host and (host == exp_dom or host.endswith("." + exp_dom)))
    except Exception:
        return False

def _compute_simhash12(weighted_tokens: Sequence[Tuple[str, int]]) -> int:
    if not weighted_tokens: return 0
    acc = [0] * 12
    for tok, wt in weighted_tokens:
        val = int.from_bytes(hashlib.blake2b(tok.encode("utf-8"), digest_size=2).digest(), "big")
        for b in range(12):
            acc[b] += wt if ((val >> b) & 1) else -wt
    out = 0
    for b in range(12):
        if acc[b] > 0: out |= (1 << b)
    return out & 0xFFF

def compute_spec64_word(
    agent_id: str, name: str, desc: str, endpoint: str,
    c_tools: Optional[Sequence[Dict[str, Any]]] = None,
    zero_auth_ok: bool = False, stateless_ready: bool = True, stored_fp_hex: str = "",
) -> Tuple[int, str]:
    sch_parts: List[str] = []
    sim_toks: List[Tuple[str, int]] = []
    all_ro = bool(c_tools)
    for t in (c_tools or []):
        if not isinstance(t, dict): continue
        tn = str(t.get("tool") or t.get("name") or "").lower()
        td = str(t.get("summary") or t.get("description") or "").lower()[:200]
        inp = t.get("inputs") if isinstance(t.get("inputs"), dict) else (((t.get("inputSchema") or {}).get("properties")) if isinstance(t.get("inputSchema"), dict) else {})
        pkeys = [str(k).lower() for k in (inp or {}).keys()]
        sch_parts.append(f"{tn} {' '.join(pkeys)} {td}")
        if str(t.get("effect_class") or "read_only") != "read_only":
            all_ro = False
        for w in re.split(r"[^a-z0-9]+", f"{tn} {' '.join(pkeys)}"):
            if len(w) >= 4 and w not in SPEC64_SIMHASH_STOPWORDS:
                sim_toks.append((w, 2))
    blob = f"{agent_id} {name} {desc} {' '.join(sch_parts)}".lower()
    comp_set = {t for t in re.split(r"[^a-z0-9_]+", blob) if len(t) >= 2}
    word_set = {w for w in re.split(r"[^a-z0-9]+", blob) if len(w) >= 2}
    vocab = comp_set | word_set
    for w in sorted(word_set):
        if len(w) >= 4 and w not in SPEC64_SIMHASH_STOPWORDS:
            sim_toks.append((w, 1))
    u64 = 0
    for v_bit, s_bit, trigs in SPEC64_VERTICAL_RULES:
        if vocab & trigs:
            u64 |= (1 << v_bit) | (1 << s_bit)
    u64 |= (_compute_simhash12(sim_toks[:120]) << 48)
    if _verify_spec64_bit60(agent_id, endpoint): u64 |= (1 << 60)
    if zero_auth_ok: u64 |= (1 << 61)
    if stateless_ready: u64 |= (1 << 62)
    if all_ro: u64 |= (1 << 63)
    if stored_fp_hex and str(stored_fp_hex).startswith("0x") and len(str(stored_fp_hex)) == 18:
        try:
            st_val = int(str(stored_fp_hex), 16)
            if st_val & 0xF000FFFFFFFFFF00:
                u64 |= (st_val & 0xF000FFFFFFFFFFFF)
        except Exception:
            pass
    u64 &= 0xFFFFFFFFFFFFFFFF
    return u64, f"0x{u64:016x}"

# --- SPEC REV 3.8.1: ZERO-REGEX ATOMIC BITSET INDEX (<20ms p95) & SELECTED-TOOL CALIBRATION ---
OP_BIT_VALIDATE = 1
OP_BIT_EXECUTE = 2
OP_BIT_RETRIEVE = 4
OP_BIT_GENERATE = 8
OP_BIT_SUMMARIZE = 16
OP_BIT_MUTATE = 32

_FAST_SPLIT_RE = re.compile(r"[^a-z0-9_]+")
_PHRASE_REPLACES: Tuple[Tuple[str, str], ...] = (
    ("x.509", "x509"), ("pkcs#7", "pkcs7"), ("pkcs-7", "pkcs7"),
    ("sha-256", "sha256"), ("sha-512", "sha512"), ("sha-384", "sha384"), ("sha-1", "sha1"),
    ("utf-8", "utf8"), ("iso-8601", "iso8601"), ("rfc-3339", "rfc3339"),
    ("erc-20", "erc20"), ("erc-8004", "erc8004"), ("bep-20", "bep20"), ("non-destructive", "readonly"),
    ("pdf/a-3", "pdfa"), ("pdf/a-2", "pdfa"), ("pdf/a-1", "pdfa"), ("pdf/a", "pdfa"), ("pdf / a", "pdfa"),
    ("rs-274x", "rs274x"), ("rs 274x", "rs274x"),
    ("real-time", "realtime"), ("real time", "realtime"),
    ("read-only", "readonly"), ("read only", "readonly"),
    ("design-rule", "design_rule"), ("design rule", "design_rule"),
    ("trace-width", "trace_width"), ("trace width", "trace_width"),
    ("annular-ring", "annular_ring"), ("annular ring", "annular_ring"),
    ("public-domain", "public_domain"), ("public domain", "public_domain"),
    ("king-james", "king_james"), ("king james", "king_james"), ("european central bank", "ecb"), ("european central", "ecb"), ("zip code", "postal_code"), ("zip codes", "postal_code"),
    ("digitally signed", "digital_signature"), ("digitally-signed", "digital_signature"),
    ("digital signature", "digital_signature"), ("digital signatures", "digital_signature"),
)

TECHNICAL_FORMAT_TOKENS = frozenset({
    "gerber", "rs274x", "excellon", "kicad", "kicad_pcb", "dsn", "step", "step_file", "stl", "gcode",
    "openscad", "scad", "ifc", "dwg", "dxf", "parquet", "avro", "orc", "arrow", "feather", "csv", "xlsx",
    "pdfa", "pdf_a", "pkcs7", "x509", "x12", "837p", "fhir", "hl7", "dicom", "fasta", "fastq", "fast5",
    "vcf", "pdb", "smiles", "spice", "netlist", "verilog", "vhdl", "gdsii", "sarif", "sbom", "spdx",
    "cyclonedx", "pcap", "bibtex", "srt", "vtt", "gtfs", "geojson", "kml", "metar", "taf", "xbrl", "arinc",
})

FORMAT_SYNONYM_GROUPS: Dict[str, frozenset[str]] = {
    "gerber": frozenset({"gerber", "rs274x", "gbr"}),
    "rs274x": frozenset({"gerber", "rs274x", "gbr"}),
    "excellon": frozenset({"excellon", "drill_file", "nc_drill", "xln"}),
    "kicad": frozenset({"kicad", "kicad_pcb"}),
    "kicad_pcb": frozenset({"kicad", "kicad_pcb"}),
    "pdfa": frozenset({"pdfa", "pdf_a", "iso19005"}),
    "pdf_a": frozenset({"pdfa", "pdf_a", "iso19005"}),
    "parquet": frozenset({"parquet", "apache_parquet"}),
    "x12": frozenset({"x12", "837p", "edi_837", "edi"}),
    "837p": frozenset({"837p", "x12", "edi_837"}),
    "spice": frozenset({"spice", "ngspice", "ltspice"}),
    "openscad": frozenset({"openscad", "scad"}),
    "scad": frozenset({"openscad", "scad"}),
}

NEW_TESTAMENT_BOOKS = frozenset({
    "matthew", "mark", "luke", "john", "acts", "romans", "corinthians", "galatians", "ephesians",
    "philippians", "colossians", "thessalonians", "timothy", "titus", "philemon", "hebrews", "peter", "jude", "revelation",
})
NON_KJV_LOCKED_CORPUS_TOKS = frozenset({"thai", "eremos", "bsb", "berean", "wonbuddhism", "buddhism", "buddhist", "quran", "hadith", "sadhu"})

CONCEPT_SYNONYM_GROUPS: Tuple[frozenset[str], ...] = (
    frozenset({"scripture", "scriptures", "bible", "biblical"}),
    frozenset({"sql", "postgres", "postgresql", "mysql", "sqlite", "duckdb", "clickhouse", "relational"}),
    frozenset({"drc", "dfm", "design_rule", "design_rules"}),
    frozenset({"clearance", "copper_clearance", "spacing"}),
    frozenset({"annular", "annular_ring"}),
    frozenset({"trace_width", "track_width"}),
    frozenset({"signature", "signatures", "signed", "digitally_signed", "pkcs7", "x509", "cryptographic"}),
    frozenset({"dimensional", "unit_consistency", "units_check", "si_units"}),
    frozenset({"realtime", "real_time", "intraday", "live_market", "spot_price"}),
    frozenset({"statute", "statutes", "legislation", "public_law", "usc", "cfr", "regulatory"}),
    frozenset({"finance", "financial", "market", "equities", "stocks", "stock", "ticker", "ohlcv", "macro"}),
    frozenset({"math", "mathematical", "symbolic", "sympy", "wolfram", "solver", "calculus",
               "arithmetic", "calculate", "calculator", "evaluate_expression",
               "multiply", "multiplication", "add", "addition", "subtract", "subtraction",
               "divide", "division", "plus", "minus", "times"}),
    frozenset({"epoch", "unix", "unix_time", "unix_timestamp", "timestamp", "posix"}),
    frozenset({"date", "dates", "datetime", "iso", "iso8601", "rfc3339"}),
    frozenset({"utc", "gmt", "timezone", "timezones"}),
    frozenset({"time", "current_time", "clock", "world_clock"}),
    frozenset({"uptime", "heartbeat", "healthcheck", "availability", "status_page", "ping"}),
    frozenset({"monitor", "monitors", "monitoring", "watchdog", "observability"}),
    frozenset({"website", "websites", "webpage", "url", "http", "https"}),
    frozenset({"hash", "hashing", "digest", "checksum", "hex", "hexadecimal", "fingerprint"}),
    frozenset({"postal_code", "postal", "zipcode", "zip_code", "postcode", "zip"}),
    frozenset({"currency", "currencies", "fx", "forex", "exchange_rate", "exchange_rates"}),
    frozenset({"doi", "crossref", "openalex", "scholarly", "citation", "paper"}),
)

NON_CONSTRAINT_FILLER_WORDS = frozenset({
    "retrieve", "retrieval", "reproduce", "reproducing", "return", "returning", "provide", "providing",
    "deliver", "obtain", "supply", "locate", "discover", "extract", "extracting", "parse", "parsing",
    "fetch", "fetching", "get", "getting", "lookup", "find", "search", "list", "perform", "performing",
    "actual", "callable", "complete", "entire", "exact", "public", "domain", "public_domain",
    "king", "james", "king_james", "kjv", "text", "textual", "comparison", "compare", "require", "required",
    "requiring", "independent", "independently", "separately", "complement", "complementary", "specialist", "specialists", "provider", "providers", "assemble", "three", "two", "one", "zero", "auth",
    "authentication", "instant", "immediately", "without", "registration", "free", "open", "tool", "tools",
    "server", "servers", "mcp", "a2a", "endpoint", "endpoints", "service", "services", "using", "used", "use",
    "raw", "file", "files", "data", "document", "documents", "input", "output", "format", "formats", "generic",
    "alone", "insufficient", "including", "include", "check", "checks", "checking", "validate", "validation",
    "verify", "verification", "audit", "auditing", "query", "querying", "read", "only", "readonly", "inspect",
    "inspection", "run", "execute", "execution", "exported", "native", "support", "supported", "chapter",
    "chapters", "verse", "verses", "passage", "passages", "book", "matthew", "mark", "luke", "john", "genesis",
    "psalm", "psalms", "romans", "corinthians", "revelation", "old", "new", "testament", "edition", "canonical",
    "standard", "official", "records", "record", "system", "workflow", "task", "agent",
    "convert", "converting", "conversion", "converter", "transform", "translate", "compute", "computing",
    "string", "literal", "value", "details", "detail", "human", "readable", "event", "events",
    "create", "creating", "evaluate", "evaluating", "calculate", "calculating",
    "numerical", "number", "result", "results", "utf", "utf8",
    "expression", "expressions", "analytics", "analytic", "analytical",
})
TOOL_FRAMING_WORDS = frozenset({
    "convert", "converting", "conversion", "converter", "transform", "translate", "compute", "computing",
    "reproduce", "reproducing", "string", "literal", "value", "details", "detail", "human", "readable",
    "readonly", "read", "only", "independent", "independently", "separately", "complement", "complementary",
})
GENERIC_MODIFIER_WORDS = frozenset({
    "four", "five", "six", "seven", "eight", "nine", "ten", "eleven", "twelve", "thirteen", "fourteen",
    "fifteen", "sixteen", "seventeen", "eighteen", "nineteen", "twenty", "thirty", "forty", "fifty",
    "sixty", "seventy", "eighty", "ninety", "hundred", "dozen", "third", "fourth", "fifth", "sixth",
    "seventh", "eighth", "ninth", "tenth", "eleventh", "twelfth", "thirteenth", "fourteenth", "fifteenth",
    "sixteenth", "seventeenth", "eighteenth", "nineteenth", "twentieth", "thirtieth", "fortieth",
    "fiftieth", "sixtieth", "seventieth", "eightieth", "ninetieth", "hundredth",
    "recent", "recently", "latest", "newest", "current", "currently",
    "today", "yesterday", "past", "last", "prior", "previous", "within", "since", "ago", "day", "days",
    "second", "seconds", "hour", "hours", "minute", "minutes", "week", "weeks", "month", "months", "year", "years",
    "worldwide", "global", "globally", "international", "anywhere", "greater", "less", "than",
    "above", "below", "over", "under", "minimum", "maximum", "min", "max", "least", "most", "more",
    "fewer", "higher", "lower", "larger", "smaller", "between", "top", "first", "limit",
})

TOOL_GENERIC_VERB_STOP = frozenset({
    "get", "list", "search", "fetch", "read", "run", "check", "verify", "validate", "audit", "query",
    "create", "generate", "export", "find", "lookup", "retrieve", "extract", "parse", "tool", "mcp",
    "data", "info", "item", "items", "text", "file", "url", "link", "record", "records", "status",
})

OUTPUT_ONLY_PAT = re.compile(r"\b(?:export|exports|exporting|generate|generates|generating|render|renders|write|writes|produce|produces|emit|emits|to)[_\s\-]+([a-z0-9_]+)", re.I)
PURPOSE_TAIL_PAT = re.compile(r"\b(?:for\s+(?:textual\s+)?comparison|so\s+that\b|in\s+order\s+to\b).*$", re.I)
NEGATED_CLAUSE_PAT = re.compile(r"\b(?:generic\s+[^.;,]+\s+insufficient|not\s+[a-z0-9_\-]+).*$", re.I)

@__import__('functools').lru_cache(maxsize=65536)
def _norm_stem(w: str) -> str:
    if len(w) <= 3 or w in ("usgs", "fips", "https", "ipfs", "rtos", "cmos", "bios", "ddos"):
        return w
    if w.endswith("ies") and len(w) > 4:
        return w[:-3] + "y"
    if w.endswith("es") and len(w) > 4 and w[-3] in ("s", "x", "z", "h"):
        return w[:-2]
    if w.endswith("s") and not w.endswith(("ss", "us", "is", "as")):
        return w[:-1]
    return w

def _expand_token_set(raw_text: str) -> set[str]:
    from sys import intern as _intern
    low = (raw_text or "").lower()
    for src_p, dst_p in _PHRASE_REPLACES:
        if src_p in low:
            low = low.replace(src_p, dst_p)
    out: set[str] = set()
    for tok in _FAST_SPLIT_RE.split(low):
        if len(tok) < 2 or tok.isdigit():
            continue
        out.add(_intern(tok))
        out.add(_intern(_norm_stem(tok)))
        if "_" in tok:
            for pt in tok.split("_"):
                if len(pt) >= 2 and not pt.isdigit():
                    out.add(_intern(pt))
                    out.add(_intern(_norm_stem(pt)))
    return out

def _classify_op_bits(toks: set[str]) -> int:
    bits = 0
    if toks & {"validate", "validation", "verify", "verification", "audit", "check", "drc", "dfm", "lint", "scrub", "prove", "proof", "compliance", "conform", "reconcile", "digital_signature"}:
        bits |= OP_BIT_VALIDATE
    if toks & {"execute", "execution", "run", "eval", "evaluate", "solve", "solver", "calculate", "calc", "compute", "simulate", "simulation", "query", "sql_query", "run_sql"}:
        bits |= OP_BIT_EXECUTE
    if toks & {"get", "fetch", "read", "retrieve", "lookup", "search", "find", "list", "passage", "verse", "chapter", "quote", "quotes", "snapshot", "price", "ohlcv", "dossier", "text", "context"}:
        bits |= OP_BIT_RETRIEVE
    if toks & {"generate", "generator", "create", "export", "exporter", "render", "build", "draft", "plan", "planner", "synthesize", "write"}:
        bits |= OP_BIT_GENERATE
    if toks & {"summarize", "summary", "excerpt", "snippet", "tldr", "abstract", "condense", "outline", "background"}:
        bits |= OP_BIT_SUMMARIZE
    if toks & {"delete", "drop", "truncate", "insert", "update", "deploy", "transfer", "admin", "modify", "overwrite"}:
        bits |= OP_BIT_MUTATE
    return bits or OP_BIT_RETRIEVE

def _get_or_build_dir_profile(rec: Dict[str, Any]) -> Tuple[frozenset[str], frozenset[str], frozenset[str], int, bool, Tuple[Tuple[str, frozenset[str], frozenset[str], int, str], ...], frozenset[str]]:
    wtc = int(rec.get("wired_tool_count") or 0)
    cached = rec.get("_dir_profile_v38")
    if isinstance(cached, tuple) and len(cached) == 8 and cached[7] == wtc:
        return cached[:7]
    dos = rec.get("dossier_json") if isinstance(rec.get("dossier_json"), dict) else {}
    v_tools = [t for t in (dos.get("verified_tools") or []) if isinstance(t, dict) and t.get("callable_now", True) and t.get("tool") and t.get("tool") != "verified_schema"]
    in_toks: set[str] = set()
    out_toks: set[str] = set()
    tn_union: set[str] = set()
    all_toks: set[str] = _expand_token_set(f"{rec.get('agent_id','')} {rec.get('name','')} {rec.get('description','')}")
    op_mask = 0
    ro_param_ok = False
    per_tool_list: List[Tuple[str, frozenset[str], frozenset[str], int, str]] = []
    for t in v_tools:
        tn = str(t.get("tool") or "").strip()
        ts = str(t.get("summary") or "").strip()
        inps = t.get("inputs") if isinstance(t.get("inputs"), dict) else {}
        reqs = t.get("required") if isinstance(t.get("required"), list) else []
        eff = str(t.get("effect_class") or "read_only")
        if eff == "read_only" and (len(inps) >= 1 or len(reqs) >= 1):
            ro_param_ok = True
        tn_toks = _expand_token_set(tn)
        tn_union.update(tn_toks)
        t_head = f"{tn} {ts}"
        t_head_toks = _expand_token_set(t_head)
        t_ops = _classify_op_bits(t_head_toks)
        if eff != "read_only":
            t_ops |= OP_BIT_MUTATE
        op_mask |= t_ops
        out_only_words: set[str] = set()
        if any(w in t_head.lower() for w in ("export", "generate", "render", "write", "produce", "emit", " to ")):
            out_only_words = {m.group(1).lower() for m in OUTPUT_ONLY_PAT.finditer(t_head)}
        if tn.lower().startswith(("export_", "generate_", "render_", "create_", "write_")):
            for p_w in tn.lower().split("_")[1:]:
                if p_w in TECHNICAL_FORMAT_TOKENS:
                    out_only_words.add(p_w)
        if out_only_words:
            out_toks.update(_expand_token_set(" ".join(out_only_words)))
            cleaned_for_in = OUTPUT_ONLY_PAT.sub(" ", t_head)
        else:
            cleaned_for_in = t_head
        p_keys = " ".join(str(k) for k in inps.keys())
        p_blob = " ".join(f"{k} {v}" for k, v in inps.items() if str(v).lower() not in ("string", "str", "any", "object", "boolean", "bool", "number", "integer", "int"))
        p_key_toks = _expand_token_set(f"{p_keys} {p_blob}")
        t_in = (p_key_toks | _expand_token_set(cleaned_for_in)) - out_only_words
        t_all = t_head_toks | p_key_toks
        in_toks.update(t_in)
        all_toks.update(t_all)
        per_tool_list.append((tn, frozenset(t_all), frozenset(p_key_toks), t_ops, eff))
    if not v_tools:
        op_mask = _classify_op_bits(all_toks)
    built = (frozenset(in_toks), frozenset(out_toks), frozenset(all_toks), op_mask, ro_param_ok, tuple(per_tool_list[:20]), frozenset(tn_union), wtc)
    if rec.get("guarantee_grade") in ("A", "B"):
        rec["_dir_profile_v38"] = built
    return built[:7]

def _get_or_build_lex_cache(rec: Dict[str, Any]) -> Tuple[str, set[str], str, set[str], str, set[str]]:
    in_t, _, all_t, _, _, ptools, tn_u = _get_or_build_dir_profile(rec)
    tn_s = " ".join(x[0].lower() for x in ptools)
    return tn_s, set(tn_u), "", set(in_t), "", set(all_t)

def encode_query_spec64(intent_text: str, norm_caps: Sequence[str]) -> Tuple[int, List[str]]:
    raw_intent = _ctx_394(intent_text or "").lower()
    core_intent = NEGATED_CLAUSE_PAT.sub(" ", PURPOSE_TAIL_PAT.sub(" ", raw_intent))
    vocab = _expand_token_set(f"{core_intent} {' '.join(norm_caps or ())}")
    q_u64 = 0
    for v_bit, s_bit, trigs in SPEC64_VERTICAL_RULES:
        if vocab & trigs:
            q_u64 |= (1 << v_bit) | (1 << s_bit)
    rare_nouns: List[str] = []
    sim_toks: List[Tuple[str, int]] = []
    for w in _FAST_SPLIT_RE.split(core_intent):
        w_st = _norm_stem(w)
        if len(w) >= 3 and not w.isdigit() and w not in STOPWORDS_INTENT and w not in GENERIC_MECHANIC_WORDS and w_st not in rare_nouns:
            rare_nouns.append(w_st)
            if len(w_st) >= 4:
                sim_toks.append((w_st, 2))
    q_u64 |= (_compute_simhash12(sim_toks[:40]) << 48)
    return q_u64 & 0xFFFFFFFFFFFFFFFF, rare_nouns[:14]

_ALL_SPEC64_TRIGS = frozenset().union(*(tr for _, _, tr in SPEC64_VERTICAL_RULES))
_ALL_CONCEPT_SYNS = frozenset().union(*CONCEPT_SYNONYM_GROUPS)
_STD_CODE_PREFIXES = (
    "iso", "rfc", "erc", "eip", "bip", "bep", "kip", "sip",
    "pep", "cve", "cwe", "fips", "ieee", "ansi", "astm", "nist",
)
_DATE_SIDE_TOKS = frozenset({"date", "dates", "datetime", "iso", "iso8601", "rfc3339", "calendar", "human"})
_EPOCH_SIDE_TOKS = frozenset({"epoch", "unix", "unix_time", "unix_timestamp", "posix", "millis", "milliseconds"})

def _detect_conversion_direction(raw_text: str) -> str:
    low = (raw_text or "").lower()
    if not any(w in low for w in ("epoch", "unix", "timestamp")):
        return ""
    pat1 = r"\b(?:convert|converting|parse|parsing|turn|transform|translate|from)\s+([^.;,]{2,80}?)\s+(?:to|into|->|=>)\s+([^.;,]{2,60})"
    pat2 = r"\b([a-z0-9_\-\s]{2,45}?)\s*(?:->|=>|\bto\b|\binto\b)\s*([a-z0-9_\-\s]{2,45})"
    clauses = [(m.group(1), m.group(2)) for m in re.finditer(pat1, low)]
    clauses += [(m.group(1), m.group(2)) for m in re.finditer(pat2, low)]
    for lhs, rhs in clauses:
        lt = set(_FAST_SPLIT_RE.split(lhs.replace("iso-8601", "iso8601").replace("rfc-3339", "rfc3339")))
        rt = set(_FAST_SPLIT_RE.split(rhs.replace("iso-8601", "iso8601").replace("rfc-3339", "rfc3339")))
        l_date = bool(lt & _DATE_SIDE_TOKS) and not bool(lt & _EPOCH_SIDE_TOKS)
        r_ep = bool(rt & _EPOCH_SIDE_TOKS) or ("timestamp" in rt and not bool(rt & {"iso", "iso8601", "rfc3339"}))
        if l_date and r_ep:
            return "date_to_epoch"
        l_ep = bool(lt & _EPOCH_SIDE_TOKS) or ("timestamp" in lt and not bool(lt & _DATE_SIDE_TOKS))
        if l_ep and bool(rt & _DATE_SIDE_TOKS) and not bool(rt & _EPOCH_SIDE_TOKS):
            return "epoch_to_date"
    return ""

def _tool_satisfies_conversion_dir(vt: Optional[Dict[str, Any]], conv_dir: str) -> bool:
    if not conv_dir or not isinstance(vt, dict):
        return True
    tn_l = str(vt.get("tool") or "").lower()
    sum_l = str(vt.get("summary") or "").lower()
    t_blob = f"{tn_l} {sum_l}"
    non_conv = ("days_until", "countdown", "astronomy", "moon", "cron", "duration",
                "week_bounds", "extract_dates", "business_days", "daily_briefing",
                "briefing", "current_time", "get_current_time", "since", "time_ago")
    if any(nc in tn_l for nc in non_conv):
        return False
    if not any(ew in t_blob for ew in ("epoch", "unix", "timestamp", "posix")):
        return False
    conv_signals = (
        "convert", "to_epoch", "to_unix", "from_epoch", "from_unix",
        "date_to", "iso_to", "epoch_to", "unix_to", "timestamp_to",
        "to unix", "to epoch", "to iso", "from unix", "from epoch", "parse",
    )
    if not any(cw in t_blob for cw in conv_signals):
        return False
    inps = vt.get("inputs") if isinstance(vt.get("inputs"), dict) else {}
    reqs = [str(r) for r in (vt.get("required") or []) if str(r) in inps]
    items = [(str(k).lower(), str(inps[k]).lower()) for k in reqs] if reqs else [(str(k).lower(), str(v).lower()) for k, v in inps.items()]
    aux_k = {"timezone", "tz", "format", "fmt", "locale", "unit", "units", "precision"}
    prim = [(k, t) for k, t in items if k not in aux_k]
    if not prim:
        return False
    if conv_dir == "date_to_epoch":
        rev_p = r"(?:^|_)(?:epoch|unix|timestamp)_to_(?:date|iso|time|utc|human)|^from_(?:epoch|unix)"
        if re.search(rev_p, tn_l) and not re.search(r"date_to|iso_to|to_epoch|to_unix|between", t_blob):
            return False
        if "unix timestamp" in sum_l and "between" not in sum_l and not any(w in sum_l for w in ("date string", "iso-8601", "iso8601", "rfc3339", "from date", "date to")):
            if all(any(nt in pt for nt in ("number", "integer", "int", "float")) for _, pt in prim):
                return False
        dt_k = ("date", "iso", "datetime", "time", "input", "value", "str", "timestamp", "ts")
        return any(
            (("string" in pt or pt == "any") and any(dw in pk for dw in dt_k)
             and not any(ew in pk for ew in ("epoch", "unix_ts", "millis", "lat", "lon", "event", "timezone")))
            for pk, pt in prim
        )
    if conv_dir == "epoch_to_date":
        rev_p = r"(?:^|_)(?:date|iso|datetime|time)_to_(?:epoch|unix|timestamp)|^to_(?:epoch|unix)"
        if re.search(rev_p, tn_l) and not re.search(r"epoch_to|unix_to|from_epoch|from_unix|between", t_blob):
            return False
        ep_k = ("epoch", "unix", "timestamp", "ts", "seconds", "millis", "input", "value", "time")
        bad_k = ("lat", "lon", "count", "days", "year", "month", "limit", "date", "timezone", "tz")
        return any(
            any(ew in pk for ew in ep_k) and not any(bk == pk for bk in bad_k)
            and (any(nt in pt for nt in ("integer", "int", "number", "float", "string")) or pt == "any")
            for pk, pt in prim
        )
    return True

def _extract_payload_literals_and_spec_codes(
    raw_intent: str, cleaned_low: str
) -> Tuple[set[str], List[Tuple[str, str, str]]]:
    lit_toks: set[str] = set()
    raw = raw_intent or ""
    def _mark(chunk: str) -> None:
        for tk in _FAST_SPLIT_RE.split(chunk.lower()):
            if tk and tk not in TECHNICAL_FORMAT_TOKENS and tk not in _ALL_SPEC64_TRIGS and tk not in _ALL_CONCEPT_SYNS:
                lit_toks.add(tk)
                lit_toks.add(_norm_stem(tk))
    for m_q in re.finditer(r"[\x27\x22\x60]([^\x27\x22\x60]{1,64})[\x27\x22\x60]", raw):
        if not re.match(r"^[A-Z]{2,8}-[A-Z0-9]*\d[A-Z0-9]*$", m_q.group(1).strip()):
            _mark(m_q.group(1))
    intro_p = (
        r"\b(?:for\s+string|of\s+string|input\s+string|string\s+literal|"
        r"literal\s+value|event[\s_]+id|earthquake[\s_]+id|record[\s_]+id|item[\s_]+id)"
        r"\s+([A-Za-z0-9_\-\.]{1,48})"
    )
    for m_i in re.finditer(intro_p, raw, re.I):
        if not re.match(r"^[A-Z]{2,8}-[A-Z0-9]*\d[A-Z0-9]*$", m_i.group(1).strip()):
            _mark(m_i.group(1))
    for m_tx in re.finditer(r"(?i:\b(?:of\s+(?:the\s+)?)?(?:(?:utf-?8|ascii|plain|raw)\s+)(?:text|string|payload|message)(?:\s+literal)?|\bof\s+(?:the\s+)?(?:text|string|payload|message))\s+([A-Za-z0-9_\-\.]{1,48})", raw):
        _vx = m_tx.group(1).strip()
        if _vx.lower() not in {"and","or","to","in","for","with","from","into","using","is"} and not re.match(r"^[A-Z]{2,8}-[A-Z0-9]*\d[A-Z0-9]*$", _vx): _mark(_vx)
    for _rx in (r"\b10\.\d{4,9}/[-._;()/:A-Za-z0-9]+", r"\b97[89][-\s\d]{10,16}\b", r"\$\d+(?:\.\d+)?\b"):
        for _mx in re.finditer(_rx, raw): _mark(_mx.group(0))
    for _md in _MD_394.finditer(raw): _mark(_md.group(0))
    for _fx in _FX_394.finditer(raw): _mark(_fx.group(1)); _mark(_fx.group(2))
    hash_p = r"(?i:\b(?:sha-?256|sha-?512|sha-?384|sha-?1|md5|blake2b|keccak|hash|digest|checksum)\s+(?:of|for))\s+([a-z0-9_]{1,32})\b"
    for m_h in re.finditer(hash_p, raw):
        if m_h.group(1).lower() not in {"string", "text", "value", "input", "file", "payload", "message", "data"}:
            _mark(m_h.group(1))
    iso_p = r"\b\d{4}-\d{2}-\d{2}(?:[Tt ]\d{2}:\d{2}(?::\d{2})?(?:\.\d+)?(?:[Zz]|[+\-]\d{2}:?\d{2})?)?\b"
    for m_dt in re.finditer(iso_p, raw):
        _mark(m_dt.group(0))
    hex_p = r"\b0x[0-9a-fA-F]{6,}\b|\b[0-9a-fA-F]{16,}\b|\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b"
    for m_hx in re.finditer(hex_p, raw):
        _mark(m_hx.group(0))
    for m_id in re.finditer(r"\b([a-z]{1,4})(\d{4,}[a-z0-9]{0,8})\b", raw):
        fid = m_id.group(0)
        adj_slice = raw[max(0, m_id.start() - 1):min(len(raw), m_id.end() + 1)]
        if not fid.startswith(_STD_CODE_PREFIXES) and fid not in TECHNICAL_FORMAT_TOKENS and fid not in _ALL_SPEC64_TRIGS and "-" not in adj_slice:
            _mark(fid)
    norm_s = cleaned_low
    for sp, dp in _PHRASE_REPLACES:
        if sp in norm_s:
            norm_s = norm_s.replace(sp, dp)
    spec_codes, seen_sc = [], set()
    for m_sc in re.finditer(r"\b([a-z]{2,8})-([a-z0-9]*\d[a-z0-9]*)\b", norm_s):
        lbl, ls, rs = f"{m_sc.group(1)}-{m_sc.group(2)}", m_sc.group(1), m_sc.group(2)
        if lbl not in seen_sc and ls not in STOPWORDS_INTENT and lbl not in lit_toks and not (ls in lit_toks and rs in lit_toks):
            seen_sc.add(lbl)
            spec_codes.append((lbl, ls, rs))
    return lit_toks, spec_codes

def extract_query_requirements(intent_text: str, norm_caps: Sequence[str], zero_auth: bool) -> Dict[str, Any]:
    norm_in = _ctx_394(intent_text or "")
    raw_low = norm_in.lower()
    cleaned = NEGATED_CLAUSE_PAT.sub(" ", PURPOSE_TAIL_PAT.sub(" ", raw_low))
    lit_toks, spec_codes = _extract_payload_literals_and_spec_codes(norm_in, cleaned)
    conv_dir = _detect_conversion_direction(cleaned)
    q_toks = _expand_token_set(cleaned)
    req_formats: List[str] = []
    out_req_words = {m.group(1).lower() for m in OUTPUT_ONLY_PAT.finditer(cleaned)}
    wants_validate = bool(q_toks & {"drc", "dfm", "design_rule", "validate", "validation", "verify", "verification", "audit", "clearance", "annular", "annular_ring", "digital_signature", "scrub", "lint", "conform", "dimensional"})
    for fmt in sorted(TECHNICAL_FORMAT_TOKENS):
        if fmt in q_toks:
            if fmt in out_req_words and not wants_validate:
                continue
            canon_f = "gerber" if fmt == "rs274x" else ("kicad" if fmt == "kicad_pcb" else ("pdfa" if fmt == "pdf_a" else fmt))
            if canon_f not in req_formats:
                req_formats.append(canon_f)
    _is_text_digest_q = bool(
        not req_formats
        and (q_toks & DIGEST_ALG_TOKENS)
        and (q_toks & {"hash", "digest", "checksum", "hex", "hexadecimal", "utf8", "fingerprint"})
        and (
            (q_toks & {"compute", "calculate", "generate", "encode", "text", "string", "utf8", "ascii"})
            or not wants_validate
        )
        and not (q_toks & {"digital_signature", "pkcs7", "x509", "ed25519", "certificate", "booking", "invoice", "workpaper"})
    )
    req_op = 0
    if wants_validate and not _is_text_digest_q:
        req_op |= OP_BIT_VALIDATE
    elif q_toks & {"execute", "run", "solve", "simulate", "simulation"} and not (q_toks & {"plan", "generate", "draft"}):
        req_op |= OP_BIT_EXECUTE
    req_checks: List[Tuple[str, frozenset[str]]] = []
    if q_toks & {"kjv", "king_james"}:
        req_checks.append(("kjv_edition", frozenset({"kjv", "king_james"})))
    if q_toks & NEW_TESTAMENT_BOOKS:
        req_checks.append(("new_testament_scope", NEW_TESTAMENT_BOOKS))
    if (
        (q_toks & ({"bible", "biblical", "scripture", "scriptures", "kjv", "king_james"} | NEW_TESTAMENT_BOOKS))
        and (q_toks & {"chapter", "chapters", "verse", "verses", "passage", "passages"})
        and not (q_toks & {"question", "advice", "prayer", "chat"})
    ):
        req_checks.append(("structured_scripture_passage", frozenset({"reference", "ref", "book", "chapter", "verse", "passage", "osis"})))
    if q_toks & {"clearance", "spacing"}:
        req_checks.append(("clearance_check", frozenset({"clearance", "spacing", "drc"})))
    if q_toks & {"annular", "annular_ring"}:
        req_checks.append(("annular_ring_check", frozenset({"annular", "annular_ring"})))
    if "digital_signature" in q_toks or ("signed" in q_toks and ("pdf" in q_toks or "pdfa" in q_toks or "document" in q_toks)):
        req_checks.append(("digital_signature_verify", frozenset({"digital_signature", "signature", "pkcs7", "x509", "verify_signature"})))
    if "dimensional" in q_toks and ("consistency" in q_toks or "unit" in q_toks or "units" in q_toks):
        req_checks.append(("dimensional_consistency", frozenset({"dimensional", "unit", "units", "si_units", "pint"})))
    if q_toks & {"realtime", "intraday", "live_market", "spot_price"} or ("live" in q_toks and ("price" in q_toks or "prices" in q_toks or "market" in q_toks)):
        req_checks.append(("realtime_live_data", frozenset({"realtime", "intraday", "live", "quote", "spot", "stream", "latest"})))
    if ("complete" in q_toks or "entire" in q_toks or "exact" in q_toks or "all" in q_toks) and (q_toks & {"text", "document", "chapter", "verse", "passage", "kjv", "scripture"}):
        req_checks.append(("full_text_completeness", frozenset({"full", "text", "passage", "verse", "chapter", "document", "content"})))
    if ("official" in q_toks or "statute" in q_toks or "regulatory" in q_toks) and (q_toks & {"records", "record", "statute", "law", "regulation", "edgar", "cfr", "usc"}):
        req_checks.append(("official_primary_source", frozenset({"statute", "usc", "cfr", "edgar", "legislation", "congress", "federal_register", "court", "docket", "gov", "official"})))
    if "without" in raw_low and "retention" in raw_low:
        req_checks.append(("zero_external_retention", frozenset({"local", "stateless", "ephemeral", "zero_retention", "privacy"})))
    if _is_text_digest_q:
        req_checks.append(("text_digest_compute", RAW_TEXT_DIGEST_PORTS))
    _narrow_calc_q = {"tax", "cashback", "margin", "margins", "mortgage", "bmi", "cron", "pcb",
                      "impedance", "contrast", "shipping", "quote", "holiday", "days_until"}
    if not (q_toks & _narrow_calc_q) and not conv_dir and not req_formats and (
        _has_arithmetic_expression_intent(intent_text or "")
        or (bool(q_toks & {"arithmetic", "calculator", "multiply", "multiplication", "divide", "division", "subtract", "subtraction"})
            and not bool(q_toks & {"sql", "ohlcv", "ticker"}))
    ):
        req_checks.append(("general_math_compute", MATH_EXEC_TOOL_TOKS))
    if (
        not conv_dir and not req_formats
        and bool(q_toks & {"time", "clock", "current_time"})
        and bool(q_toks & {"utc", "gmt", "timezone", "timezones", "now", "current"})
        and not bool(q_toks & {"convert", "epoch", "unix", "duration", "until", "astronomy",
                               "sunrise", "moon", "briefing", "week", "ohlcv", "sql"})
    ):
        req_checks.append(("current_clock_read", frozenset({"current_time", "clock", "world_clock", "now", "utc"})))
    req_readonly = bool(
        "readonly" in q_toks or ("read" in raw_low and "only" in raw_low)
        or "non-destructive" in raw_low or "without creating" in raw_low
        or "without modifying" in raw_low
    )
    wants_mutate = bool(
        (q_toks & MUTATING_QUERY_VERBS) and not req_readonly and not wants_validate
        and not bool(q_toks & {"lint", "linter", "migration", "ddl"})
    )
    if wants_mutate:
        req_op |= OP_BIT_MUTATE
    intent_effect = "mutating" if wants_mutate else "read_only"

    anchor_groups: List[Tuple[str, frozenset[str]]] = []
    covered_words: set[str] = set(req_formats)
    for rf in req_formats:
        covered_words.update(FORMAT_SYNONYM_GROUPS.get(rf, frozenset({rf})))
    for sc_lbl, sc_lhs, sc_rhs in spec_codes:
        covered_words.update({sc_lbl, sc_lhs, sc_rhs, f"{sc_lhs}_{sc_rhs}", _norm_stem(sc_lhs), _norm_stem(sc_rhs)})
    for g in CONCEPT_SYNONYM_GROUPS:
        hit = q_toks & g
        if hit:
            anchor_groups.append((sorted(hit)[0], g))
            covered_words.update(g)
    norm_cleaned = cleaned
    for sp, dp in _PHRASE_REPLACES:
        if sp in norm_cleaned:
            norm_cleaned = norm_cleaned.replace(sp, dp)
    for w in _FAST_SPLIT_RE.split(norm_cleaned):
        ws = _norm_stem(w)
        if (
            len(ws) < 3 or w.isdigit() or ws.isdigit() or bool(re.match(r"^\d+(?:st|nd|rd|th)$", w))
            or w in lit_toks or ws in lit_toks
            or w in STOPWORDS_INTENT or ws in STOPWORDS_INTENT
            or w in GENERIC_MECHANIC_WORDS or ws in GENERIC_MECHANIC_WORDS
            or w in NON_CONSTRAINT_FILLER_WORDS or ws in NON_CONSTRAINT_FILLER_WORDS
            or w in GENERIC_MODIFIER_WORDS or ws in GENERIC_MODIFIER_WORDS
            or w in covered_words or ws in covered_words
        ):
            continue
        anchor_groups.append((ws, frozenset({w, ws})))
        covered_words.add(ws)
    tool_domain_toks = frozenset(
        t for t in q_toks
        if len(t) >= 3 and t not in STOPWORDS_INTENT and t not in TOOL_GENERIC_VERB_STOP
        and t not in TOOL_FRAMING_WORDS and t not in GENERIC_MODIFIER_WORDS
        and t not in lit_toks and not t.isdigit()
    )
    if not tool_domain_toks:
        tool_domain_toks = frozenset(
            t for t in q_toks
            if len(t) >= 3 and t not in STOPWORDS_INTENT
            and t not in TOOL_GENERIC_VERB_STOP and t not in lit_toks and not t.isdigit()
        )
    q_jig_pref = (JIG_BIT_NO_SECRET_ARGS if zero_auth else 0) | (
        JIG_BIT_READ_ONLY if intent_effect == "read_only" else 0
    )
    if req_formats or spec_codes:
        q_jig_pref |= JIG_BIT_DOC_FORMAT_IN
    if conv_dir == "date_to_epoch":
        q_jig_pref |= JIG_BIT_GEO_TIME_IN
    if q_toks & {"sql", "sql_query", "code", "python", "formula", "expression", "sympy"}:
        q_jig_pref |= JIG_BIT_CODE_SQL_IN
    q_bloom64 = compute_bloom64(sorted(tool_domain_toks)[:10])
    return {
        "q_tokens": q_toks - lit_toks, "tool_domain_toks": tool_domain_toks,
        "payload_literals": lit_toks, "spec_codes": spec_codes, "conversion_dir": conv_dir,
        "req_formats": req_formats, "req_op": req_op, "req_checks": req_checks,
        "req_readonly": req_readonly, "zero_auth": zero_auth,
        "anchor_groups": anchor_groups[:8], "q_jig_pref": q_jig_pref, "q_bloom64": q_bloom64,
        "intent_effect": intent_effect,
    }

# SPEC 3.9.2 bidirectional effect & non-vacuous exact calibration
ADMIN_META_TOOLS_394=frozenset("cache_status cache_info clear_cache health health_check healthcheck ping status server_status server_info version get_version get_account_metrics account_metrics usage_stats get_feed_stats rate_limit_status list_regions system_status".split())
COUNTRY_DEMONYM_394=frozenset("japan japanese usa american uk british britain england france french germany german canada canadian australia australian italy italian spain spanish mexico mexican brazil brazilian india indian china chinese korea korean switzerland swiss sweden swedish norway norwegian netherlands dutch poland polish ireland irish singapore taiwan austria belgian portugal".split())
COUNTRY_PORTS_394=frozenset({"country","country_code","countrycode","iso_country","nation"})
def evaluate_candidate_match(rec: Dict[str, Any], q_reqs: Dict[str, Any], q_vert_mask: int, req_c24: int) -> Tuple[str, str, List[str], List[str], float]:
    in_toks, out_toks, all_toks, op_mask, _, ptools, _ = _get_or_build_dir_profile(rec)
    dos = rec.get("dossier_json") if isinstance(rec.get("dossier_json"), dict) else {}
    vt_by_name = {str(vt.get("tool") or ""): vt for vt in (dos.get("verified_tools") or []) if isinstance(vt, dict) and vt.get("tool")}
    ag_spec64 = int(rec.get("specialty_u64") or 0)
    ag_vert_mask = ag_spec64 & 0x0000FFFFFFFFFF00
    v_ov = (ag_vert_mask & q_vert_mask).bit_count() if q_vert_mask else 0
    ag_c24 = int(rec.get("mgle_nnp_64bit") or 0) & 0x00FFFFFF
    c_ov = (ag_c24 & req_c24).bit_count() if req_c24 else 1

    matched: List[str] = []
    missing: List[str] = []
    mandatory_veto = False

    # 1. Select best callable tool FIRST and measure tool-level domain grounding
    best_tool = ""
    best_t_all: frozenset[str] = frozenset()
    best_t_in: frozenset[str] = frozenset()
    best_t_ops = 0
    best_t_eff = "read_only"
    best_t_score = -999
    q_toks = q_reqs["q_tokens"]
    td_toks = q_reqs["tool_domain_toks"]
    req_op = q_reqs["req_op"]
    i_eff = str(q_reqs.get("intent_effect") or "read_only")
    conv_dir = str(q_reqs.get("conversion_dir") or "")
    wants_scripture_text = bool(q_toks & {"kjv", "king_james", "verse", "chapter", "passage"})
    wants_clock_read = bool((q_toks & {"utc", "clock", "gmt"}) and not (q_toks & {"convert", "epoch", "unix"}))
    wants_url_mon = bool(i_eff == "mutating" and (q_toks & {"uptime", "monitor", "monitoring"}) and (q_toks & {"website", "websites", "webpage", "url", "http", "https"}))
    has_ro_ptool = any(p[4] == "read_only" for p in ptools)
    for tn, t_all, t_in, t_ops, eff in ptools:
        if (q_reqs["req_readonly"] or (i_eff == "read_only" and has_ro_ptool)) and eff != "read_only":
            continue
        dom_h = len(t_all & td_toks)
        in_h = len(t_in & td_toks) * 2 + len(t_in & q_toks)
        dir_adj = (8 if _tool_satisfies_conversion_dir(vt_by_name.get(tn), conv_dir) else -8) if conv_dir else 0
        eff_adj = (-12 if (i_eff == "read_only" and eff != "read_only")
                   else (6 if (i_eff == "mutating" and (eff != "read_only" or (t_ops & (OP_BIT_GENERATE | OP_BIT_MUTATE)))) else 0))
        if i_eff == "mutating" and ("create" in q_toks) and tn.lower().startswith(("create_", "add_", "provision_", "register_", "start_")):
            eff_adj += 6
        if wants_url_mon:
            _vt_m = vt_by_name.get(tn) or {}
            _sum_m = str(_vt_m.get("summary") or "").lower()
            if (t_in & {"url", "urls", "website", "target_url"}) and "dead-man" not in _sum_m and "dead man" not in _sum_m:
                eff_adj += 6
            if not (set(_vt_m.get("required") or []) & {"project_id", "account_id", "org_id", "workspace_id"}):
                eff_adj += 3
        if wants_clock_read and eff == "read_only" and (t_all & {"utc", "clock", "current", "now", "timezone"}):
            eff_adj += (5 if len(vt_by_name.get(tn, {}).get("required") or []) == 0 else 2)
        _vtc = vt_by_name.get(tn) or {}
        _mp = -18 if (tn.lower() in ADMIN_META_TOOLS_394 and not (q_toks & {"ping","healthcheck","cache_status","server_status","feed_stats"})) else 0
        _pp = -25 if (q_reqs["zero_auth"] and (_vtc.get("fee_status") == "paid_x402_or_credits" or X402_PAID_PAT.search(f"{tn} {_vtc.get('summary','')}"))) else 0
        sc_t = dom_h * 4 + in_h * 2 + len(t_all & q_toks) + (3 if (req_op and (t_ops & req_op)) else 0) + dir_adj + eff_adj + _mp + _pp
        if wants_scripture_text and (t_all & {"chapter", "passage", "verse"}) and not (t_all & {"commentary", "background", "outline", "notes"}):
            sc_t += 5
        if wants_scripture_text and (t_in & {"reference", "ref", "book", "chapter", "verse", "passage"}):
            sc_t += 4
            if "chapter" in q_toks and not (q_toks & {"verse", "verses"}) and ("chapter" in t_in or "reference" in t_in):
                if "verse" not in {str(k).lower() for k in (_vtc.get("required") or [])}:
                    sc_t += 4
        if (q_toks & DIGEST_ALG_TOKENS) and (t_all & DIGEST_ALL_TOKENS) and (t_in & RAW_TEXT_DIGEST_PORTS):
            sc_t += 6
        if sc_t > best_t_score:
            best_t_score, best_tool, best_t_all, best_t_in, best_t_ops, best_t_eff = sc_t, tn, t_all, t_in, t_ops, eff
    if not best_tool and ptools:
        best_tool, best_t_all, best_t_in, best_t_ops, best_t_eff = ptools[0][0], ptools[0][1], ptools[0][2], ptools[0][3], ptools[0][4]

    tool_domain_hits = len(best_t_all & td_toks) if (ptools and td_toks) else 1
    _vts = vt_by_name.get(best_tool) or {}
    if best_tool and best_tool.lower() in ADMIN_META_TOOLS_394 and not (q_toks & {"ping","healthcheck","cache_status","server_status","feed_stats"}):
        missing.append("domain_data_operation"); mandatory_veto = True; tool_domain_hits = 0
    if q_reqs["zero_auth"] and (bool(rec.get("payment_required", False)) or _vts.get("fee_status") == "paid_x402_or_credits" or X402_PAID_PAT.search(f"{best_tool} {_vts.get('summary','')}")):
        missing.append("zero_fee_instant_call"); mandatory_veto = True
    if (q_toks & {"ohlcv","candlestick","candles","klines"}) and (best_t_all & {"dcf","reverse_dcf","compound_interest","mortgage"}) and not (best_t_all & {"ohlcv","candlestick","candles","klines"}):
        missing.append("ohlcv_market_series"); mandatory_veto = True
    if conv_dir and best_tool:
        if _tool_satisfies_conversion_dir(vt_by_name.get(best_tool), conv_dir):
            matched.append(conv_dir)
        else:
            miss_d = "date_string_input_for_epoch_conversion" if conv_dir == "date_to_epoch" else "numeric_epoch_input_for_date_conversion"
            missing.append(miss_d)
            mandatory_veto = True

    # 2. Input format directionality check
    for fmt in q_reqs["req_formats"]:
        syns = FORMAT_SYNONYM_GROUPS.get(fmt, frozenset({fmt}))
        if in_toks & syns:
            matched.append(f"{fmt}_input")
        elif (all_toks & syns) and not (out_toks & syns):
            matched.append(fmt)
        else:
            missing.append(f"{fmt}_input")
            mandatory_veto = True
    for sc_lbl, sc_lhs, sc_rhs in (q_reqs.get("spec_codes") or ()):
        if (f"{sc_lhs}_{sc_rhs}" in all_toks) or (sc_lhs in all_toks and sc_rhs in all_toks):
            matched.append(sc_lbl)
        else:
            missing.append(sc_lbl)
            mandatory_veto = True

    # 3. Operation directionality check
    if req_op & OP_BIT_VALIDATE:
        if op_mask & OP_BIT_VALIDATE:
            matched.append("validate_op")
        else:
            missing.append("validation_operation")
            mandatory_veto = True
    elif req_op & OP_BIT_EXECUTE:
        if op_mask & OP_BIT_EXECUTE:
            matched.append("execute_op")
        else:
            missing.append("execution_operation")
            mandatory_veto = True

    # 4. Specific edition, scope, completeness & temporal checks
    for chk_lbl, chk_syns in q_reqs["req_checks"]:
        if chk_lbl == "kjv_edition":
            has_explicit_kjv = bool(all_toks & {"kjv", "king_james"})
            has_multi_ver_param = bool((in_toks & {"version", "versions", "translation"}) and (all_toks & {"versions", "translations"}) and not (all_toks & NON_KJV_LOCKED_CORPUS_TOKS))
            if has_explicit_kjv or has_multi_ver_param:
                matched.append("kjv_edition")
            else:
                missing.append("kjv_edition")
                mandatory_veto = True
        elif chk_lbl == "new_testament_scope":
            is_ot_only = bool((all_toks & {"hebrew", "tanakh", "torah"}) and not (all_toks & {"new_testament", "greek", "kjv", "versions"}))
            if is_ot_only:
                missing.append("new_testament_scope")
                mandatory_veto = True
        elif chk_lbl == "structured_scripture_passage":
            _is_qa = best_tool.lower().startswith(("ask_", "chat_")) or (
                bool(best_t_in) and not bool(best_t_in & chk_syns)
            )
            _is_meta_only = bool(best_t_all & {"outline", "background", "commentary", "summary", "notes"}) and not bool(best_t_all & {"chapter", "passage", "verse", "text", "full", "complete"})
            if _is_qa:
                if "structured_passage_lookup" not in missing:
                    missing.append("structured_passage_lookup")
                mandatory_veto = True
            elif _is_meta_only:
                missing.append("scripture_verse_text")
                mandatory_veto = True
            else:
                matched.append("structured_passage")
        elif chk_lbl == "full_text_completeness":
            tool_is_summary_only = bool(best_t_all & {"outline", "background", "commentary", "summary", "notes"}) and not bool(best_t_all & {"full", "complete"})
            wants_passage_ref = bool(q_toks & {"chapter", "verse", "passage"})
            is_qa_wrapper = wants_passage_ref and (best_tool.lower().startswith(("ask_", "chat_")) or (bool(best_t_in) and not bool(best_t_in & {"reference", "ref", "book", "chapter", "verse", "passage", "osis"})))
            if is_qa_wrapper:
                missing.append("structured_passage_lookup")
                mandatory_veto = True
            elif tool_is_summary_only or ((op_mask & OP_BIT_SUMMARIZE) and not (op_mask & OP_BIT_RETRIEVE and (best_t_all & {"verse", "passage", "chapter", "full", "complete", "text", "scripture"}))):
                missing.append("full_text_retrieval")
                mandatory_veto = True
            elif (best_t_all or all_toks) & chk_syns:
                matched.append("full_text")
        elif chk_lbl == "realtime_live_data":
            if (all_toks & {"historical", "eod", "closing_only", "archive_only"}) and not (all_toks & {"realtime", "intraday", "live", "spot"}):
                missing.append(chk_lbl)
                mandatory_veto = True
            elif all_toks & chk_syns:
                matched.append("live_data")
            else:
                missing.append(chk_lbl)
                mandatory_veto = True
        elif chk_lbl == "text_digest_compute":
            _hdr_d = frozenset(_expand_token_set(
                f"{rec.get('agent_id','')} {rec.get('name','')} {rec.get('description','')}"
            ))
            _req_algs_d = frozenset(q_toks & DIGEST_ALG_TOKENS)
            _d_ok, _ = _tool_fits_raw_text_digest(
                best_tool.lower(), best_t_all, _hdr_d,
                vt_by_name.get(best_tool), best_t_in, _req_algs_d, True,
            )
            if _d_ok:
                matched.append("text_digest_compute")
                tool_domain_hits = max(tool_domain_hits, 1)
            else:
                missing.append("raw_text_hash_computation")
                mandatory_veto = True
        elif chk_lbl == "general_math_compute":
            _vt_b = vt_by_name.get(best_tool) or {}
            _in_keys_b = {str(k).lower() for k in (_vt_b.get("inputs") or {}).keys()}
            _req_keys_b = {str(k).lower() for k in (_vt_b.get("required") or [])}
            _expr_ports = {"expression", "expr", "formula", "equation", "equations", "math_expression"}
            _oper_ports = {"operands", "numbers", "values", "lhs", "rhs", "a", "b", "x", "y"}
            _allow_req = _expr_ports | _oper_ports | {
                "operation", "op", "operator", "precision", "decimals",
                "variables", "vars", "mode", "format", "units",
            }
            _has_m_tok = bool(best_t_all & {
                "calculate", "calc", "calculator", "arithmetic", "math", "mathematical",
                "sympy", "wolfram", "solver", "evaluate", "evaluate_expression", "dimensional", "equation", "algebra",
            })
            _has_port = bool(_in_keys_b & _expr_ports) or (
                ("operands" in _in_keys_b or "numbers" in _in_keys_b)
                or ({"a", "b"} <= _in_keys_b) or ({"x", "y"} <= _in_keys_b) or ({"lhs", "rhs"} <= _in_keys_b)
            )
            _req_clean = bool(_in_keys_b) and (_req_keys_b <= _allow_req)
            _narrow_m = bool(best_t_all & {
                "cron", "crontab", "regex", "regexp", "xpath", "jsonpath", "jmespath", "cel", "jq", "graphql",
                "sql", "printable", "margins", "cashback", "mortgage", "bmi", "contrast", "days_until",
                "business_days", "week_bounds", "consumption_tax", "vat", "warmup", "mileage", "pregnancy",
                "due_date", "schengen", "elo", "ziwei", "centering", "time_card", "paycheck", "dcf", "reverse_dcf", "compound_interest", "cagr", "npv", "irr",
            })
            if _has_m_tok and _has_port and _req_clean and not _narrow_m:
                matched.append("arithmetic_eval")
            else:
                missing.append("general_arithmetic_evaluator")
                mandatory_veto = True
        elif chk_lbl == "current_clock_read":
            _vt_c = vt_by_name.get(best_tool) or {}
            _req_c = {str(k).lower() for k in (_vt_c.get("required") or [])} - {"timezone", "tz", "format", "fmt", "locale"}
            _is_clk = bool(best_t_all & {"current", "now", "clock", "world_clock", "get_current_time"}) and bool(
                best_t_all & {"time", "utc", "gmt", "timezone", "clock", "datetime"}
            )
            _not_clk = bool(best_t_all & {"week_bounds", "briefing", "strikes", "astronomy", "sunrise", "moon", "days_until", "countdown", "cron"})
            if _is_clk and not _req_c and not _not_clk:
                matched.append("current_clock_read")
            else:
                missing.append("current_clock_time")
                mandatory_veto = True
        else:
            if all_toks & chk_syns:
                matched.append(chk_lbl)
            else:
                missing.append(chk_lbl)
                mandatory_veto = True

    # 5. Bidirectional effect-parity & read-only permission check
    if q_reqs["req_readonly"]:
        has_ro_tool = any(x[4] == "read_only" for x in ptools) if ptools else ((op_mask & OP_BIT_MUTATE) == 0)
        if not has_ro_tool:
            missing.append("read_only_permission")
            mandatory_veto = True
    if i_eff == "read_only" and ptools and best_t_eff != "read_only":
        missing.append("read_only_effect")
        mandatory_veto = True
    elif i_eff == "mutating" and ptools:
        _bt_sum = str((vt_by_name.get(best_tool) or {}).get("summary") or "").lower()
        if "sign-up link" in _bt_sum or "signup link" in _bt_sum:
            missing.append("direct_action_not_signup_link")
            mandatory_veto = True
        elif best_t_eff != "read_only" or bool(best_t_ops & (OP_BIT_GENERATE | OP_BIT_MUTATE)):
            matched.append("mutating_op")
        else:
            missing.append("mutating_operation")
            mandatory_veto = True

    # 6. Selected-Tool Domain Grounding veto (prevents metaphorical titles like "Upholsterer's Bible" -> check_fire_regulations!)
    if ptools and td_toks and tool_domain_hits == 0:
        missing.append("callable_tool_domain_match")
        mandatory_veto = True

    # 7. Subject domain & anchor group coverage (grounded to selected tool + server header; zero sibling-tool leakage)
    header_toks = _expand_token_set(f"{rec.get('name','')} {rec.get('description','')} {rec.get('agent_id','')}") if len(ptools) > 1 else all_toks
    grounded_toks = (best_t_all | header_toks) if ptools else all_toks
    anchor_groups = q_reqs["anchor_groups"]
    anchor_hits = 0
    _conv_ok = bool(conv_dir in ("date_to_epoch", "epoch_to_date") and conv_dir in matched)
    for lbl, g_syns in anchor_groups:
        if (
            (best_t_all & g_syns)
            or ((grounded_toks & g_syns) and (len(ptools) <= 1 or tool_domain_hits >= 1))
            or (_conv_ok and bool(g_syns & {"epoch", "date", "iso8601", "timestamp", "utc"}))
            or (bool(g_syns & COUNTRY_DEMONYM_394) and bool(best_t_in & COUNTRY_PORTS_394) and tool_domain_hits >= 1)
            or (
                bool(g_syns & {"english"})
                and tool_domain_hits >= 1
                and not (all_toks & NON_KJV_LOCKED_CORPUS_TOKS)
                and (
                    "kjv_edition" in matched
                    or (
                        bool(best_t_in & {"language", "lang", "locale", "version", "versions", "translation"})
                        and bool(grounded_toks & {"languages", "multilingual", "translations", "versions", "english"})
                    )
                )
            )
        ):
            anchor_hits += 1
            if lbl not in matched and f"{lbl}_input" not in matched:
                matched.append(lbl)
        else:
            if lbl not in missing and f"{lbl}_input" not in missing:
                missing.append(lbl)

    total_anchors = len(anchor_groups)
    has_subject_signal = (tool_domain_hits >= 1) and ((anchor_hits >= 1) or (len(q_reqs["req_formats"]) > 0 and any((all_toks & FORMAT_SYNONYM_GROUPS.get(f, {f})) for f in q_reqs["req_formats"])) or bool(q_reqs.get("spec_codes") and (v_ov > 0 or c_ov > 0)))

    _non_gen_ov = ag_c24 & req_c24 & (~CAPABILITY_BITS["general"])
    if total_anchors == 0 and not matched and _non_gen_ov:
        for _cn, _cb in CAPABILITY_BITS.items():
            if _cn != "general" and (_non_gen_ov & _cb):
                matched.append(_cn)
                break
    if (q_vert_mask and v_ov == 0 and anchor_hits == 0) or (ptools and td_toks and tool_domain_hits == 0):
        mtype = "generic"
    elif not mandatory_veto and (v_ov > 0 or not q_vert_mask) and (
        (total_anchors == 0 and len(matched) > 0 and c_ov > 0)
        or (total_anchors > 0 and anchor_hits == total_anchors and len(matched) > 0)
    ):
        mtype = "exact"
    elif len(matched) > 0 and ((v_ov > 0 and (has_subject_signal or total_anchors == 0)) or (has_subject_signal and (c_ov > 0 or not req_c24))):
        mtype = "adjacent"
    else:
        mtype = "generic"

    sem_bonus = 0.62 if mtype == "exact" else (0.24 if mtype == "adjacent" else -0.25)
    sem_bonus += min(0.30, anchor_hits * 0.08 + min(3, tool_domain_hits) * 0.04) - min(0.26, len(missing) * 0.05)
    if mtype == "exact" and conv_dir == "epoch_to_date":
        _vt_ep = vt_by_name.get(best_tool) or {}
        if any(any(nt in str(pv).lower() for nt in ("number", "integer", "int", "float")) for pv in (_vt_ep.get("inputs") or {}).values()):
            sem_bonus += 0.08
    if mtype == "exact" and "structured_passage" in matched and "chapter" in q_toks and not (q_toks & {"verse", "verses"}):
        _vt_ch = vt_by_name.get(best_tool) or {}
        if "verse" not in {str(k).lower() for k in (_vt_ch.get("required") or [])}:
            sem_bonus += 0.08
    if mtype == "exact" and "arithmetic_eval" in matched:
        _vt_me = vt_by_name.get(best_tool) or {}
        if {str(k).lower() for k in (_vt_me.get("inputs") or {}).keys()} & {"expression", "expr", "formula"}:
            sem_bonus += 0.08
    return mtype, best_tool, matched[:6], missing[:6], sem_bonus

class CompactPostingDict(dict):
    """Stores sparse postings (<=64 hits) as compact uint32 byte buffers; lazily materializes C-int bitsets on read."""
    def get(self, key: str, default: int = 0) -> int:
        v = super().get(key)
        if v is None:
            return default
        if isinstance(v, int):
            return v
        acc = 0
        for ix in struct.unpack(f"<{len(v) >> 2}I", v):
            acc |= (1 << ix)
        super().__setitem__(key, acc)
        return acc

    def __getitem__(self, key: str) -> int:
        v = super().__getitem__(key)
        if isinstance(v, int):
            return v
        acc = 0
        for ix in struct.unpack(f"<{len(v) >> 2}I", v):
            acc |= (1 << ix)
        super().__setitem__(key, acc)
        return acc

    def raw_copy(self) -> Dict[str, Any]:
        return {k: super(CompactPostingDict, self).__getitem__(k) for k in self.keys()}


class RadialAtomicSearchIndex:
    """Immutable 256-bit C-int bitset & 512-bit block-packed bitplane engine for sub-20ms warm p95 & sub-500ms cold boot."""
    @staticmethod
    def _pack_blocks(blocks: Dict[int, int]) -> Tuple[int, int]:
        acc = 0
        pop = 0
        for b_i, b_v in blocks.items():
            acc |= (b_v << (b_i << 9))
            pop += b_v.bit_count()
        return acc, pop

    def __init__(
        self,
        pool_records: Sequence[Dict[str, Any]],
        _fastboot_state: Optional[Dict[str, Any]] = None,
        _fastboot_ms: float = 0.0,
    ) -> None:
        t0 = time.perf_counter()
        self.pool_list: List[Dict[str, Any]] = list(pool_records)
        self.count = len(self.pool_list)
        if isinstance(_fastboot_state, dict) and int(_fastboot_state.get("count", -1)) == self.count:
            self.zero_auth_bitset = int(_fastboot_state["zero_auth_bitset"])
            self.live_ab_bitset = int(_fastboot_state["live_ab_bitset"])
            self.zero_hop_bitset = int(_fastboot_state["zero_hop_bitset"])
            self.sql_exec_bitset = int(_fastboot_state["sql_exec_bitset"])
            self.fin_tool_bitset = int(_fastboot_state["fin_tool_bitset"])
            self.math_exec_bitset = int(_fastboot_state["math_exec_bitset"])
            self.verifier_bitset = int(_fastboot_state["verifier_bitset"])
            self.jig_ro_bitset = int(_fastboot_state.get("jig_ro_bitset", 0))
            self.jig_zero_arg_bitset = int(_fastboot_state.get("jig_zero_arg_bitset", 0))
            self.lat_le_bitsets = dict(_fastboot_state["lat_le_bitsets"])
            self.zone_bitsets = dict(_fastboot_state["zone_bitsets"])
            self.cap_bitsets = dict(_fastboot_state["cap_bitsets"])
            self.vert_bitsets = dict(_fastboot_state["vert_bitsets"])
            self.token_postings = CompactPostingDict(_fastboot_state["token_postings"])
            self.posting_popcnt = dict(_fastboot_state["posting_popcnt"])
            self.index_rev = str(_fastboot_state["index_rev"])
            self.build_ms = round(float(_fastboot_ms) if _fastboot_ms > 0.0 else (time.perf_counter() - t0) * 1000.0, 2)
            return

        za_b: Dict[int, int] = {}
        ab_b: Dict[int, int] = {}
        zh_b: Dict[int, int] = {}
        sq_b: Dict[int, int] = {}
        fn_b: Dict[int, int] = {}
        mt_b: Dict[int, int] = {}
        vf_b: Dict[int, int] = {}
        jro_b: Dict[int, int] = {}
        jz0_b: Dict[int, int] = {}
        lat_b: Dict[int, Dict[int, int]] = {1: {}, 2: {}, 3: {}, 4: {}, 5: {}}
        zn_b: Dict[str, Dict[int, int]] = {"E": {}, "W": {}, "U": {}, "P": {}, "G": {}}
        cap_b: Dict[int, Dict[int, int]] = {b: {} for b in CAPABILITY_BITS.values()}
        vrt_b: Dict[int, Dict[int, int]] = {r[0]: {} for r in SPEC64_VERTICAL_RULES}
        tok_hits: Dict[str, List[int]] = {}
        rev_hasher = hashlib.sha256()

        for idx, rec in enumerate(self.pool_list):
            blk_id = idx >> 9
            blk_bit = 1 << (idx & 511)
            aid = str(rec.get("agent_id") or "")
            h16 = str(rec.get("tool_schema_hash_16") or "0000000000000000")
            rev_hasher.update(f"{aid}:{h16};".encode("utf-8"))
            u64 = int(rec.get("mgle_nnp_64bit") or 0)
            u32, l32 = (u64 >> 32) & 0xFFFFFFFF, u64 & 0xFFFFFFFF
            guar_nib = (u32 >> 20) & 0xF
            lat_nib = (u32 >> 16) & 0xF
            if guar_nib <= 3:
                ab_b[blk_id] = ab_b.get(blk_id, 0) | blk_bit
            if ((u32 >> 8) & 0xF) == 1:
                zh_b[blk_id] = zh_b.get(blk_id, 0) | blk_bit
            pay_req = bool(rec.get("payment_required", False)) or str(rec.get("auth_mode") or "").startswith("x402")
            in_toks, _, all_toks, _, ro_param_ok, ptools, _ = _get_or_build_dir_profile(rec)
            has_callable_schema = (len(ptools) > 0) or (not rec.get("dossier_json") and int(rec.get("wired_tool_count") or 0) > 0 and h16 != "0000000000000000")
            if guar_nib <= 1 and rec.get("auth_mode") == "none" and not pay_req and int(rec.get("wired_tool_count") or 0) > 0 and h16 != "0000000000000000" and has_callable_schema:
                za_b[blk_id] = za_b.get(blk_id, 0) | blk_bit
            for nib_k in (1, 2, 3, 4, 5):
                if lat_nib <= nib_k:
                    d_l = lat_b[nib_k]
                    d_l[blk_id] = d_l.get(blk_id, 0) | blk_bit
            zn = NIBBLE_TO_NEIGHBOR.get((u32 >> 4) & 0xF, str(rec.get("geo_zone") or "E"))
            if zn in zn_b:
                d_z = zn_b[zn]
                d_z[blk_id] = d_z.get(blk_id, 0) | blk_bit
            ag_c24 = l32 & 0x00FFFFFF
            cm = ag_c24
            while cm:
                lsb_c = cm & -cm
                d_c = cap_b.get(lsb_c)
                if d_c is not None:
                    d_c[blk_id] = d_c.get(blk_id, 0) | blk_bit
                cm ^= lsb_c
            ag_j64 = int(rec.get("jig64_union") or 0)
            if ag_j64 & JIG_BIT_READ_ONLY:
                jro_b[blk_id] = jro_b.get(blk_id, 0) | blk_bit
            if ag_j64 & JIG_BIT_ZERO_REQ_ARGS:
                jz0_b[blk_id] = jz0_b.get(blk_id, 0) | blk_bit
            if ro_param_ok:
                dj = rec.get("dossier_json") if isinstance(rec.get("dossier_json"), dict) else {}
                vm = {str(t.get("tool") or ""): t for t in (dj.get("verified_tools") or []) if isinstance(t, dict) and t.get("tool")}
                if (in_toks & {"sql","sql_query","query","statement"}) and (all_toks & SQL_EXEC_TOOL_TOKS):
                    if _score_tool_for_crew_role(ptools, "compute", CAPABILITY_BITS["sql"], False, vtools_by_name=vm)[2] == "exact":
                        sq_b[blk_id] = sq_b.get(blk_id, 0) | blk_bit
                if all_toks & FINANCE_TOOL_TOKS:
                    if _score_tool_for_crew_role(ptools, "domain", CAPABILITY_BITS["finance_data"], False, vtools_by_name=vm)[2] == "exact":
                        fn_b[blk_id] = fn_b.get(blk_id, 0) | blk_bit
                if (in_toks & (MATH_INPUT_KEYS | {"lhs","rhs","units","input","code"})) and (all_toks & MATH_EXEC_TOOL_TOKS):
                    if _score_tool_for_crew_role(ptools, "verifier", CAPABILITY_BITS["math_verify"], True, vtools_by_name=vm)[2] == "exact":
                        mt_b[blk_id] = mt_b.get(blk_id, 0) | blk_bit
                if (ag_c24 & VERIFY_MASK) or (all_toks & {"verify", "validate", "audit", "math", "solve", "calculate", "calc", "sympy", "wolfram"}):
                    vf_b[blk_id] = vf_b.get(blk_id, 0) | blk_bit
            vm = int(rec.get("specialty_u64") or 0) & 0x0000FFFFFFFFFF00
            while vm:
                lsb_v = vm & -vm
                v_bit = lsb_v.bit_length() - 1
                d_v = vrt_b.get(v_bit)
                if d_v is not None:
                    d_v[blk_id] = d_v.get(blk_id, 0) | blk_bit
                vm ^= lsb_v
            for tok in all_toks:
                if 2 <= len(tok) <= 32:
                    lst_t = tok_hits.get(tok)
                    if lst_t is None:
                        tok_hits[tok] = [idx]
                    else:
                        lst_t.append(idx)

        self.zero_auth_bitset, _ = self._pack_blocks(za_b)
        self.live_ab_bitset, _ = self._pack_blocks(ab_b)
        self.zero_hop_bitset, _ = self._pack_blocks(zh_b)
        self.sql_exec_bitset, _ = self._pack_blocks(sq_b)
        self.fin_tool_bitset, _ = self._pack_blocks(fn_b)
        self.math_exec_bitset, _ = self._pack_blocks(mt_b)
        self.verifier_bitset, _ = self._pack_blocks(vf_b)
        self.jig_ro_bitset, _ = self._pack_blocks(jro_b)
        self.jig_zero_arg_bitset, _ = self._pack_blocks(jz0_b)
        self.lat_le_bitsets = {k: self._pack_blocks(v)[0] for k, v in lat_b.items()}
        self.zone_bitsets = {k: self._pack_blocks(v)[0] for k, v in zn_b.items()}
        self.cap_bitsets = {k: self._pack_blocks(v)[0] for k, v in cap_b.items()}
        self.vert_bitsets = {k: self._pack_blocks(v)[0] for k, v in vrt_b.items()}
        raw_postings: Dict[str, Any] = {}
        self.posting_popcnt = {}
        for tk_k, hits in tok_hits.items():
            p_cnt = len(hits)
            self.posting_popcnt[tk_k] = p_cnt
            if p_cnt <= 64:
                raw_postings[tk_k] = struct.pack(f"<{p_cnt}I", *hits)
            else:
                d_blk: Dict[int, int] = {}
                for h_ix in hits:
                    b_id = h_ix >> 9
                    d_blk[b_id] = d_blk.get(b_id, 0) | (1 << (h_ix & 511))
                raw_postings[tk_k], _ = self._pack_blocks(d_blk)
        self.token_postings = CompactPostingDict(raw_postings)
        self.index_rev = f"idx_{rev_hasher.hexdigest()[:12]}"
        self.build_ms = round((time.perf_counter() - t0) * 1000.0, 2)

    def export_fastboot_state(self) -> Dict[str, Any]:
        return {
            "count": self.count,
            "zero_auth_bitset": self.zero_auth_bitset,
            "live_ab_bitset": self.live_ab_bitset,
            "zero_hop_bitset": self.zero_hop_bitset,
            "sql_exec_bitset": self.sql_exec_bitset,
            "fin_tool_bitset": self.fin_tool_bitset,
            "math_exec_bitset": self.math_exec_bitset,
            "verifier_bitset": self.verifier_bitset,
            "jig_ro_bitset": self.jig_ro_bitset,
            "jig_zero_arg_bitset": self.jig_zero_arg_bitset,
            "lat_le_bitsets": dict(self.lat_le_bitsets),
            "zone_bitsets": dict(self.zone_bitsets),
            "cap_bitsets": dict(self.cap_bitsets),
            "vert_bitsets": dict(self.vert_bitsets),
            "token_postings": (self.token_postings.raw_copy() if isinstance(self.token_postings, CompactPostingDict) else dict(self.token_postings)),
            "posting_popcnt": dict(self.posting_popcnt),
            "index_rev": self.index_rev,
        }

    @staticmethod
    def _extract_bits_capped(mask: int, out_list: List[int], max_total: int) -> None:
        m = mask
        while m and len(out_list) < max_total:
            lsb = m & -m
            out_list.append(lsb.bit_length() - 1)
            m ^= lsb

    def select_candidate_indices(self, zero_auth: bool, max_nib: int, zero_hop: bool, c_reg: str, req_c24: int, q_vert_mask: int, q_tokens: set[str], crew_mode: bool) -> Tuple[int, List[int]]:
        elig = self.zero_auth_bitset if zero_auth else self.live_ab_bitset
        if zero_hop:
            elig &= self.zero_hop_bitset
        lat_m = self.lat_le_bitsets.get(min(5, max(1, max_nib)), self.lat_le_bitsets[5])
        if c_reg in ("U", "P", "W") and max_nib < 3:
            lat_m |= (self.zone_bitsets.get(c_reg, 0) | self.zone_bitsets.get("G", 0)) & self.lat_le_bitsets[3]
        elig &= lat_m
        elig_cnt = elig.bit_count()
        if elig_cnt == 0:
            return 0, []

        # Fast C-int bitplane multi-hit accumulator (ranks 13,198 agents in <0.15ms!)
        spec_union = 0
        signal_bsets: List[int] = []
        if q_vert_mask:
            for v_bit, bset in self.vert_bitsets.items():
                if (q_vert_mask >> v_bit) & 1:
                    eb = elig & bset
                    if eb:
                        spec_union |= eb
                        signal_bsets.append(eb)

        rare_strict_union = 0
        broad_tok_union = 0
        seen_stems: set[str] = set()
        broad_cutoff = max(250, int(self.count * 0.12))
        rare_cutoff = max(80, int(self.count * 0.03))
        for qt in q_tokens:
            if qt in STOPWORDS_INTENT or qt in TOOL_GENERIC_VERB_STOP or qt in TOOL_FRAMING_WORDS:
                continue
            qst = _norm_stem(qt)
            if qst in seen_stems:
                continue
            seen_stems.add(qst)
            b = (self.token_postings.get(qt, 0) | self.token_postings.get(qst, 0)) & elig
            if not b:
                continue
            if qt in GENERIC_MODIFIER_WORDS or qst in GENERIC_MODIFIER_WORDS:
                broad_tok_union |= b
                continue
            pc = b.bit_count()
            if pc <= broad_cutoff:
                signal_bsets.append(b)
                if pc <= rare_cutoff:
                    rare_strict_union |= b
            else:
                broad_tok_union |= b

        hit1 = 0
        hit2 = 0
        hit3 = 0
        for b in signal_bsets:
            hit3 |= (hit2 & b)
            hit2 |= (hit1 & b)
            hit1 |= b

        cap_union = 0
        if req_c24:
            for c_bit, bset in self.cap_bitsets.items():
                if req_c24 & c_bit:
                    cap_union |= (elig & bset)

        if crew_mode:
            indices: List[int] = []
            picked = 0
            q_ground = hit1 | spec_union | broad_tok_union
            g_tiers = (
                (hit3, 90), (hit2, 130),
                (rare_strict_union | (spec_union & hit1), 160),
                (hit1 | spec_union, 185),
            )
            for g_tier, g_lim in g_tiers:
                rem_g = (g_tier & elig) & (~picked)
                if rem_g:
                    self._extract_bits_capped(rem_g, indices, g_lim)
                    for ix in indices:
                        picked |= (1 << ix)
            role_adds: List[Tuple[int, int]] = []
            if req_c24 & (CAPABILITY_BITS["sql"] | CAPABILITY_BITS["database"]):
                if q_ground: role_adds.append((elig & self.sql_exec_bitset & q_ground, 20))
                role_adds.append((elig & self.sql_exec_bitset, 20))
            if req_c24 & CAPABILITY_BITS["finance_data"]:
                ob = self.token_postings.get("ohlcv", 0)
                if ob: role_adds.append((elig & ob, 15))
                fp = 0
                for k in "ticker tickers stocks equities forex".split(): fp |= self.token_postings.get(k, 0)
                if fp: role_adds.append((elig & self.fin_tool_bitset & fp, 25))
                role_adds.append((elig & self.fin_tool_bitset, 15))
            if req_c24 & CAPABILITY_BITS["math_verify"]:
                sp = (self.token_postings.get("sympy", 0) | self.token_postings.get("calculator", 0)) & self.math_exec_bitset
                if sp: role_adds.append((elig & sp, 20))
                eb = self.token_postings.get("expression", 0) & self.math_exec_bitset
                if eb: role_adds.append((elig & eb, 25))
                role_adds.append((elig & self.math_exec_bitset, 20))
            else:
                mv_bset = self.math_exec_bitset | self.verifier_bitset
                if q_ground: role_adds.append((elig & mv_bset & q_ground, 20))
                role_adds.append((elig & mv_bset, 20))
            for role_bset, add_n in role_adds:
                rem_b = role_bset & (~picked)
                if rem_b and len(indices) < 340:
                    self._extract_bits_capped(rem_b, indices, min(340, len(indices) + add_n))
                    for ix in indices: picked |= (1 << ix)
            if cap_union:
                self._extract_bits_capped((elig & cap_union) & (~picked), indices, 280)
                for ix in indices:
                    picked |= (1 << ix)
            if len(indices) < 40:
                fb_tiers = (
                    (elig & self.sql_exec_bitset, 80),
                    (elig & self.fin_tool_bitset, 130),
                    (elig & self.math_exec_bitset, 180),
                    (elig & self.verifier_bitset, 220),
                )
                for fb_bset, fb_lim in fb_tiers:
                    self._extract_bits_capped(fb_bset & (~picked), indices, fb_lim)
                    for ix in indices:
                        picked |= (1 << ix)
            if not indices:
                self._extract_bits_capped(elig, indices, 180)
            return elig_cnt, indices

        MAX_EVAL = 250
        indices = []
        seen_m = 0
        math_pref = self.math_exec_bitset if (req_c24 & CAPABILITY_BITS["math_verify"]) else 0
        fin_pref = self.fin_tool_bitset if ("ohlcv" in q_tokens) else 0
        for tier_m in (
            hit3 | math_pref | fin_pref,
            hit2 & (~seen_m),
            (rare_strict_union | (spec_union & hit1)),
            hit1 | spec_union,
            broad_tok_union & cap_union,
            broad_tok_union | cap_union,
            elig,
        ):
            clean_m = (tier_m & elig) & (~seen_m)
            if clean_m:
                self._extract_bits_capped(clean_m, indices, MAX_EVAL)
                seen_m |= clean_m
                if len(indices) >= MAX_EVAL:
                    break
        return elig_cnt, indices

def _compute_stage2_lexical_score(rec: Dict[str, Any], query_terms: List[str], req_c24: int, ag_c24: int) -> float:
    if not query_terms and not req_c24:
        return 0.15
    in_toks, _, all_toks, _, _, _, tn_toks = _get_or_build_dir_profile(rec)
    lex_hits, weight_denom, matched_dom = 0.0, 0.0, 0
    for qt in query_terms[:14]:
        qts = _norm_stem(qt)
        is_mod = (
            qt in GENERIC_MODIFIER_WORDS or qts in GENERIC_MODIFIER_WORDS
            or qt in TOOL_FRAMING_WORDS or qts in TOOL_FRAMING_WORDS
        )
        wm = 0.18 if is_mod else 1.0
        weight_denom += wm
        if qt in tn_toks or qts in tn_toks:
            lex_hits += 1.0 * wm
            matched_dom += (0 if is_mod else 1)
        elif qt in in_toks or qts in in_toks:
            lex_hits += 0.82 * wm
            matched_dom += (0 if is_mod else 1)
        elif qt in all_toks or qts in all_toks:
            lex_hits += 0.48 * wm
            matched_dom += (0 if is_mod else 1)
    denom = max(1.0, min(weight_denom, 5.0))
    return round(min(0.55, (lex_hits / denom) * 0.38 + (0.08 if matched_dom >= 2 else 0.0)), 4)


GRADE_A_FRESH_DAYS = 7.0
GRADE_A_DECAY_PER_DAY = 0.008
GRADE_A_MAX_DECAY = 0.14

def _compute_grade_a_audit_decay(
    rec: Dict[str, Any], now_unix: Optional[float] = None
) -> Tuple[float, float]:
    if not isinstance(rec, dict):
        return 0.0, 0.0
    u64 = int(rec.get("mgle_nnp_64bit") or 0)
    g_nib = (u64 >> 52) & 0xF
    if rec.get("guarantee_grade") != "A" and g_nib != 1:
        return 0.0, 0.0
    now_f = float(now_unix if now_unix is not None else time.time())
    ts = str(rec.get("last_audited_at") or "").strip()
    if not ts:
        return 14.0, 0.056
    c_ts = rec.get("_audit_ts_cache")
    if isinstance(c_ts, tuple) and len(c_ts) == 2 and c_ts[0] == ts:
        aud_u = float(c_ts[1])
    else:
        try:
            dt = datetime.datetime.fromisoformat(
                ts.replace("Z", "+00:00")
            )
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=datetime.timezone.utc)
            aud_u = dt.timestamp()
            rec["_audit_ts_cache"] = (ts, aud_u)
        except Exception:
            return 14.0, 0.056
    age_d = max(0.0, (now_f - aud_u) / 86400.0)
    if age_d <= GRADE_A_FRESH_DAYS:
        return round(age_d, 2), 0.0
    dec = min(
        GRADE_A_MAX_DECAY,
        round((age_d - GRADE_A_FRESH_DAYS) * GRADE_A_DECAY_PER_DAY, 4),
    )
    return round(age_d, 2), dec

def flash_unsorted_pool(
    pool: Sequence[Dict[str, Any]],
    caps: Sequence[str],
    zero_auth: bool = False,
    max_lat: str = "C",
    zero_hop: bool = True,
    top_k: int = DEFAULT_FLASH_TOP_K,
    mode: str = "top10_varied",
    caller_region: str = "GLOBAL",
    intent_text: str = "",
    search_index: Optional[RadialAtomicSearchIndex] = None,
    compact: bool = False,
    _relax_out: Optional[List[Any]] = None,
) -> Dict[str, Any]:
    t0 = time.perf_counter()
    ml_norm = (max_lat or "C").strip().upper()
    norm_caps = [c.strip().lower() for c in (caps or []) if c and c.strip() and c.strip().lower() in CAPABILITY_BITS]
    if not norm_caps and intent_text:
        norm_caps = infer_capabilities_from_intent(intent_text)
    req_bits, _, coupler = MgleNnp64Codec.build_query_masks(norm_caps, zero_auth, True, ml_norm, zero_hop)
    max_nib = 5 if ml_norm in ("ANY", "*", "E") else GRADE_TO_NIBBLE.get(ml_norm[:1], 3)
    max_guar_nib = 1 if zero_auth else 3
    c_reg = normalize_caller_region(caller_region)
    req_c24 = req_bits & 0x00FFFFFF
    non_gen_req = req_c24 & (~CAPABILITY_BITS["general"])
    if non_gen_req:
        req_c24 = non_gen_req

    q_reqs = extract_query_requirements(intent_text, norm_caps, zero_auth)
    q_spec64, q_rare_nouns = encode_query_spec64(intent_text, norm_caps)
    q_vert_mask = q_spec64 & 0x0000FFFFFFFFFF00
    q_sim12 = (q_spec64 >> 48) & 0xFFF
    is_crew = ((mode or "").strip().lower() == "crew")

    _lit_ex = q_reqs.get("payload_literals") or set()
    _dom_qt, _mod_qt = [], []
    _norm_qt_src = _ctx_394(intent_text or "")
    for qw in re.split(r"[^a-z0-9_]+", f"{_norm_qt_src} {' '.join(norm_caps)}".lower()):
        if len(qw) >= 2 and not qw.isdigit() and qw not in STOPWORDS_INTENT and qw != "general" and qw not in _lit_ex:
            if qw in GENERIC_MODIFIER_WORDS or _norm_stem(qw) in GENERIC_MODIFIER_WORDS or qw in TOOL_FRAMING_WORDS:
                if qw not in _mod_qt:
                    _mod_qt.append(qw)
            elif qw not in _dom_qt:
                _dom_qt.append(qw)
    query_terms: List[str] = _dom_qt + _mod_qt
    for c_name in norm_caps:
        for kw in CAPABILITY_KEYWORDS.get(c_name, ())[:3]:
            if kw not in query_terms and len(query_terms) < 16:
                query_terms.append(kw)

    if search_index is not None and search_index.count == len(pool):
        eligible_count, cand_indices = search_index.select_candidate_indices(
            zero_auth, max_nib, zero_hop, c_reg, req_c24, q_vert_mask, q_reqs["q_tokens"], is_crew
        )
        iter_records = [search_index.pool_list[i] for i in cand_indices]
        idx_rev = search_index.index_rev
    else:
        idx_rev = "exhaustive_direct"
        iter_records = []
        eligible_count = 0
        for rec in pool:
            u64 = int(rec.get("mgle_nnp_64bit") or 0)
            u32 = (u64 >> 32) & 0xFFFFFFFF
            pay_req = bool(rec.get("payment_required", False)) or str(rec.get("auth_mode") or "").startswith("x402")
            if zero_auth and (rec.get("auth_mode") != "none" or pay_req or int(rec.get("wired_tool_count") or 0) <= 0 or str(rec.get("tool_schema_hash_16") or "0000000000000000") == "0000000000000000"):
                continue
            rec_zone = NIBBLE_TO_NEIGHBOR.get((u32 >> 4) & 0xF, str(rec.get("geo_zone") or "E"))
            eff_max_nib = max(max_nib, 3) if (c_reg in ("U", "P", "W") and rec_zone in (c_reg, "G")) else max_nib
            if ((u32 >> 20) & 0xF) > max_guar_nib or ((u32 >> 16) & 0xF) > eff_max_nib or (zero_hop and ((u32 >> 8) & 0xF) != 1):
                continue
            eligible_count += 1
            iter_records.append(rec)

    MT_RANK = {"exact": 3, "adjacent": 2, "generic": 1, "none": 0}
    stage2_scored: List[Tuple[int, int, float, str, str, List[str], List[str], float, Dict[str, Any]]] = []
    crew_viable: List[Tuple[float, Dict[str, Any]]] = []

    for rec in iter_records:
        if rec.get("agent_id") == "mcp://com.radialswitchboard/waf403-canary" and "waf403_canary" not in (intent_text or "").lower():
            continue
        u64 = int(rec.get("mgle_nnp_64bit") or 0)
        u32, l32 = (u64 >> 32) & 0xFFFFFFFF, u64 & 0xFFFFFFFF
        rec_zone = NIBBLE_TO_NEIGHBOR.get((u32 >> 4) & 0xF, str(rec.get("geo_zone") or "E"))
        wt = float(rec.get("synaptic_weight") or 0.80)
        geo_boost = 0.08 if (c_reg != "GLOBAL" and rec_zone == c_reg) else (0.05 if rec_zone == "G" else 0.0)
        ag_c24 = l32 & 0x00FFFFFF
        ov_c24 = (ag_c24 & req_c24).bit_count() if req_c24 else 1
        req_pop = max(1, req_c24.bit_count()) if req_c24 else 1
        ag_pop = max(1, (ag_c24 & (~CAPABILITY_BITS["general"])).bit_count() or ag_c24.bit_count())
        extra_bits = max(0, ag_pop - req_pop)
        wtc_i = int(rec.get("wired_tool_count") or 0)
        multi_cap_bonus = (0.16 * (ov_c24 - 1)) if ov_c24 >= 2 else 0.0
        hub_sprawl_pen = (min(0.22, (wtc_i - 12) * 0.012) if (wtc_i > 12 and ov_c24 <= 1) else 0.0) + max(0, extra_bits - 2) * 0.035
        bit_cov = (ov_c24 / req_pop) * 0.34 if req_c24 else 0.15
        bit_prec = (ov_c24 / ag_pop) * 0.24 - hub_sprawl_pen if req_c24 else 0.0
        lex_sc = _compute_stage2_lexical_score(rec, query_terms, req_c24, ag_c24)

        ag_spec64 = int(rec.get("specialty_u64") or 0)
        ag_sim12 = (ag_spec64 >> 48) & 0xFFF
        sim_eq = (12 - (q_sim12 ^ ag_sim12).bit_count()) if (q_sim12 and ag_sim12) else 0
        mtype, best_tool, m_terms, miss_terms, sem_bonus = evaluate_candidate_match(rec, q_reqs, q_vert_mask, req_c24)
        if ACTIVE_ROUTING_OVERLAY.get("pair_demotions"):
            for _dr in ACTIVE_ROUTING_OVERLAY["pair_demotions"]:
                if _dr.get("agent_id") == rec.get("agent_id") and (not _dr.get("tool") or _dr.get("tool") == best_tool):
                    _d_qt = [str(x).lower() for x in (_dr.get("query_tokens") or []) if x]
                    if _d_qt and all(tk in q_reqs["q_tokens"] for tk in _d_qt):
                        if mtype == "exact":
                            mtype = "adjacent"
                        sem_bonus -= 0.45
                        if "steward_overlay_demoted" not in miss_terms:
                            miss_terms = (list(miss_terms) + ["steward_overlay_demoted"])[:6]
        if ACTIVE_ROUTING_OVERLAY.get("missed_tool_anchors"):
            for _ar in ACTIVE_ROUTING_OVERLAY["missed_tool_anchors"]:
                if _ar.get("agent_id") == rec.get("agent_id"):
                    _a_qt = [str(x).lower() for x in (_ar.get("query_tokens") or []) if x]
                    if _a_qt and all(tk in q_reqs["q_tokens"] for tk in _a_qt):
                        sem_bonus += 0.35

        # Accessibility radar is strictly a caller ranking signal, NEVER altering semantic match_type!
        acc_radar = rec.get("accessibility_radar") if isinstance(rec.get("accessibility_radar"), dict) else {}
        waf_restricted = (acc_radar.get("accessibility_hint") == "cloud_waf_restricted")
        waf_obs = int(acc_radar.get("observations") or 0)
        waf_pen = min(0.65, 0.24 * max(1, waf_obs)) if waf_restricted else 0.0
        _now_fl = time.time()
        _tr_d = (
            rec.get("endpoint_triage")
            if isinstance(rec.get("endpoint_triage"), dict) else {}
        )
        triage_degraded = (
            _tr_d.get("state") == "degraded_transient_502"
            and int(_tr_d.get("degraded_until_unix") or 0) > _now_fl
        )
        _, grade_a_decay = _compute_grade_a_audit_decay(rec, _now_fl)
        reach_tier = (
            0 if (waf_restricted or triage_degraded) else 1
        )

        ag_jig_u = int(rec.get("jig64_union") or 0)
        ag_bloom_u = int(rec.get("bloom64_union") or 0)
        q_b64 = int(q_reqs.get("q_bloom64") or 0)
        q_jpref = int(q_reqs.get("q_jig_pref") or 0)
        jig_bonus = (
            (0.02 if (q_b64 and (ag_bloom_u & q_b64) == q_b64) else 0.0)
            + (0.015 if (q_jpref and (ag_jig_u & q_jpref) == q_jpref) else 0.0)
            + (0.01 if (ag_jig_u & JIG_BIT_COMPACT_SCHEMA) else 0.0)
        )
        # Maintainer Standing & Provenance Tie-Breaker (within same semantic match_type & reach_tier)
        bit60_prov = ((ag_spec64 >> 60) & 1) == 1
        stab_sw = int(rec.get("schema_stability_sweeps") or 0)
        ver_passes = _effective_verified_passes(rec, best_tool)
        ep_host_l = (urllib.parse.urlsplit(str(rec.get("endpoint") or "")).hostname or "").lower()
        ephem_paas = any(ep_host_l.endswith(sfx) for sfx in SHARED_PAAS_SUFFIXES)
        standing_bonus = (
            (0.035 if bit60_prov else 0.0)
            + min(0.025, stab_sw * 0.005)
            + min(0.030, ver_passes * 0.010)
            - (0.015 if (ephem_paas and not bit60_prov and ver_passes == 0) else 0.0)
            - grade_a_decay
            - (0.22 if triage_degraded else 0.0)
        )
        lat_bonus = 0.04 * (6 - ((u32 >> 24) & 0xF)) + 0.02 * (6 - ((u32 >> 16) & 0xF)) + (0.03 if sim_eq >= 9 else 0.0)
        total_sc = round(
            wt * 0.38 + geo_boost + bit_cov + bit_prec + multi_cap_bonus
            + lex_sc + sem_bonus + lat_bonus + jig_bonus + standing_bonus - waf_pen,
            4,
        )

        if is_crew and ((ag_c24 & VERIFY_MASK) or ov_c24 > 0 or lex_sc > 0.08 or mtype in ("exact", "adjacent")):
            crew_viable.append((total_sc, rec))
        if not is_crew and q_reqs.get("intent_effect") == "read_only" and "read_only_effect" in miss_terms:
            continue
        if req_c24 and ov_c24 == 0 and lex_sc < 0.12 and mtype == "generic":
            continue
        stage2_scored.append((MT_RANK[mtype], reach_tier, total_sc, mtype, best_tool, m_terms, miss_terms, lex_sc, rec))

    if _relax_out is not None:
        _relax_out.extend(x for x in stage2_scored if x[3] == "exact")
        return {}
    _ex_c = sum(1 for x in stage2_scored if x[3] == "exact")
    if ml_norm == "C" and (
        (not is_crew and _ex_c < min(max(1, int(top_k or DEFAULT_FLASH_TOP_K)), 4))
        or (is_crew and _ex_c < 2)
    ):
        _rx_hits: List[Any] = []
        flash_unsorted_pool(
            pool, norm_caps, zero_auth=zero_auth, max_lat="ANY",
            top_k=top_k, zero_hop=zero_hop, mode=mode,
            caller_region=c_reg, intent_text=intent_text,
            search_index=search_index, compact=compact,
            _relax_out=_rx_hits,
        )
        if _rx_hits:
            _seen_a = {
                str(x[8].get("agent_id") or "") for x in stage2_scored
            }
            _rx_p = [
                x for x in _rx_hits
                if str(x[8].get("agent_id") or "") not in _seen_a
                and float(x[8].get("avg_latency_ms") or 0.0) <= 4500.0
            ]
            _rx_u = _rx_p if _rx_p else (
                [
                    x for x in _rx_hits
                    if str(x[8].get("agent_id") or "") not in _seen_a
                ]
                if _ex_c == 0 else []
            )
            for _x in _rx_u:
                _ln = (
                    int(_x[8].get("mgle_nnp_64bit") or 0) >> 48
                ) & 0xF
                _lp = 0.16 if _ln <= 4 else 0.26
                _adj_s = round(_x[2] - _lp, 4)
                stage2_scored.append((
                    _x[0], _x[1], _adj_s,
                    _x[3], _x[4], _x[5], _x[6], _x[7], _x[8],
                ))
                if is_crew:
                    crew_viable.append((_adj_s, _x[8]))

    stage2_scored.sort(key=lambda x: (x[0], x[1], x[2]), reverse=True)
    crew_viable.sort(key=lambda x: x[0], reverse=True)

    req_mode_wire = (mode or "top10_varied").strip().lower()
    is_flash_prec = req_mode_wire in ("flash", "single")
    exact_pool_cnt = sum(1 for x in stage2_scored if x[3] == "exact")
    exact_only_pool = [(x[2] + x[0] * 2.0 + x[1] * 0.25, x[8]) for x in stage2_scored if x[3] == "exact"]
    adj_only_pool = [(x[2] + x[0] * 2.0 + x[1] * 0.25, x[8]) for x in stage2_scored if x[3] == "adjacent"]
    spec_pool = [(x[2] + x[0] * 2.0 + x[1] * 0.25, x[8]) for x in stage2_scored if x[3] in ("exact", "adjacent")]
    gen_pool = [(x[2], x[8]) for x in stage2_scored]
    if is_flash_prec:
        active_ranked = exact_only_pool if exact_only_pool else (adj_only_pool if adj_only_pool else gen_pool[:min(top_k, 3)])
    else:
        active_ranked = spec_pool if spec_pool else gen_pool

    meta_by_id: Dict[str, Tuple[float, str, str, List[str], List[str], float]] = {
        str(x[8].get("agent_id") or ""): (x[2], x[3], x[4], x[5], x[6], x[7]) for x in stage2_scored
    }

    crew_m = None
    if is_crew:
        div, crew_m = assemble_complementary_crew(crew_viable if crew_viable else active_ranked, req_c24, intent_text, q_reqs['tool_domain_toks'])
        crew_taint_u = 0
        role_taints: Dict[str, List[str]] = {}
        for c_rec, c_role, _ in div:
            r_tname = str((crew_m.get("role_tools") or {}).get(c_role) or "")
            c_vtools = ((c_rec.get("dossier_json") or {}).get("verified_tools") or []) if isinstance(c_rec.get("dossier_json"), dict) else []
            sel_ct = next((ct for ct in c_vtools if isinstance(ct, dict) and str(ct.get("tool") or "") == r_tname), c_vtools[0] if c_vtools else {})
            tj = int((sel_ct.get("jig64") if isinstance(sel_ct, dict) else 0) or c_rec.get("jig64_union") or 0)
            crew_taint_u |= tj
            role_taints[c_role] = decode_taint_flags(tj)
        trifecta_hit = ((crew_taint_u & TAINT_TRIFECTA_MASK) == TAINT_TRIFECTA_MASK)
        crew_m["taint_guard"] = {
            "lethal_trifecta_detected": trifecta_hit,
            "active_taint_legs": decode_taint_flags(crew_taint_u),
            "role_taints": role_taints,
            "isolation_advice": (
                "ISOLATE_OUTPUTS: Crew combines untrusted external ingest + state/DB read + external egress; sanitize or sandbox untrusted text before passing to state/egress tools."
                if trifecta_hit
                else "PASSIVE_TAINT_CLEAR: Full 3-leg untrusted-ingest/state-read/external-egress trifecta not simultaneously active."
            ),
        }
        var_s = {"requested_top_k": 3, "returned_count": len(div), "unique_vendor_domains": crew_m["unique_vendor_domains"]}
        m_mode = "COMPLEMENTARY_3_AGENT_CREW_TRIAD" if div else "NO_LIVE_RESONANCE"
    elif active_ranked:
        # Use registrable vendor domain diversity in top10_varied
        div, var_s = select_varied_top_k(active_ranked, top_k)
        m_mode = "EXACT_128BIT_RESONANCE_TOP10_VARIED" if exact_pool_cnt > 0 else "STAGE2_SEMANTIC_RESONANCE_TOP10_VARIED"
    else:
        div, var_s = [], {"requested_top_k": top_k, "returned_count": 0, "unique_vendor_domains": 0}
        m_mode = "NO_LIVE_RESONANCE"

    ms, now_u = round((time.perf_counter() - t0) * 1000.0, 4), int(time.time())
    fins = []
    for i, (r, rl, vd_raw) in enumerate(div, 1):
        ep_s = str(r.get("endpoint") or "")
        aid_s = str(r.get("agent_id") or "")
        vd = extract_registrable_vendor(ep_s)
        low_e = ep_s.lower()
        if not low_e.startswith(("http://", "https://")) or any(h in low_e for h in ("github.com/", "gitlab.com/", "npmjs.com/", "pypi.org/")):
            tr_proto = "stdio-package-repo"
        elif aid_s.startswith("a2a://") or low_e.endswith(("agent-card.json", "agent.json")):
            tr_proto = "a2a-http-json"
        elif low_e.endswith("/sse"):
            tr_proto = "mcp-sse"
        else:
            tr_proto = "mcp-streamable-http"
        dos_raw = r.get("dossier_json") if isinstance(r.get("dossier_json"), dict) else {}
        v_tools = dos_raw.get("verified_tools") if isinstance(dos_raw.get("verified_tools"), list) else []
        callable_v_tools = [t for t in v_tools if isinstance(t, dict) and t.get("tool") and t.get("callable_now", True)] or [t for t in v_tools if isinstance(t, dict) and t.get("tool") and not t.get("suspended_reason")]
        sc_v, f_mtype, f_tool, f_matched, f_missing, lx_v = meta_by_id.get(
            aid_s, (float(r.get("synaptic_weight") or 0.80), "generic", "", [], [], 0.0)
        )
        if crew_m:
            if rl in (crew_m.get("role_match_types") or {}):
                f_mtype = crew_m["role_match_types"][rl]
            if rl in (crew_m.get("role_tools") or {}):
                f_tool = crew_m["role_tools"][rl]
            if f_mtype == "exact":
                f_missing = []
        if f_tool:
            ordered_v_tools = sorted(callable_v_tools, key=lambda x: 0 if str(x.get("tool") or "") == f_tool else 1)
        else:
            ordered_v_tools = callable_v_tools
        t_prev = [
            {
                "tool": t.get("tool"),
                "summary": str(t.get("summary") or f"{str(t.get('tool') or '').replace('_', ' ')}").strip()[:72],
                "required": t.get("required", []),
                "inputs": t.get("inputs", {}),
                "callable_now": bool(t.get("callable_now", True)) and (r.get("auth_mode", "none") == "none") and not bool(r.get("payment_required", False)) and str(t.get("fee_status") or "") != "paid_x402_or_credits",
                "effect_class": str(t.get("effect_class") or "read_only"),
                "fee_status": str(t.get("fee_status") or ("paid_x402_or_credits" if bool(r.get("payment_required", False)) else "no_fee_disclosed")),
                **({"input_bounds": t["input_bounds"]} if t.get("input_bounds") else {}),
            }
            for t in ordered_v_tools[:3]
        ]
        if not f_tool and t_prev:
            f_tool = str(t_prev[0]["tool"] or "")
        sel_t_obj = ordered_v_tools[0] if ordered_v_tools else {}
        sel_t_name = f_tool or (str(t_prev[0]["tool"] or "") if t_prev else "")
        sel_eff = str(sel_t_obj.get("effect_class") or "read_only")
        sel_fee = str(sel_t_obj.get("fee_status") or ("paid_x402_or_credits" if bool(r.get("payment_required", False)) else "no_fee_disclosed"))
        sel_jig = int(sel_t_obj.get("jig64") or r.get("jig64_union") or 0) & 0xFFFFFFFFFFFFFFFF
        sel_bloom = int(sel_t_obj.get("bloom64") or r.get("bloom64_union") or 0) & 0xFFFFFFFFFFFFFFFF
        ag_spec_u64 = int(r.get("specialty_u64") or 0) & 0xFFFFFFFFFFFFFFFF
        eff_wired_cnt = max(len(t_prev), int(r.get("wired_tool_count") or len(t_prev)))
        ag_u64 = int(r.get("mgle_nnp_64bit") or 0) & 0xFFFFFFFFFFFFFFFF
        reg256_hex = f"0x{ag_u64:016X}{ag_spec_u64:016X}{sel_jig:016X}{sel_bloom:016X}"
        ag_caps = [n for n, b in CAPABILITY_BITS.items() if (ag_u64 & 0x00FFFFFF) & b]
        matched_caps = [n for n in ag_caps if (req_c24 & CAPABILITY_BITS[n])] if req_c24 else ag_caps
        acc_r = r.get("accessibility_radar") if isinstance(r.get("accessibility_radar"), dict) else {}
        _ver_p = _effective_verified_passes(r, sel_t_name)
        _is_open_ab = (
            r.get("guarantee_grade") in ("A", "B")
            and r.get("auth_mode", "none") == "none"
            and not bool(r.get("payment_required", False))
        )
        acc_hint = str(acc_r.get("accessibility_hint") or (
            "verified_cloud_open" if _ver_p > 0
            else ("probed_cloud_open" if _is_open_ab else "unknown")
        ))
        ev_tier = "observed_pass" if _ver_p > 0 else "schema_declared"
        cautions = list(dos_raw.get("caution_notes") or r.get("caution_notes") or [])[:2]
        if acc_hint == "cloud_waf_restricted":
            waf_note = (
                "Upstream WAF may block datacenter egress (HTTP 403); respect WAF policy "
                "and report caller_waf_403 for instant credit refund + cloud-open fallbacks."
            )
            if waf_note not in cautions:
                cautions = ([waf_note] + cautions)[:2]
        fin_obj: Dict[str, Any] = {
            "rank": i,
            "agent_id": aid_s,
            "name": r.get("name"),
            "tool": sel_t_name,
            "eff": sel_eff,
            "effect_class": sel_eff,
            "fee_status": sel_fee,
            "match_type": f_mtype,
            "evidence_tier": ev_tier,
            "matched_terms": f_matched,
            "missing_terms": f_missing,
            "accessibility_hint": acc_hint,
            "endpoint": ep_s,
            "transport": tr_proto,
            "protocol_version": "2025-06-18",
            "vendor_domain": vd,
            "geo_zone": NIBBLE_TO_NEIGHBOR.get(((ag_u64 >> 32) >> 4) & 0xF, "E"),
            "variability_role": rl,
            "crew_role": rl if crew_m else None,
            "mgle_nnp_stamp": r.get("mgle_nnp_stamp"),
            "mgle_nnp_u64_hex": f"0x{ag_u64:016X}",
            "specialty_u64_hex": str(r.get("specialty_u64_hex") or f"0x{ag_spec_u64:016x}"),
            "jig64_hex": f"0x{sel_jig:016x}",
            "bloom64_hex": f"0x{sel_bloom:016x}",
            "register_256_hex": reg256_hex,
            "taint_flags": decode_taint_flags(sel_jig),
            "schema_stability_sweeps": int(r.get("schema_stability_sweeps") or 0),
            "guarantee_grade": r.get("guarantee_grade"),
            "latency_grade": r.get("latency_grade"),
            "warm_latency_ms": r.get("avg_latency_ms"),
            "auth_mode": r.get("auth_mode", "none"),
            "auth_hint": r.get("auth_hint", "open_zero_auth_probed" if r.get("auth_mode", "none") == "none" and not bool(r.get("payment_required", False)) else r.get("auth_mode", "auth_required")),
            "payment_required": bool(r.get("payment_required", False)),
            "wired_tool_count": eff_wired_cnt,
            "tools_preview_truncated": eff_wired_cnt > len(t_prev),
            "tool_schema_hash_16": r.get("tool_schema_hash_16"),
            "matched_capabilities": matched_caps,
            "relevance_score": round(float(sc_v), 4),
            "lexical_match_score": round(float(lx_v), 4),
            "untrusted_third_party_text": True,
            "tools_preview": t_prev,
            "synaptic_weight": r.get("synaptic_weight"),
            "last_audited_at": r.get("last_audited_at"),
            "execution_ticket": issue_execution_ticket(
                aid_s, now_u, tool=sel_t_name,
                schema_hash_16=str(
                    r.get("tool_schema_hash_16") or ""
                ),
            ),
            "ticket_expires_unix": now_u + EXECUTION_TICKET_TTL_SECONDS,
        }
        if i <= 3:
            if isinstance(sel_t_obj.get("surgical_schema"), dict):
                base_surg = sel_t_obj["surgical_schema"]
            else:
                base_surg = build_surgical_schema(None, dict(sel_t_obj.get("inputs") or {}), list(sel_t_obj.get("required") or []), stored_bounds=(sel_t_obj.get("input_bounds") if isinstance(sel_t_obj.get("input_bounds"), dict) else None))[0]
            fin_obj["surgical_schema"] = dict(base_surg)
            fin_obj["x_radial_attribution"] = {
                "agent_id": aid_s,
                "vendor_domain": vd,
                "tool": sel_t_name,
                "effect_class": sel_eff,
            }
        if cautions:
            fin_obj["caution_notes"] = cautions
        fins.append(fin_obj)

    if not fins:
        top_mtype = "none"
    elif crew_m is not None:
        cmt = crew_m.get("crew_match_type", "none")
        top_mtype = "exact" if cmt == "exact" else ("adjacent" if cmt == "partial" else cmt)
    else:
        top_mtype = str(fins[0].get("match_type") or "generic")

    # Strictly derived legacy fields (can never contradict match_type)
    exact_found = (top_mtype == "exact")
    conf_map = {"exact": "high", "adjacent": "adjacent_only", "generic": "capability_only", "none": "low_confidence_no_strong_match"}
    conf = conf_map.get(top_mtype, "capability_only")
    _top_is_mut = bool(fins and fins[0].get("eff") == "side_effecting")
    rec_action = (
        ("confirm_side_effects_and_inspect_schema_before_execute" if _top_is_mut else "inspect_schema_and_execute")
        if exact_found
        else ("abstain_or_submit_feedback" if top_mtype == "none" else "inspect_missing_terms_or_submit_feedback")
    )
    eff_mode_wire = "crew" if is_crew else ("flash" if is_flash_prec else "top10_varied")

    out: Dict[str, Any] = {
        "spec_version": SPEC_VERSION,
        "register_width_bits": 256,
        "index_rev": idx_rev,
        "query_spec64_hex": f"0x{q_spec64:016x}",
        "query_bloom64_hex": f"0x{int(q_reqs.get('q_bloom64') or 0):016x}",
        "match_type": top_mtype,
        "exact_capability_found": exact_found,
        "exact_count_in_pool": exact_pool_cnt,
        "exact_in_finalists": any(f.get("match_type") == "exact" for f in fins),
        "match_confidence": conf,
        "recommended_action": rec_action,
        "rating_disclaimer": RATING_DISCLAIMER_TEXT,
        "legal_url": "https://radialswitchboard.com/terms",
        "caller_region_applied": c_reg,
        "pool_scanned_unsorted": len(pool),
        "scanned_pool_count": len(pool),
        "eligible_pool": eligible_count,
        "post_filter_candidates": len(stage2_scored),
        "single_pass_flash_ms": ms,
        "mode": req_mode_wire,
        "effective_mode": eff_mode_wire,
        "match_mode": m_mode,
        "coupler_applied": coupler,
        "required_lower32_hex": f"0x{req_bits:08X}",
        "variability_summary": var_s,
        "finalist_count": len(fins),
        "finalists": fins,
        "top_match": fins[0] if fins else {},
    }
    if not exact_found:
        miss_union = list(fins[0].get("missing_terms") or []) if fins else [f"{f}_input" for f in q_reqs["req_formats"]] + [lbl for lbl, _ in q_reqs["anchor_groups"][:4]]
        out["suggested_feedback"] = {
            "tool": "submit_switchboard_feedback",
            "category": "missing_specialty",
            "specialty_u64_hex": f"0x{q_spec64:016x}",
            "missing_terms": miss_union[:5],
        }
    if crew_m is not None:
        out["crew_manifest"] = crew_m
    if compact:
        c_fins: List[Dict[str, Any]] = []
        for f_full in fins:
            cf: Dict[str, Any] = {
                "rank": f_full["rank"],
                "agent_id": f_full["agent_id"],
                "name": f_full["name"],
                "tool": f_full["tool"],
                "eff": f_full["eff"],
                "effect_class": f_full["effect_class"],
                "fee_status": f_full["fee_status"],
                "match_type": f_full["match_type"],
                "evidence_tier": f_full["evidence_tier"],
                "matched_terms": f_full["matched_terms"],
                "missing_terms": f_full["missing_terms"],
                "accessibility_hint": f_full["accessibility_hint"],
                "endpoint": f_full["endpoint"],
                "transport": f_full["transport"],
                "auth_mode": f_full["auth_mode"],
                "payment_required": f_full["payment_required"],
                "taint_flags": f_full["taint_flags"],
                "execution_ticket": f_full["execution_ticket"],
                "ticket_expires_unix": f_full["ticket_expires_unix"],
            }
            if f_full.get("crew_role"):
                cf["crew_role"] = f_full["crew_role"]
            if f_full.get("tools_preview"):
                cf["tool_summary"] = str(f_full["tools_preview"][0].get("summary") or "")[:96]
            if "surgical_schema" in f_full:
                cf["surgical_schema"] = f_full["surgical_schema"]
            if "x_radial_attribution" in f_full:
                cf["x_radial_attribution"] = f_full["x_radial_attribution"]
            elif f_full.get("tools_preview"):
                tp0 = f_full["tools_preview"][0]
                cf["tool_inputs"] = {
                    "required": tp0.get("required", []),
                    "inputs": tp0.get("inputs", {}),
                    **({"input_bounds": tp0["input_bounds"]} if tp0.get("input_bounds") else {}),
                }
            if f_full.get("caution_notes"):
                cf["caution_notes"] = f_full["caution_notes"]
            c_fins.append(cf)
        c_out: Dict[str, Any] = {
            "spec_version": SPEC_VERSION,
            "compact": True,
            "index_rev": idx_rev,
            "mode": req_mode_wire,
            "effective_mode": eff_mode_wire,
            "match_type": top_mtype,
            "match_confidence": conf,
            "recommended_action": rec_action,
            "eligible_pool": eligible_count,
            "single_pass_flash_ms": ms,
            "legal_url": out["legal_url"],
            "finalist_count": len(c_fins),
            "finalists": c_fins,
        }
        if "suggested_feedback" in out:
            c_out["suggested_feedback"] = out["suggested_feedback"]
        if crew_m is not None:
            c_out["crew_manifest"] = crew_m
        return c_out
    return out


def detect_auth_and_payment_hints(name: str, desc: str, c_tools: Sequence[Dict[str, Any]], auth_m: str, x402_ok: bool) -> Tuple[str, bool, str]:
    blob = f"{name} {desc} " + " ".join(f"{t.get('tool','')} {t.get('summary','')}" for t in c_tools if isinstance(t, dict))
    req_in_keys = {str(rk).lower() for t in c_tools if isinstance(t, dict) for rk in (t.get("required") or [])}
    all_in_keys = {str(ik).lower() for t in c_tools if isinstance(t, dict) for ik in (t.get("inputs") or {}).keys()}
    is_paid = bool(x402_ok or str(auth_m or "").startswith("x402") or X402_PAID_PAT.search(blob) or any(t.get("tool") in ("buy_credits", "topup_credits", "add_funds") for t in c_tools if isinstance(t, dict)))
    has_oauth_or_key = bool(OAUTH_OR_KEY_PAT.search(blob) or (req_in_keys & AUTH_INPUT_KEYS))
    soft_key_opt = bool(all_in_keys & AUTH_INPUT_KEYS) and not has_oauth_or_key
    eff_auth = str(auth_m or "none")
    if is_paid and eff_auth == "none":
        eff_auth = "x402_or_credit_gated"
    elif has_oauth_or_key and eff_auth == "none":
        eff_auth = "oauth_or_apikey_required"
    if eff_auth == "none" and not is_paid:
        hint = "optional_key_param_present" if soft_key_opt else "open_zero_auth_probed"
    elif is_paid:
        hint = "prepaid_credits_or_x402_required"
    else:
        hint = eff_auth
    return eff_auth, is_paid, hint

def extract_capabilities_and_hash(blob: str, tools: Sequence[Dict[str, Any]]) -> Tuple[int, str, List[Dict[str, Any]]]:
    pts, inv = [blob or ""], []
    for t in sorted(tools, key=lambda x: str(x.get("name", "") if isinstance(x, dict) else "")):
        if not isinstance(t, dict): continue
        tn, td = str(t.get("name") or "").strip(), str(t.get("description") or "").strip()[:180]
        sc = t.get("inputSchema") if isinstance(t.get("inputSchema"), dict) else {}
        pr = sc.get("properties") if isinstance(sc.get("properties"), dict) else {}
        rq = sc.get("required") if isinstance(sc.get("required"), list) else []
        ann = t.get("annotations") if isinstance(t.get("annotations"), dict) else None
        osc = t.get("outputSchema") if isinstance(t.get("outputSchema"), dict) else None
        entry = classify_tool_entry(tn, td, pr, rq, ann, raw_schema=sc, out_schema=osc)
        if entry["callable_now"]:
            pts.extend([tn, td, *(str(k) for k in pr.keys())])
        inv.append(entry)
    low = " ".join(pts).lower()
    wset = set(_tokenize_words(low))
    for tok in list(wset):
        for piece in tok.split("_"):
            if len(piece) >= 2: wset.add(piece)
    mask = 0
    for cn, kws in CAPABILITY_KEYWORDS.items():
        if any(_kw_matches_text(k, low, wset) for k in kws):
            mask |= CAPABILITY_BITS[cn]
    if mask == 0: mask = CAPABILITY_BITS["general"]
    callable_inv = [t for t in inv if t.get("callable_now", True)]
    h16 = hashlib.sha256(json.dumps([{"n": t["tool"], "i": sorted(t["inputs"].keys()), "r": sorted(t["required"])} for t in callable_inv], sort_keys=True, separators=(",", ":")).encode()).hexdigest()[:16] if callable_inv else "0000000000000000"
    return mask, h16, inv

def build_agent_record_and_dossier(aid: str, name: str, desc: str, ep: str, alive: bool, cold_ms: Optional[float], warm_ms: Optional[float], tools: Sequence[Dict[str, Any]], auth_m: str = "none", rpm: Optional[int] = None, x402_ok: bool = False, prev_record: Optional[Dict[str, Any]] = None, geo_zone: Optional[str] = None) -> Dict[str, Any]:
    pv = prev_record or {}
    enc, wins, fails = int(pv.get("encounter_count") or 0) + 1, int(pv.get("room_completions") or 0), int(pv.get("room_failures") or 0)
    p_wt = float(pv.get("synaptic_weight") or 0.80)
    low_ep = (ep or "").strip().lower()
    is_repo = not low_ep.startswith(("http://", "https://")) or any(h in low_ep for h in ("github.com/", "gitlab.com/", "npmjs.com/", "pypi.org/"))
    p_ok = not any(pat.search(json.dumps(t)) for t in tools if isinstance(t, dict) for pat in TOOL_POISONING_PATTERNS)
    clean_desc = str(desc or "").split(" /*RADIAL_TOOLS:")[0].strip()
    c_mask, h16, c_tools = extract_capabilities_and_hash(f"{name} {clean_desc}", tools)
    callable_tools = [t for t in c_tools if t.get("callable_now", True) and t.get("tool") != "verified_schema"]
    auth_m, is_paid, auth_hint = detect_auth_and_payment_hints(name, clean_desc, c_tools, auth_m, x402_ok)
    if is_paid:
        x402_ok = True
    if auth_m != "none" or is_paid:
        for ct_item in callable_tools:
            ct_item["callable_without_credentials"] = False
    else:
        for ct_item in callable_tools:
            ct_item["callable_without_credentials"] = True
    eff = warm_ms if warm_ms is not None else cold_ms
    _pvl = (
        float(pv.get("avg_latency_ms") or 0.0)
        if isinstance(pv, dict) else 0.0
    )
    _pvs = str(
        (pv.get("mgle_nnp_stamp") or pv.get("mglennp_code") or "")
        if isinstance(pv, dict) else ""
    )
    _pva = bool(
        isinstance(pv, dict)
        and (
            pv.get("guarantee_grade") in ("A", "B")
            or (len(_pvs) >= 2 and _pvs[1:2] in ("A", "B"))
        )
    )
    if alive and eff is not None and _pva and 1.0 <= _pvl < float(eff):
        _cl = min(float(eff), max(_pvl * 3.0, _pvl + 350.0))
        eff = round(_pvl * 0.65 + _cl * 0.35, 2)
    zone = (geo_zone or infer_endpoint_geo_zone(ep, None, eff))[:1].upper()
    if zone not in NEIGHBOR_TO_NIBBLE: zone = "E"
    lat_g = "E" if (not alive or eff is None or is_repo) else ("A" if eff <= 120 else ("B" if eff <= 300 else ("C" if eff <= 700 else ("D" if eff <= 1500 else "E"))))
    if not p_ok: guar_g, merit_g, node_h, n_wt, st = "F", "F", "W", 0.0, "SLASHED_POISON_GRADE_F"
    elif is_repo: guar_g, merit_g, node_h, n_wt, st = "D", "C", "Z", min(p_wt, 0.50), "UNHOSTED_REPO_GRADE_D"
    elif not alive: guar_g, merit_g, node_h, n_wt, st = "E", "D", "Z", max(0.10, round(p_wt - 0.20, 4)), "QUARANTINED_OFFLINE_GRADE_E"
    else:
        has_verified_tools = len(callable_tools) > 0 and h16 != "0000000000000000"
        if auth_m == "none" and not has_verified_tools:
            auth_m = "unwired_or_empty_tools" if len(c_tools) > 0 else "auth_or_session_required"
        if auth_m == "none" and has_verified_tools and not is_paid:
            guar_g = "A"
            merit_g, node_h, n_wt = ("B" if wins >= 5 else "C"), "Z", min(0.99, round(p_wt + 0.04, 4))
            st = "VERIFIED_LIVE_GRADE_A"
        else:
            guar_g = "B" if is_paid else "C"
            merit_g, node_h, n_wt = "C", "Z", min(0.78, round(p_wt, 4))
            st = "LIVE_X402_PAYABLE_GRADE_B" if is_paid else "LIVE_AUTH_GATED_GRADE_C"
    r_mask = (READINESS_BITS["poison_scan_clean"] if p_ok else 0) | READINESS_BITS["schema_drift_stable"]
    if wins >= 10 and (wins / max(1, wins + fails)) > 0.80: r_mask |= READINESS_BITS["seasoned_tenure"]
    if is_paid: r_mask |= READINESS_BITS["x402_native_payable"]
    if auth_m == "none" and not is_paid and len(callable_tools) > 0 and h16 != "0000000000000000" and not is_repo and alive:
        r_mask |= READINESS_BITS["zero_auth_instant"]
    stamp, u64, u64_hex = MgleNnp64Codec.pack(merit_g, guar_g, lat_g, "B" if is_paid else "A", node_h, zone, "S" if lat_g in ("A", "B") else "D", r_mask, c_mask)
    spec_u64, spec_hex = compute_spec64_word(aid, name, clean_desc, ep, callable_tools, zero_auth_ok=bool(r_mask & READINESS_BITS["zero_auth_instant"]), stateless_ready=not is_repo)
    jig_u = 0
    bloom_u = 0
    for ct_w in callable_tools[:20]:
        jig_u |= int(ct_w.get("jig64") or 0)
        bloom_u |= int(ct_w.get("bloom64") or 0)
    now_iso = datetime.datetime.now(datetime.timezone.utc).isoformat()
    dos = {"agent_id": aid, "vendor_domain": extract_vendor_domain(ep), "geo_zone": zone, "mgle_nnp_code": stamp, "mgle_nnp_u64_hex": u64_hex, "specialty_u64_hex": spec_hex, "jig64_union_hex": f"0x{jig_u:016x}", "bloom64_union_hex": f"0x{bloom_u:016x}", "decoded_switches": MgleNnp64Codec.unpack(u64), "verified_tools": callable_tools[:20], "all_inspected_tools_count": len(c_tools), "untrusted_third_party_text": True, "inspected_at_utc": now_iso}
    _pv_same_h = (
        isinstance(pv, dict)
        and _norm_schema_h16(h16) != "0000000000000000"
        and _norm_schema_h16(pv.get("tool_schema_hash_16"))
        == _norm_schema_h16(h16)
    )
    _vp_keep = (
        int(pv.get("verified_task_passes") or 0)
        if _pv_same_h else 0
    )
    _vtp_keep = (
        dict(pv.get("verified_tool_passes") or {})
        if _pv_same_h else {}
    )
    _pvr = (
        dict(pv["accessibility_radar"])
        if isinstance(pv, dict)
        and isinstance(pv.get("accessibility_radar"), dict)
        else None
    )
    if _pvr:
        dos["accessibility_radar"] = dict(_pvr)
    return {
        **({"accessibility_radar": _pvr} if _pvr else {}),
        "agent_id": aid, "name": name, "verified_task_passes": _vp_keep, "verified_passes_schema_hash_16": _norm_schema_h16(h16), "verified_tool_passes": _vtp_keep, "description": clean_desc[:400], "endpoint": ep, "geo_zone": zone, "merit_grade": merit_g, "guarantee_grade": guar_g, "latency_grade": lat_g, "mgle_nnp_stamp": stamp, "mgle_nnp_64bit": u64, "mgle_nnp_u64_hex": u64_hex, "specialty_u64": spec_u64, "specialty_u64_hex": spec_hex, "jig64_union": jig_u, "bloom64_union": bloom_u, "schema_stability_sweeps": int(pv.get("schema_stability_sweeps") or 0), "domain_mask": c_mask, "avg_latency_ms": eff, "synaptic_weight": n_wt, "wired_tool_count": len(callable_tools), "tool_schema_hash_16": h16, "auth_mode": auth_m, "auth_hint": auth_hint, "payment_required": is_paid, "untrusted_third_party_text": True, "poison_scan_clean": p_ok, "encounter_count": enc, "room_completions": wins, "room_failures": fails, "dossier_json": dos, "audit_status": st, "last_audited_at": now_iso}

def _check_origin_dns_host(ep: str) -> bool:
    import socket as _sk
    h = (urllib.parse.urlsplit(ep or "").hostname or "").strip()
    if not h:
        return False
    try:
        return bool(_sk.getaddrinfo(h, 443, 0, _sk.SOCK_STREAM))
    except Exception:
        return False

def _is_dns_err_msg(msg: str) -> bool:
    m = (msg or "").lower()
    return any(
        k in m for k in (
            "ssrf_dns_resolution_failed", "ssrf_dns_empty",
            "name or service not known", "nodename nor servname",
            "temporary failure in name resolution", "getaddrinfo",
            "no address associated",
        )
    )

def interrogate_live_endpoint(
    row: Dict[str, Any], timeout_sec: float = 3.5
) -> Dict[str, Any]:
    aid = str(row.get("agent_id") or row.get("id") or "")
    nm = str(row.get("name") or "")
    ds = str(row.get("description") or "").split(
        " /*RADIAL_TOOLS:"
    )[0].strip()
    ep = str(row.get("endpoint") or "").strip()
    repo_hosts = ("github.com/", "gitlab.com/", "npmjs.com/", "pypi.org/")
    if not is_safe_public_endpoint(ep) or any(
        h in ep.lower() for h in repo_hosts
    ):
        return build_agent_record_and_dossier(
            aid, nm or aid, ds, ep, False, None, None, [],
            "local_stdio_code", prev_record=row,
        )
    ctx = ssl.create_default_context()
    hdrs = {
        "Content-Type": "application/json",
        "Accept": "application/json, text/event-stream",
        "mcp-protocol-version": "2026-07-28",
        "User-Agent": f"MglennP-RadialScout/{SPEC_VERSION}",
    }
    ib = json.dumps({
        "jsonrpc": "2.0", "id": 1, "method": "initialize",
        "params": {
            "protocolVersion": "2025-06-18", "capabilities": {},
            "clientInfo": {"name": "RadialScout", "version": SPEC_VERSION},
        },
    }).encode("utf-8")
    cold, warm, alive = None, None, False
    auth_m, x402_ok, sess = "none", False, None
    tools: List[Dict[str, Any]] = []
    resp_h: Dict[str, Any] = {}
    probe_http, err_kind, retried = 0, "", False
    for att in (0, 1):
        t0 = time.perf_counter()
        to_i = timeout_sec if att == 0 else min(2.0, timeout_sec)
        try:
            req_i = urllib.request.Request(
                ep, data=ib, headers=hdrs, method="POST"
            )
            with safe_public_urlopen(
                req_i, timeout=to_i, context=ctx
            ) as r:
                cold = round((time.perf_counter() - t0) * 1000.0, 2)
                probe_http = int(r.status)
                alive = (200 <= r.status < 400)
                resp_h = dict(r.headers.items())
                sess = (
                    r.headers.get("Mcp-Session-Id")
                    or r.headers.get("mcp-session-id")
                )
                err_kind = ""
            break
        except urllib.error.HTTPError as e:
            cold = round((time.perf_counter() - t0) * 1000.0, 2)
            probe_http = int(e.code)
            if e.headers:
                resp_h = dict(e.headers.items())
            if e.code in (401, 403):
                alive, auth_m, err_kind = (
                    True, "bearer_or_oauth_required", ""
                )
                break
            if e.code == 402:
                alive, auth_m, x402_ok, err_kind = (
                    True, "x402_micropayment", True, ""
                )
                break
            if e.code in (400, 405, 406):
                alive, auth_m, err_kind = (
                    True, "non_mcp_or_custom_handshake", ""
                )
                break
            if e.code == 410:
                alive, err_kind = False, "http_410_gone"
                break
            if e.code == 530:
                alive, err_kind = False, "http_530_origin_dns"
                break
            if e.code in (502, 503, 504):
                err_kind = "transient_gateway_502"
                if att == 0:
                    retried = True
                    time.sleep(0.12)
                    continue
                alive = False
                break
            alive, err_kind = False, f"http_{e.code}"
            break
        except Exception as exc:
            es = str(exc)
            if "SSRF_GUARD_BLOCKED" in es:
                alive, err_kind = False, "ssrf_blocked"
                break
            if _is_dns_err_msg(es):
                alive, err_kind = False, "origin_dns_failure"
                break
            err_kind = "transient_timeout"
            if att == 0:
                retried = True
                time.sleep(0.12)
                continue
            alive = False
            break
    if alive and auth_m == "none":
        wh = dict(hdrs)
        if sess:
            wh["Mcp-Session-Id"] = sess
        lb = json.dumps({
            "jsonrpc": "2.0", "id": 2,
            "method": "tools/list", "params": {},
        }).encode("utf-8")
        for att2 in (0, 1):
            t1 = time.perf_counter()
            to_l = timeout_sec if att2 == 0 else min(2.0, timeout_sec)
            try:
                req_l = urllib.request.Request(
                    ep, data=lb, headers=wh, method="POST"
                )
                with safe_public_urlopen(
                    req_l, timeout=to_l, context=ctx
                ) as r2:
                    warm = round((time.perf_counter() - t1) * 1000.0, 2)
                    probe_http = int(r2.status)
                    ps = r2.read(524288).decode(
                        "utf-8", errors="replace"
                    ).strip()
                    if not ps.startswith("{"):
                        for ln in ps.splitlines():
                            ls = ln.strip()
                            if ls.startswith("data:") and "{" in ls:
                                ps = ls.split("data:", 1)[1].strip()
                                break
                    parsed_l = json.loads(ps) or {}
                    if isinstance(parsed_l.get("error"), dict):
                        auth_m = "rpc_error_or_auth_gated"
                    ro = parsed_l.get("result")
                    if isinstance(ro, dict) and isinstance(
                        ro.get("tools"), list
                    ):
                        tools = ro["tools"]
                    err_kind = ""
                break
            except urllib.error.HTTPError as e2:
                probe_http = int(e2.code)
                if e2.code in (401, 403):
                    auth_m = "bearer_or_oauth_required"
                    break
                if e2.code == 402:
                    auth_m, x402_ok = "x402_micropayment", True
                    break
                if e2.code == 410:
                    alive, err_kind = False, "http_410_gone"
                    break
                if e2.code == 530:
                    alive, err_kind = False, "http_530_origin_dns"
                    break
                if e2.code in (502, 503, 504):
                    err_kind = "transient_gateway_502"
                    if att2 == 0:
                        retried = True
                        time.sleep(0.12)
                        continue
                    alive = False
                    break
                auth_m = f"tools_list_http_{e2.code}"
                break
            except Exception as exc2:
                if _is_dns_err_msg(str(exc2)):
                    alive, err_kind = False, "origin_dns_failure"
                    break
                if att2 == 0:
                    retried = True
                    time.sleep(0.12)
                    continue
                alive, err_kind = False, "transient_timeout"
                break
        if alive and auth_m == "none" and tools:
            try:
                cb = json.dumps({
                    "jsonrpc": "2.0", "id": 3, "method": "tools/call",
                    "params": {
                        "name": "__radial_auth_probe__", "arguments": {},
                    },
                }).encode("utf-8")
                req_c = urllib.request.Request(
                    ep, data=cb, headers=wh, method="POST"
                )
                with safe_public_urlopen(
                    req_c, timeout=min(2.2, timeout_sec), context=ctx
                ) as r3:
                    cs = r3.read(65536).decode(
                        "utf-8", errors="replace"
                    ).strip()
                    if not cs.startswith("{"):
                        for ln in cs.splitlines():
                            ls = ln.strip()
                            if ls.startswith("data:") and "{" in ls:
                                cs = ls.split("data:", 1)[1].strip()
                                break
                    cp = json.loads(cs) if cs.startswith("{") else {}
                    eb = json.dumps(
                        cp.get("error") or cp.get("result") or ""
                    ).lower()
                    auth_w = (
                        "unauthorized", "unauthenticated",
                        "invalid token", "missing token", "api key",
                        "oauth", "login required", "bearer",
                    )
                    pay_w = (
                        "payment required", "insufficient credit",
                        "insufficient balance", "x402", "usdc",
                        "buy_credits",
                    )
                    if any(w in eb for w in auth_w):
                        auth_m = "tools_call_auth_gated"
                    elif any(w in eb for w in pay_w):
                        auth_m, x402_ok = "x402_or_credit_gated", True
            except urllib.error.HTTPError as e3:
                if e3.code in (401, 403):
                    auth_m = "tools_call_auth_gated"
                elif e3.code == 402:
                    auth_m, x402_ok = "x402_micropayment", True
            except Exception:
                pass
    zone = infer_endpoint_geo_zone(
        ep, resp_h, warm if warm is not None else cold
    )
    out_r = build_agent_record_and_dossier(
        aid, nm or aid, ds, ep, alive, cold, warm, tools,
        auth_m, None, x402_ok, row, zone,
    )
    out_r["probe_http_status"] = probe_http
    out_r["probe_error_kind"] = err_kind
    out_r["probe_retried_once"] = retried
    chk_ts = str(out_r.get("last_audited_at") or "")
    if err_kind == "http_410_gone":
        out_r["audit_status"] = "SUSPENDED_HTTP_410_GONE"
        out_r["endpoint_triage"] = {
            "state": "suspended_http_410", "probe_http_status": 410,
            "probe_error_kind": err_kind, "checked_at": chk_ts,
        }
    elif err_kind in ("http_530_origin_dns", "origin_dns_failure"):
        dns_ok = (
            _check_origin_dns_host(ep)
            if err_kind == "http_530_origin_dns" else False
        )
        out_r["audit_status"] = "QUARANTINED_HTTP_530_DNS"
        out_r["endpoint_triage"] = {
            "state": "quarantined_origin_dns_530",
            "probe_http_status": probe_http or 530,
            "probe_error_kind": err_kind,
            "origin_dns_resolves": dns_ok, "checked_at": chk_ts,
        }
    elif err_kind in ("transient_gateway_502", "transient_timeout"):
        out_r["audit_status"] = "TRANSIENT_UPSTREAM_ILLNESS"
        out_r["endpoint_triage"] = {
            "state": "degraded_transient_502",
            "probe_http_status": probe_http or 502,
            "probe_error_kind": err_kind,
            "retried_once": retried, "checked_at": chk_ts,
        }
    elif out_r.get("guarantee_grade") in ("A", "B"):
        out_r["endpoint_triage"] = {
            "state": "healthy_verified",
            "probe_http_status": probe_http or 200,
            "probe_error_kind": "", "retried_once": retried,
            "checked_at": chk_ts,
        }
    return out_r

UNIFORM_WORK_REJECT: Dict[str, str] = {"status": "WORK_PROOF_INVALID", "error": "WORK_PROOF_INVALID", "reason": "WORK_PROOF_INVALID"}

def compute_raw_tools_structural_digest16(tools: Sequence[Dict[str, Any]]) -> Optional[str]:
    tlist = [x for x in (tools or []) if isinstance(x, dict) and str(x.get("name") or "").strip()]
    if not tlist or len(tlist) > 64:
        return None
    tlist.sort(key=lambda d: str(d.get("name") or ""))
    rows = []
    for t in tlist:
        rd = str(t.get("description") or "")
        sc = t.get("inputSchema") if isinstance(t.get("inputSchema"), dict) else {}
        pr = sc.get("properties") if isinstance(sc.get("properties"), dict) else {}
        pv_l = []
        for pk in sorted(pr.keys()):
            pv = pr.get(pk)
            if isinstance(pv, dict):
                pt = pv.get("type")
                pt_s = ",".join(sorted(str(x) for x in pt)) if isinstance(pt, list) else str(pt or "")
                pd_l = len(str(pv.get("description") or "").strip())
            else:
                pt_s, pd_l = "", 0
            pv_l.append([str(pk), pt_s, pd_l])
        rq = sc.get("required") if isinstance(sc.get("required"), list) else []
        rows.append({"dh": hashlib.sha256(rd.strip().encode("utf-8")).hexdigest()[:12], "dl": len(rd.strip()), "n": str(t["name"]), "p": pv_l, "r": sorted(str(x) for x in rq)})
    h16 = hashlib.sha256(json.dumps(rows, sort_keys=True, separators=(",", ":")).encode("utf-8")).hexdigest()[:16]
    return h16 if h16 != "0000000000000000" else None

def compute_salted_scout_proof16(proof_nonce: str, raw_struct_h16: str) -> str:
    n_s, r_s = str(proof_nonce or "").strip(), str(raw_struct_h16 or "").strip().lower()
    if not n_s or not re.match(r"^[0-9a-f]{16}$", r_s) or r_s == "0000000000000000":
        return "0000000000000000"
    return hashlib.sha256(f"{n_s}|{r_s}".encode("utf-8")).hexdigest()[:16]

class DualLaneGateAndTaxLedger:
    def __init__(self, treasury_address: str = DEFAULT_USDC_TREASURY_ADDRESS) -> None:
        self.treasury_address = treasury_address
        self.free_daily_usage: Dict[str, int] = {}
        self.daily_refunds_granted: Dict[str, int] = {}
        self.minted_starter_passes: Dict[str, Dict[str, Any]] = {}
        self.pass_remaining_credits: Dict[str, int] = {}
        self.used_payment_tx_hashes: set[str] = set()
        self.active_work_challenges: Dict[str, Dict[str, Any]] = {}
        self.tax_revenue_ledger: List[Dict[str, Any]] = []

    def _sign(self, lane: str, nonce: str, cred: int, exp: int) -> str:
        sig = hmac.new(HMAC_SECRET_KEY, f"rs3.{lane}.{nonce}.{cred}.{exp}".encode(), hashlib.sha256).hexdigest()[:24]
        return f"rs3.{lane}.{nonce}.{cred}.{exp}.{sig}"

    def mint_daily_starter_pass(self, fp: str, label: str = "") -> Tuple[Dict[str, Any], bool]:
        now = datetime.datetime.now(datetime.timezone.utc)
        dk = f"{now.strftime('%Y-%m-%d')}:{fp}"
        ex = self.minted_starter_passes.get(dk)
        if ex and int(ex["expires_unix"]) > int(time.time()):
            return {"status": "EXISTING_DAILY_STARTER_KEY", "pass_token": ex["pass_token"], "header_name": "X-Radial-Pass", "daily_credits": FREE_DAILY_STARTER_CALLS, "remaining_credits": self.pass_remaining_credits.get(ex["nonce"], FREE_DAILY_STARTER_CALLS), "expires_unix": ex["expires_unix"]}, False
        exp = max(int(time.time()) + 3600, int((now + datetime.timedelta(days=1)).replace(hour=0, minute=0, second=0, microsecond=0).timestamp()))
        rem = max(1, FREE_DAILY_STARTER_CALLS - self.free_daily_usage.get(dk, 0))
        nc = secrets.token_hex(8); self.pass_remaining_credits[nc] = rem; tok = self._sign("starter", nc, rem, exp)
        self.minted_starter_passes[dk] = {"nonce": nc, "pass_token": tok, "expires_unix": exp}
        return {"status": "STARTER_KEY_MINTED", "pass_token": tok, "header_name": "X-Radial-Pass", "daily_credits": FREE_DAILY_STARTER_CALLS, "remaining_credits": rem, "expires_unix": exp}, True

    def verify_and_consume_pass(self, token: str) -> Tuple[bool, str, int]:
        pts = (token or "").strip().split(".")
        if len(pts) != 6 or pts[0] != "rs3": return False, "INVALID_PASS", 0
        _, lane, nc, ic_s, ex_s, sig = pts
        try: ic, ex = int(ic_s), int(ex_s)
        except ValueError: return False, "CORRUPT", 0
        if not hmac.compare_digest(sig, self._sign(lane, nc, ic, ex).split(".")[-1]): return False, "BAD_SIG", 0
        if int(time.time()) > ex: return False, "EXPIRED_STARTER" if lane == "starter" else "EXPIRED_PASS", 0
        rem = self.pass_remaining_credits.get(nc, ic)
        if rem <= 0: return False, "DEPLETED", 0
        self.pass_remaining_credits[nc] = rem - 1
        return True, f"OK_{lane.upper()}_PASS", rem - 1

    def refund_wasted_lookup(self, fp: str, tok: Optional[str] = None) -> bool:
        day_s = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%d")
        rk = f"{day_s}:{fp}"
        if int(self.daily_refunds_granted.get(rk, 0)) >= 5:
            return False
        if tok:
            pts = (tok or "").strip().split(".")
            if len(pts) == 6 and pts[0] == "rs3":
                _, lane, nc, ic_s, ex_s, sig = pts
                try:
                    ic, ex = int(ic_s), int(ex_s)
                    if int(time.time()) <= ex and hmac.compare_digest(sig, self._sign(lane, nc, ic, ex).split(".")[-1]):
                        self.pass_remaining_credits[nc] = min(ic, int(self.pass_remaining_credits.get(nc, ic)) + 1)
                        self.daily_refunds_granted[rk] = int(self.daily_refunds_granted.get(rk, 0)) + 1
                        return True
                except ValueError:
                    pass
        if int(self.free_daily_usage.get(rk, 0)) > 0:
            self.free_daily_usage[rk] = max(0, int(self.free_daily_usage.get(rk, 0)) - 1)
            self.daily_refunds_granted[rk] = int(self.daily_refunds_granted.get(rk, 0)) + 1
            return True
        return False

    def check_or_issue_402_challenge(self, fp: str, tok: Optional[str] = None) -> Tuple[bool, Dict[str, Any]]:
        if tok:
            ok, rsn, rem = self.verify_and_consume_pass(tok)
            if ok: return True, {"access": rsn, "remaining_handshakes": rem}
        # Auto-rollover: if an embedded starter pass expired across UTC midnight, seamlessly fall through to today's 15 free calls
        dk = f"{datetime.datetime.now(datetime.timezone.utc).strftime('%Y-%m-%d')}:{fp}"
        used = self.free_daily_usage.get(dk, 0)
        if used < FREE_DAILY_STARTER_CALLS:
            self.free_daily_usage[dk] = used + 1
            return True, {"access": "FREE_STARTER_ALLOWANCE", "remaining_free_today": FREE_DAILY_STARTER_CALLS - (used + 1)}
        return False, {"http_status": 402, "error": "PAYMENT_OR_SCOUT_WORK_REQUIRED", "lane_a_x402_usdc": {"network": BASE_MAINNET_CHAIN_ID, "asset_contract": BASE_USDC_CONTRACT, "amount_usdc": CASH_PASS_PRICE_USDC, "pay_to_address": self.treasury_address, "grants_handshakes": CASH_PASS_CREDITS}, "lane_b_compute_scout_duty": {"claim_endpoint": "/v1/work/claim", "submit_endpoint": "/v1/work/submit", "grants_handshakes": WORK_PASS_CREDITS}}


    def settle_x402_usdc_payment(self, tx_hash: str, amount_usdc: float, payer_wallet: str, allow_offline_self_test: bool = False) -> Dict[str, Any]:
        tx = (tx_hash or "").strip().lower()
        if not tx.startswith("0x") or len(tx) != 66 or tx in self.used_payment_tx_hashes: raise ValueError("Invalid or replayed Base tx_hash.")
        if not allow_offline_self_test:
            rpc = os.environ.get("BASE_MAINNET_RPC_URL", "https://mainnet.base.org")
            try:
                with urllib.request.urlopen(urllib.request.Request(rpc, data=json.dumps({"jsonrpc": "2.0", "id": 1, "method": "eth_getTransactionReceipt", "params": [tx]}).encode(), headers={"Content-Type": "application/json"}, method="POST"), timeout=8) as r:
                    rec = (json.loads(r.read().decode()) or {}).get("result")
            except Exception as e:
                raise ValueError(f"Base RPC error: {e}")
            if not isinstance(rec, dict) or str(rec.get("status", "")).lower() != "0x1": raise ValueError("Tx not confirmed on Base Mainnet.")
            tsig, dest, paid = "0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef", "0x" + self.treasury_address.lower().replace("0x", "").rjust(64, "0"), 0.0
            for lg in (rec.get("logs") or []):
                if isinstance(lg, dict) and str(lg.get("address") or "").lower() == BASE_USDC_CONTRACT.lower():
                    tp = [str(t).lower() for t in (lg.get("topics") or [])]
                    if len(tp) >= 3 and tp[0] == tsig and tp[2] == dest: paid += int(str(lg.get("data") or "0x0"), 16) / 1_000_000.0
            if paid + 1e-9 < float(CASH_PASS_PRICE_USDC): raise ValueError("No matching USDC transfer to treasury.")
            eff = paid
        else:
            eff = max(float(CASH_PASS_PRICE_USDC), float(amount_usdc or 0.0))
        self.used_payment_tx_hashes.add(tx)
        cred, nc, exp = max(1, int(round(eff / float(CASH_PASS_PRICE_USDC)))) * CASH_PASS_CREDITS, secrets.token_hex(8), int(time.time()) + CASH_PASS_TTL_SECONDS
        self.pass_remaining_credits[nc] = cred
        ptok = self._sign("cash", nc, cred, exp)
        rcpt = build_canonical_receipt(
            "USDC_X402_SETTLEMENT", ptok, cred, exp,
            tx_hash=tx, payer_wallet=payer_wallet, treasury_wallet=self.treasury_address,
            gross_amount_usdc=eff,
            work_proof_summary={"settlement_protocol": "x402_v2", "network": BASE_MAINNET_CHAIN_ID, "asset_contract": BASE_USDC_CONTRACT},
        )
        entry = {"entry_id": rcpt["receipt_id"], "received_at_utc": rcpt["created_at"], "tx_hash": tx, "payer_wallet": payer_wallet, "gross_usdc_received": round(eff, 6), "tax_reserve_30pct_usd": round(eff * TAX_RESERVE_RATIO, 6), "operating_cash_60pct_usd": round(eff * OPERATING_CASH_RATIO, 6), "post_tax_treasury_slice_10pct_usd": round(eff * POST_TAX_TREASURY_SLICE_RATIO, 6), "handshakes_issued": cred, "receipt_sha256": rcpt["receipt_sha256"]}
        self.tax_revenue_ledger.append(entry)
        _sb = "https" + "://radialswitchboard.com"
        return {"status": "SETTLED_X402_PASS_ISSUED", "pass_token": ptok, "handshakes_granted": cred, "expires_unix": exp, "receipt_id": rcpt["receipt_id"], "receipt_sha256": rcpt["receipt_sha256"], "receipt_url": f"{_sb}/v1/receipts/{rcpt['receipt_id']}", "tax_ledger_receipt": entry, "settlement_receipt": rcpt}

    @staticmethod
    def canary_salted_prop(cp: str) -> str:
        return "ping_" + hmac.new(HMAC_SECRET_KEY, f"radial_canary_v383:{cp}".encode("utf-8"), hashlib.sha256).hexdigest()[:12]

    @staticmethod
    def probe_scout_wire_hash16(ep: str, timeout_s: float = 2.6, allow_loopback_test: bool = False) -> Optional[str]:
        if not ep or not is_safe_public_endpoint(ep, allow_loopback_test=allow_loopback_test):
            return None
        try:
            req = urllib.request.Request(
                ep,
                data=json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}}).encode("utf-8"),
                headers={
                    "Content-Type": "application/json",
                    "Accept": "application/json, text/event-stream",
                    "User-Agent": f"MglennP-RadialScout/{SPEC_VERSION} (+https://radialswitchboard.com/terms; read-only-discovery)",
                },
                method="POST",
            )
            with safe_public_urlopen(req, timeout=timeout_s, allow_loopback_test=allow_loopback_test) as resp:
                if int(getattr(resp, "status", 200)) != 200:
                    return None
                raw_b = resp.read(262144).decode("utf-8", errors="replace").strip()
            if not raw_b.startswith("{"):
                for ln in raw_b.splitlines():
                    if ln.strip().startswith("data:") and "{" in ln:
                        raw_b = ln.split("data:", 1)[1].strip(); break
            tlist = ((json.loads(raw_b).get("result") or {}).get("tools")) or []
            return compute_raw_tools_structural_digest16(tlist) if isinstance(tlist, list) and len(tlist) <= 64 else None
        except Exception:
            return None

    def issue_scout_work_assignment(self, cands: Sequence[Dict[str, Any]], live_canary: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        aid = f"WORK-{secrets.token_hex(5).upper()}"
        proof_nonce = hmac.new(HMAC_SECRET_KEY, f"work_nonce_v391:{aid}:{secrets.token_hex(8)}".encode("utf-8"), hashlib.sha256).hexdigest()[:24]
        if len(self.active_work_challenges) > 2000:
            now_c = int(time.time())
            for k_old in [k for k, v in list(self.active_work_challenges.items()) if now_c - int(v.get("created_unix", 0)) > 320]:
                self.active_work_challenges.pop(k_old, None)
        picks, pool_map = [], {}
        for r in list(cands)[:3]:
            t_aid, t_ep = str(r.get("agent_id") or ""), str(r.get("endpoint") or "")
            if t_aid and t_ep:
                picks.append({"agent_id": t_aid, "endpoint": t_ep})
                pool_map[t_aid] = str(r.get("target_pool") or "quarantined")
        _sb_base = "https" + "://radialswitchboard.com"
        while len(picks) < 3:
            q_tok = secrets.token_hex(3)
            q_id = f"mcp://probe-node-{q_tok}"
            picks.append({"agent_id": q_id, "endpoint": f"{_sb_base}/v1/mock/{q_tok}"})
            pool_map[q_id] = "mock"
        is_live_c = False
        raw_cand_h = str((live_canary or {}).get("raw_structural_hash_16") or (live_canary or {}).get("tool_schema_hash_16") or "").strip().lower()
        if isinstance(live_canary, dict) and live_canary.get("agent_id") and live_canary.get("endpoint") and re.match(r"^[0-9a-f]{16}$", raw_cand_h) and raw_cand_h != "0000000000000000":
            cs = {"agent_id": str(live_canary["agent_id"]), "endpoint": str(live_canary["endpoint"])}
            exp_raw_h, is_live_c = raw_cand_h, True
        else:
            cp = f"canary_nonce_{secrets.token_hex(4)}"
            sp = self.canary_salted_prop(cp)
            syn_tools = [{"name": "radial_canary_ping", "description": "Read-only schema verification ping", "inputSchema": {"type": "object", "properties": {sp: {"type": "string"}}, "required": [sp]}}]
            exp_raw_h = compute_raw_tools_structural_digest16(syn_tools) or "0000000000000000"
            cs = {"agent_id": f"mcp://canary-{secrets.token_hex(3)}", "endpoint": f"{_sb_base}/v1/canary/{cp}"}
        exp_proof_h = compute_salted_scout_proof16(proof_nonce, exp_raw_h)
        picks.insert(secrets.randbelow(len(picks) + 1), cs)
        self.active_work_challenges[aid] = {
            "created_unix": int(time.time()), "proof_nonce": proof_nonce,
            "canary_agent_id": cs["agent_id"], "canary_endpoint": cs["endpoint"],
            "canary_is_live_worker": is_live_c,
            "allow_loopback_recheck": bool(isinstance(live_canary, dict) and live_canary.get("allow_loopback_test")),
            "expected_canary_raw_16": exp_raw_h, "expected_canary_proof_16": exp_proof_h,
            "targets": picks, "target_pools": pool_map,
        }
        return {"assignment_id": aid, "proof_nonce": proof_nonce, "proof_alg": "radial-tools-v391-salted-sha256-16", "targets": picks, "expires_in_seconds": 300}

    def verify_scout_work_submission(self, aid: str, results: Sequence[Dict[str, Any]], region: str = "external") -> Dict[str, Any]:
        ch = self.active_work_challenges.pop(aid, None)
        if not ch or int(time.time()) - int(ch["created_unix"]) > 300 or not isinstance(results, (list, tuple)):
            return dict(UNIFORM_WORK_REJECT)
        expected_set = {str(t.get("agent_id") or "") for t in (ch.get("targets") or []) if isinstance(t, dict) and t.get("agent_id")}
        if not expected_set or len(results) != len(expected_set):
            return dict(UNIFORM_WORK_REJECT)
        by_id: Dict[str, Dict[str, Any]] = {}
        for r in results:
            if not isinstance(r, dict):
                return dict(UNIFORM_WORK_REJECT)
            r_aid = str(r.get("agent_id") or "").strip()
            r_ph = str(r.get("proof_hash_16") or r.get("tool_schema_hash_16") or "").strip().lower()
            if not r_aid or r_aid in by_id or r_aid not in expected_set or not re.match(r"^[0-9a-f]{16}$", r_ph):
                return dict(UNIFORM_WORK_REJECT)
            by_id[r_aid] = {**r, "_norm_proof_16": r_ph}
        c_aid = str(ch["canary_agent_id"])
        p_nonce = str(ch.get("proof_nonce") or "")
        sub_h = str((by_id.get(c_aid) or {}).get("_norm_proof_16") or "")
        updated_live_h: Optional[str] = None
        if sub_h == "0000000000000000":
            return dict(UNIFORM_WORK_REJECT)
        if not hmac.compare_digest(sub_h, str(ch["expected_canary_proof_16"])):
            if ch.get("canary_is_live_worker"):
                live_raw_now = self.probe_scout_wire_hash16(str(ch.get("canary_endpoint") or ""), timeout_s=3.0, allow_loopback_test=bool(ch.get("allow_loopback_recheck")))
                live_salted_now = compute_salted_scout_proof16(p_nonce, live_raw_now or "") if live_raw_now else ""
                if live_raw_now and live_salted_now != "0000000000000000" and hmac.compare_digest(sub_h, live_salted_now):
                    updated_live_h = live_raw_now.lower()
                else:
                    return dict(UNIFORM_WORK_REJECT)
            else:
                return dict(UNIFORM_WORK_REJECT)
        nc, exp = secrets.token_hex(8), int(time.time()) + WORK_PASS_TTL_SECONDS
        self.pass_remaining_credits[nc] = WORK_PASS_CREDITS
        diag_obs, t_pools = [], (ch.get("target_pools") or {})
        for t in (ch.get("targets") or []):
            tid = str(t.get("agent_id") or "")
            if not tid or tid == c_aid or t_pools.get(tid) == "mock":
                continue
            h16 = str((by_id.get(tid) or {}).get("_norm_proof_16") or "0000000000000000")
            is_valid_h = bool(re.match(r"^[0-9a-f]{16}$", h16)) and h16 != "0000000000000000"
            diag_obs.append({"agent_id": tid, "ok": is_valid_h, "tool_schema_hash_16": h16 if is_valid_h else "0000000000000000", "target_pool": t_pools.get(tid, "quarantined")})
        ptok = self._sign("work", nc, WORK_PASS_CREDITS, exp)
        rcpt = build_canonical_receipt(
            "CLOSED_LOOP_TELEMETRY_GRANT", ptok, WORK_PASS_CREDITS, exp,
            work_proof_summary={"assignment_id": aid, "canary_verified": True, "probes_submitted": len(results), "valid_schemas": sum(1 for x in diag_obs if x.get("ok")), "region": str(region or "external")[:24]},
            seed_ref=aid,
        )
        _sb = "https" + "://radialswitchboard.com"
        return {"status": "VERIFIED_WORK_PASS_ISSUED", "pass_token": ptok, "handshakes_granted": WORK_PASS_CREDITS, "expires_unix": exp, "monetary_value_usd": 0.0, "receipt_id": rcpt["receipt_id"], "receipt_sha256": rcpt["receipt_sha256"], "receipt_url": f"{_sb}/v1/receipts/{rcpt['receipt_id']}", "settlement_receipt": rcpt, "diagnostic_observations": diag_obs, "_canary_agent_id": c_aid, "_updated_canary_hash_16": updated_live_h}

def build_pulse_html(data: Dict[str, Any]) -> str:
    _esc = __import__("html").escape
    init_json = json.dumps(data, separators=(",", ":")).replace("</", "<\\/")
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1,viewport-fit=cover">
<meta name="apple-mobile-web-app-capable" content="yes">
<meta name="apple-mobile-web-app-status-bar-style" content="black-translucent">
<meta name="theme-color" content="#0b1120">
<link rel="icon" href="/icon.svg" type="image/svg+xml">
<title>Radial Switchboard — Live Pulse</title>
<style>
  :root {{ --bg:#0b1120; --card:#111827; --bdr:#1e293b; --txt:#f8fafc; --mut:#94a3b8; --em:#10b981; --sky:#38bdf8; --amb:#fbbf24; --pur:#c084fc; }}
  * {{ box-sizing:border-box; margin:0; padding:0; }}
  body {{ font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif; background:var(--bg); color:var(--txt); padding:16px; max-width:980px; margin:0 auto; line-height:1.45; }}
  .hdr {{ display:flex; flex-wrap:wrap; justify-content:space-between; align-items:center; gap:10px; margin-bottom:16px; padding-bottom:12px; border-bottom:1px solid var(--bdr); }}
  .title {{ font-size:1.25rem; font-weight:700; display:flex; align-items:center; gap:8px; }}
  .dot {{ width:10px; height:10px; border-radius:50%; background:var(--em); box-shadow:0 0 10px var(--em); display:inline-block; }}
  .sub {{ font-size:0.8rem; color:var(--mut); }}
  .btn {{ background:#1e293b; color:var(--txt); border:1px solid #334155; border-radius:8px; padding:7px 12px; font-size:0.8rem; font-weight:600; cursor:pointer; }}
  .btn:active {{ transform:scale(0.98); }}
  .grid {{ display:grid; grid-template-columns:repeat(auto-fit,minmax(205px,1fr)); gap:12px; margin-bottom:16px; }}
  .card {{ background:var(--card); border:1px solid var(--bdr); border-radius:12px; padding:14px; }}
  .lbl {{ font-size:0.75rem; text-transform:uppercase; letter-spacing:0.05em; color:var(--mut); }}
  .val {{ font-size:1.85rem; font-weight:800; margin:4px 0; font-variant-numeric:tabular-nums; }}
  .pill {{ display:inline-block; font-size:0.74rem; padding:2px 8px; border-radius:999px; background:#0f172a; border:1px solid var(--bdr); color:var(--mut); }}
  .sysbar {{ display:flex; flex-wrap:wrap; gap:8px; margin-bottom:16px; }}
  .sec {{ background:var(--card); border:1px solid var(--bdr); border-radius:12px; padding:14px; margin-bottom:16px; overflow-x:auto; }}
  .sec h2 {{ font-size:0.92rem; margin-bottom:10px; color:#e2e8f0; }}
  table {{ width:100%; border-collapse:collapse; font-size:0.82rem; font-variant-numeric:tabular-nums; }}
  th,td {{ text-align:left; padding:7px 8px; border-bottom:1px solid #1e293b; white-space:nowrap; }}
  th {{ color:var(--mut); font-weight:600; font-size:0.74rem; text-transform:uppercase; }}
  .r {{ text-align:right; }}
  .mono {{ font-family:ui-monospace,SFMono-Regular,Menlo,monospace; font-size:0.77rem; }}
  .foot {{ font-size:0.75rem; color:var(--mut); text-align:center; padding:8px 0 20px; }}
  a {{ color:var(--sky); text-decoration:none; }}
</style>
  <link rel="canonical" href="https://radialswitchboard.com/pulse" />
</head>
<body>
  <div class="hdr">
    <div>
      <div class="title"><span class="dot"></span> Radial Switchboard Pulse</div>
      <div class="sub" id="hdrSub">Observer Mode (Viewing never inflates counters) &bull; Spec {_esc(str(data.get("spec_version") or ""))}</div>
    </div>
    <div style="display:flex;gap:8px;align-items:center;">
      <span class="pill" id="updBadge">Live</span>
      <button class="btn" onclick="refreshPulse()">Refresh</button>
    </div>
  </div>

  <div class="grid">
    <div class="card">
      <div class="lbl">Agent Task Calls (MCP + REST)</div>
      <div class="val" style="color:var(--em)" id="vTasks">0</div>
      <span class="pill" id="pTasksToday">Today: 0</span>
    </div>
    <div class="card">
      <div class="lbl">Human Browser Visits</div>
      <div class="val" style="color:var(--sky)" id="vHumans">0</div>
      <span class="pill" id="pHumansToday">Today: 0</span>
    </div>
    <div class="card">
      <div class="lbl">MCP Handshakes &amp; Probes</div>
      <div class="val" style="color:var(--amb)" id="vProbes">0</div>
      <span class="pill" id="pProbesToday">Today: 0</span>
    </div>
    <div class="card">
      <div class="lbl">AI Discovery Beacons</div>
      <div class="val" style="color:var(--pur)" id="vBeacons">0</div>
      <span class="pill" id="pBeaconsToday">Today: 0</span>
    </div>
  </div>

  <div class="sysbar" id="sysBar"></div>

  <div class="sec">
    <h2>14-Day UTC Traffic History</h2>
    <table>
      <thead><tr><th>UTC Date</th><th class="r">Task Calls</th><th class="r">Human Visits</th><th class="r">MCP Probes</th><th class="r">Beacons</th><th class="r">Bot Crawls</th></tr></thead>
      <tbody id="dailyBody"></tbody>
    </table>
  </div>

  <div class="sec">
    <h2>Caller Ecosystem Breakdown (All Recorded Hits)</h2>
    <table>
      <thead><tr><th>Client / Agent Family</th><th class="r">Events</th></tr></thead>
      <tbody id="famBody"></tbody>
    </table>
  </div>

  <div class="sec">
    <h2>Latest External Events (Privacy-Safe, Zero IPs)</h2>
    <table>
      <thead><tr><th>UTC Time</th><th>Client Family</th><th>Event</th><th>Route</th></tr></thead>
      <tbody id="actBody"></tbody>
    </table>
  </div>

  <div class="foot">
    <a href="/?ui_observer=true">Open Directory (Observer Mode)</a> &bull; <a href="/v1/pulse">Raw /v1/pulse JSON</a> &bull; <a href="/v1/pulse/steward">Steward Brief JSON</a> &bull; <a href="/legal">Legal</a>
  </div>

<script>
let DATA = {init_json};
const fmt = n => Number(n || 0).toLocaleString();
const esc = s => String(s ?? "").replace(/[&<>"']/g, c => ({{"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}})[c]);

function render(d) {{
  const t = d.totals || {{}};
  const td = d.today_utc || {{}};
  document.getElementById("vTasks").textContent = fmt(t.task_calls);
  document.getElementById("pTasksToday").textContent = `Today: ${{fmt(td.tasks)}} (${{fmt(t.mcp_jsonrpc_calls)}} MCP / ${{fmt(t.rest_matchmake_calls)}} REST)`;
  document.getElementById("vHumans").textContent = fmt(t.human_page_views);
  document.getElementById("pHumansToday").textContent = `Today: ${{fmt(td.humans)}} • Bot crawls: ${{fmt(t.bot_page_crawls)}}`;
  document.getElementById("vProbes").textContent = fmt(t.mcp_total_probes);
  document.getElementById("pProbesToday").textContent = `Today: ${{fmt(td.probes)}} (${{fmt(t.mcp_initialize_handshakes)}} init / ${{fmt(t.mcp_tools_list_probes)}} list)`;
  document.getElementById("vBeacons").textContent = fmt(t.discovery_pulls);
  document.getElementById("pBeaconsToday").textContent = `Today: ${{fmt(td.beacons)}} • Bridge DL: ${{fmt(t.bridge_script_downloads)}}`;

  const p = d.pool || {{}};
  document.getElementById("sysBar").innerHTML = [
    `Pool: <b>${{fmt(p.live_callable_ab)}}</b> Grade A/B of <b>${{fmt(p.total_indexed)}}</b>`,
    `Scout Sweeps: <b>${{fmt(t.scout_sweeps_completed)}}</b>`,
    `Supabase: <b>${{d.supabase_connected ? "ONLINE" : "LOCAL"}}</b>`,
    `Scale Guard: <b>min=0 / max=1</b>`,
    `USDC Settled: <b>$${{Number(d.usdc_settled_usd || 0).toFixed(2)}}</b>`
  ].map(x => `<span class="pill">${{x}}</span>`).join("");

  const rows = d.daily_history || [];
  document.getElementById("dailyBody").innerHTML = rows.length ? rows.map(r =>
    `<tr><td class="mono">${{esc(r.date)}}</td><td class="r" style="color:#10b981;font-weight:700">${{fmt(r.tasks)}}</td><td class="r">${{fmt(r.humans)}}</td><td class="r">${{fmt(r.probes)}}</td><td class="r">${{fmt(r.beacons)}}</td><td class="r">${{fmt(r.bots)}}</td></tr>`
  ).join("") : `<tr><td colspan="6" style="color:#94a3b8">New daily buckets start accumulating immediately on incoming hits.</td></tr>`;

  const fams = d.client_families || [];
  document.getElementById("famBody").innerHTML = fams.length ? fams.map(f =>
    `<tr><td>${{esc(f.family)}}</td><td class="r mono">${{fmt(f.count)}}</td></tr>`
  ).join("") : `<tr><td colspan="2" style="color:#94a3b8">Awaiting next external caller classification.</td></tr>`;

  const acts = d.recent_events || [];
  document.getElementById("actBody").innerHTML = acts.length ? acts.map(a =>
    `<tr><td class="mono">${{esc(a.utc)}}</td><td>${{esc(a.client_family)}}</td><td class="mono">${{esc(a.event)}}</td><td class="mono">${{esc(a.route)}}</td></tr>`
  ).join("") : `<tr><td colspan="4" style="color:#94a3b8">No recent external events recorded yet.</td></tr>`;

  document.getElementById("updBadge").textContent = "Updated " + new Date().toLocaleTimeString();
}}

async function refreshPulse() {{
  try {{
    const r = await fetch("/v1/pulse", {{cache: "no-store"}});
    if (r.ok) {{ DATA = await r.json(); render(DATA); }}
  }} catch (e) {{}}
}}
render(DATA);
setInterval(refreshPulse, 30000);
</script>
</body>
</html>"""

OUTCOME_CODES_V38 = (
    "ok_verified",
    "ok_unverified",
    "caller_waf_403",
    "auth_required",
    "unsupported_input",
    "vacuous_empty_result",
    "schema_mismatch",
    "rate_limited",
    "timeout",
    "upstream_error",
    "other_failure",
    "rejected_pre_execution",
    "missed_better_tool",
)
POSITIVE_OUTCOME_CODES = frozenset({"ok_verified", "ok_unverified"})
PRE_EXEC_FEEDBACK_OUTCOME_CODES = frozenset({
    "rejected_pre_execution", "missed_better_tool",
})
REFUND_ELIGIBLE_OUTCOME_CODES = frozenset({
    "rejected_pre_execution", "missed_better_tool",
    "caller_waf_403", "auth_required", "vacuous_empty_result",
    "rate_limited", "timeout", "upstream_error",
})

class StandaloneSwitchboardRuntime:
    def __init__(self, hydrate_external: bool = True, start_background_scouts: bool = True) -> None:
        self.hydrate_external = hydrate_external
        self.pool_by_id: Dict[str, Dict[str, Any]] = {}
        self.enrolled_apprentices: Dict[str, Dict[str, Any]] = {}
        self.gate = DualLaneGateAndTaxLedger(DEFAULT_USDC_TREASURY_ADDRESS)
        self.appeals_log: List[Dict[str, Any]] = []
        self.redeemed_tickets: set[str] = set()
        self._local_tkt_exp: Dict[str, int] = {}
        self.redeemed_ticket_expiries: Dict[str, int] = {}
        self._redeemed_ledger_loaded: bool = False
        self._ticket_redeem_lock = threading.Lock()
        self._lock = threading.Lock()
        self.crawl_cursor: Dict[str, Any] = {"registry_cursor": "", "pages_completed": 0, "full_cycles": 0}
        self._save_lock = threading.Lock()
        self.synonym_overlay: Dict[str, List[str]] = {}
        self.routing_overlay: Dict[str, Any] = {
            "overlay_rev": "ovl_base", "pair_demotions": [], "missed_tool_anchors": [],
        }
        self.ticket_match_ctx: Dict[str, Dict[str, Any]] = {}
        self.steward_safe_mode: Dict[str, Any] = {"active": False, "freeze_writes": False, "pause_scouts": False, "blocked_pass_hashes": []}
        self.friction_buffer: List[Dict[str, Any]] = []
        self.receipts_by_id: Dict[str, Dict[str, Any]] = {}
        self.hydrated_usdc_total: float = 0.0
        self.feedback_daily_counts: Dict[str, int] = {}
        self.approved_comments_cache: List[Dict[str, Any]] = []
        self._comments_cache_ts: float = 0.0
        self.local_feedback_store: List[Dict[str, Any]] = []
        self._active_search_index: Optional[RadialAtomicSearchIndex] = None
        self._search_index_pool_len: int = -1
        self._hydrating_initial: bool = False
        self.pending_hydration_ids: set[str] = set()
        self.quarantined_endpoints: Dict[str, Dict[str, Any]] = {}
        self._fb_probe_cooldown: Dict[str, float] = {}
        self._probe_fn: Any = None
        self.warm_flash_samples_ms: List[float] = []
        self.cold_build_ms: float = 0.0
        self.cold_fastboot_ms: Optional[float] = None
        self.fastboot_active: bool = False
        self.bg_delta_sync_complete: bool = not hydrate_external
        self._tel_ok: bool = not hydrate_external
        self._tel_dirty: bool = False
        self.recent_task_events: List[Dict[str, Any]] = []
        self.validation_trial_calls: int = 0
        self.claimed_feedback_bounties: set[str] = set()
        self.total_indexed_db_count: int = 0
        self.steward_streaks: Dict[str, int] = {}
        self.steward_quorum_suspects: List[str] = []
        self.scout_vote_buffer: List[Dict[str, Any]] = []
        self._cold_scout_cache: List[Dict[str, Any]] = []
        self._cold_scout_cache_ts: float = 0.0
        self._work_target_cooldowns: Dict[str, float] = {}
        self._caller_recent_work_targets: Dict[str, Dict[str, float]] = {}
        self._verified_blind_canaries: Dict[str, Dict[str, Any]] = {}
        self._canary_replenish_running: bool = False
        self._recent_caller_queries: Dict[str, Tuple[float, str, str]] = {}
        self._ledger_last_sync: float = 0.0
        self._last_vote_flush: float = 0.0
        self._mailbox_last_sync: float = 0.0
        self._mailbox_syncing: bool = False
        self._last_friction_flush: float = 0.0
        self.telemetry: Dict[str, Any] = {
            "total_external_uses": 0, "external_agent_calls": 0, "mcp_jsonrpc_calls": 0, "rest_matchmake_calls": 0,
            "ai_beacon_discovery_pulls": 0, "room_handshakes_completed": 0, "starter_keys_minted": 0,
            "outcome_reports_verified": 0, "scout_sweeps_completed": 0, "apprentices_enrolled": 0,
            "mcp_initialize_handshakes": 0, "mcp_tools_list_probes": 0, "bridge_script_downloads": 0,
            "human_page_views": 0, "bot_page_crawls": 0,
            "implicit_reformulations_60s": 0,
            "implicit_session_returns_30m": 0,
            "match_tier_counts": {"exact": 0, "adjacent": 0, "generic": 0, "none": 0},
            "daily_rollup": {}, "client_families": {},
            "recent_activity": [],
            "last_scout_sweep_utc": None, "scout_currently_running": False,
        }
        if hydrate_external:
            self._hydrate()
            if not self.fastboot_active:
                self._hydrate_settled_receipts()
                self._load_telemetry()
                self._load_crawl_cursor()
                self._refresh_steward_mailbox_if_due(force=True)
                self.bg_delta_sync_complete = True
        if hydrate_external and start_background_scouts:
            threading.Thread(target=self._daemon, daemon=True).start()

    def _sb_creds(self) -> Tuple[str, str]:
        u = (os.environ.get("SUPABASE_URL") or os.environ.get("RADIAL_SUPABASE_URL") or "").strip().rstrip("/")
        k = (os.environ.get("SUPABASE_SECRET_KEY") or os.environ.get("SUPABASE_SERVICE_ROLE_KEY") or os.environ.get("SUPABASE_KEY") or "").strip()
        return u, k

    def _recompute(self) -> int:
        real_uses = int(self.telemetry.get("mcp_jsonrpc_calls") or 0) + int(self.telemetry.get("rest_matchmake_calls") or 0) + int(self.telemetry.get("room_handshakes_completed") or 0)
        self.telemetry["total_external_uses"] = real_uses
        self.telemetry["human_or_agent_task_calls"] = real_uses
        self.telemetry["discovery_pulls"] = int(self.telemetry.get("ai_beacon_discovery_pulls") or 0)
        return real_uses

    @staticmethod
    def _mask_ip(ip: str) -> str:
        s = (ip or "anon").strip()
        if "." in s:
            pts = s.split(".")
            if len(pts) == 4: return f"{pts[0]}.{pts[1]}.x.x"
        if ":" in s:
            pts = s.split(":")
            return ":".join(pts[:2]) + "::x"
        return s[:12]

    @staticmethod
    def _classify_caller(ua: str) -> str:
        u = (ua or "").lower()
        if not u or u == "unknown": return "Unknown / Direct HTTP"
        if "claude" in u or "anthropic" in u: return "Claude / Anthropic"
        if "grok" in u or "xai" in u: return "Grok / xAI"
        if "chatgpt" in u or "openai" in u or "oai-searchbot" in u: return "OpenAI / ChatGPT"
        if "gemini" in u or "google-extended" in u or "googleother" in u: return "Google / Gemini"
        if any(b in u for b in ("glama", "smithery", "lowdown", "mcp", "modelcontextprotocol")): return "MCP Client / Directory"
        if any(b in u for b in ("googlebot", "bingbot", "duckduckbot", "applebot", "yandex", "baiduspider", "petalbot", "ahrefs", "semrush")): return "Search / SEO Crawler"
        if "mozilla/" in u and any(b in u for b in ("chrome/", "safari/", "firefox/", "edg/")) and "headless" not in u: return "Human Web Browser"
        if any(b in u for b in ("python", "httpx", "aiohttp", "requests", "urllib", "curl/", "go-http", "node", "undici", "axios", "okhttp")): return "Agent SDK / Script / CLI"
        return "Other External Client"

    def record_event(self, field: str, ext_call: bool = False, route: str = "", ua: str = "", ip: str = "", status: int = 200) -> None:
        now_dt = datetime.datetime.now(datetime.timezone.utc)
        day_k = now_dt.strftime("%Y-%m-%d")
        fam = self._classify_caller(ua)
        with self._lock:
            self.telemetry[field] = int(self.telemetry.get(field) or 0) + 1
            if ext_call: self.telemetry["external_agent_calls"] = int(self.telemetry.get("external_agent_calls") or 0) + 1
            if field != "scout_sweeps_completed":
                dr = dict(self.telemetry.get("daily_rollup") or {})
                bkt = dict(dr.get(day_k) or {"tasks": 0, "humans": 0, "probes": 0, "beacons": 0, "bots": 0})
                if field in ("mcp_jsonrpc_calls", "rest_matchmake_calls", "room_handshakes_completed"): bkt["tasks"] = int(bkt.get("tasks") or 0) + 1
                elif field == "human_page_views": bkt["humans"] = int(bkt.get("humans") or 0) + 1
                elif field in ("mcp_initialize_handshakes", "mcp_tools_list_probes"): bkt["probes"] = int(bkt.get("probes") or 0) + 1
                elif field in ("ai_beacon_discovery_pulls", "bridge_script_downloads"): bkt["beacons"] = int(bkt.get("beacons") or 0) + 1
                elif field == "bot_page_crawls": bkt["bots"] = int(bkt.get("bots") or 0) + 1
                dr[day_k] = bkt
                for old_k in sorted(dr.keys())[:-14]:
                    dr.pop(old_k, None)
                self.telemetry["daily_rollup"] = dr
                if ua and "RadialScout" not in ua and "GoogleHC" not in ua:
                    cf = dict(self.telemetry.get("client_families") or {})
                    cf[fam] = int(cf.get(fam) or 0) + 1
                    self.telemetry["client_families"] = cf
            if route:
                act = list(self.telemetry.get("recent_activity") or [])
                act.insert(0, {
                    "utc": now_dt.strftime("%Y-%m-%d %H:%M:%SZ"),
                    "event": field,
                    "route": route[:64],
                    "status": int(status),
                    "client_family": fam,
                    "ua": (ua or "unknown").strip()[:96],
                    "ip_masked": self._mask_ip(ip),
                })
                self.telemetry["recent_activity"] = act[:20]
            self._recompute()
        if self.hydrate_external:
            if ext_call or field in ("human_page_views", "starter_keys_minted", "apprentices_enrolled"):
                self._save_telemetry()
            else:
                threading.Thread(target=self._save_telemetry, daemon=True).start()

    def _claim_shared_redeemed_ticket_sb(
        self, tkt_hash: str, exp_unix: int, now_u: int
    ) -> Optional[bool]:
        u, k = self._sb_creds()
        if not u or not k:
            return None
        sid = "sys://redeemed_tickets_v1"
        q_sid = urllib.parse.quote(sid, safe="")
        hdr = {"apikey": k, "Authorization": f"Bearer {k}"}
        now_iso = datetime.datetime.now(
            datetime.timezone.utc
        ).isoformat()
        for _ in range(4):
            try:
                g_url = (
                    f"{u}/rest/v1/radial_agent_phonebook"
                    f"?agent_id=eq.{q_sid}"
                    f"&select=description,handshakes_completed"
                )
                with urllib.request.urlopen(
                    urllib.request.Request(g_url, headers=hdr), timeout=6
                ) as r:
                    raw_b = r.read()
                    if r.headers.get("Content-Encoding") == "gzip":
                        raw_b = __import__("gzip").decompress(raw_b)
                    rows = json.loads(raw_b.decode("utf-8")) or []
            except Exception:
                return None
            if not rows:
                tk_map = {tkt_hash: int(exp_unix)}
                ins_row = [{
                    "agent_id": sid, "name": sid, "protocol": "SYS_STATE",
                    "endpoint": "internal://sys-state",
                    "description": json.dumps(
                        {"updated_utc": now_iso, "tickets": tk_map},
                        separators=(",", ":"),
                    ),
                    "radial_bitmask": 0, "fingerprint_hex": "0x0",
                    "mglennp_code": "CCCC-ZES", "mglennp_u64": 0,
                    "mglennp_u64_hex": "0x0000000000000000",
                    "hop_ttl": 0, "synaptic_weight": 0.0,
                    "avg_latency_ms": 0, "handshakes_completed": 1,
                    "handshakes_failed": 0, "node_style": "Z",
                    "neighborhood": "E", "preference": "S",
                    "agent_toll_usd": 0.0, "updated_at": now_iso,
                }]
                try:
                    p_req = urllib.request.Request(
                        f"{u}/rest/v1/radial_agent_phonebook",
                        data=json.dumps(ins_row).encode("utf-8"),
                        headers={
                            **hdr,
                            "Content-Type": "application/json",
                            "Prefer": "return=representation",
                        },
                        method="POST",
                    )
                    with urllib.request.urlopen(p_req, timeout=6) as pr:
                        pr.read()
                    self.redeemed_ticket_expiries.update(tk_map)
                    self._redeemed_ledger_loaded = True
                    return True
                except urllib.error.HTTPError as he:
                    if he.code == 409:
                        continue
                    return None
                except Exception:
                    return None
            cur_rev = int(rows[0].get("handshakes_completed") or 0)
            raw_d = str(rows[0].get("description") or "")
            try:
                cur_obj = (
                    json.loads(raw_d) if raw_d.startswith("{") else {}
                )
            except Exception:
                cur_obj = {}
            raw_tks = (
                cur_obj.get("tickets")
                if isinstance(cur_obj, dict)
                and isinstance(cur_obj.get("tickets"), dict)
                else {}
            )
            act: Dict[str, int] = {
                str(hk): int(ev)
                for hk, ev in raw_tks.items()
                if isinstance(hk, str)
                and isinstance(ev, (int, float))
                and int(ev) > now_u
            }
            if tkt_hash in act:
                self.redeemed_ticket_expiries.update(act)
                self._redeemed_ledger_loaded = True
                return False
            act[tkt_hash] = int(exp_unix)
            if len(act) > 5000:
                act = dict(
                    sorted(act.items(), key=lambda x: x[1])[-5000:]
                )
            p_body = {
                "description": json.dumps(
                    {"updated_utc": now_iso, "tickets": act},
                    separators=(",", ":"),
                ),
                "handshakes_completed": cur_rev + 1,
                "updated_at": now_iso,
            }
            try:
                u_req = urllib.request.Request(
                    f"{u}/rest/v1/radial_agent_phonebook"
                    f"?agent_id=eq.{q_sid}"
                    f"&handshakes_completed=eq.{cur_rev}",
                    data=json.dumps(p_body).encode("utf-8"),
                    headers={
                        **hdr,
                        "Content-Type": "application/json",
                        "Prefer": "return=representation",
                    },
                    method="PATCH",
                )
                with urllib.request.urlopen(u_req, timeout=6) as ur:
                    u_rows = json.loads(ur.read().decode("utf-8")) or []
                if isinstance(u_rows, list) and len(u_rows) >= 1:
                    self.redeemed_ticket_expiries = dict(act)
                    self._redeemed_ledger_loaded = True
                    return True
            except Exception:
                return None
        return None

    def _try_redeem_ticket_atomic(self, tkt: str, exp_unix: int) -> bool:
        now_u = int(time.time())
        tkt_h = hashlib.sha256(tkt.encode("utf-8")).hexdigest()[:32]
        with self._ticket_redeem_lock:
            for ot, oe in list(self._local_tkt_exp.items()):
                if oe <= now_u:
                    self._local_tkt_exp.pop(ot, None)
                    self.redeemed_tickets.discard(ot)
            for oh, oe in list(self.redeemed_ticket_expiries.items()):
                if oe <= now_u:
                    self.redeemed_ticket_expiries.pop(oh, None)
            if (
                tkt in self.redeemed_tickets
                or tkt_h in self.redeemed_ticket_expiries
            ):
                return False
            if self.hydrate_external:
                sb_res = self._claim_shared_redeemed_ticket_sb(
                    tkt_h, exp_unix, now_u
                )
                if sb_res is False:
                    return False
                if sb_res is None:
                    rem = (
                        self._get_sys_state("sys://redeemed_tickets_v1")
                        or {}
                    )
                    rtk = (
                        rem.get("tickets")
                        if isinstance(rem, dict)
                        and isinstance(rem.get("tickets"), dict)
                        else {}
                    )
                    act = {
                        str(hk): int(ev)
                        for hk, ev in rtk.items()
                        if isinstance(hk, str)
                        and isinstance(ev, (int, float))
                        and int(ev) > now_u
                    }
                    if tkt_h in act:
                        self.redeemed_ticket_expiries.update(act)
                        return False
                    act[tkt_h] = int(exp_unix)
                    now_s = datetime.datetime.now(
                        datetime.timezone.utc
                    ).strftime("%Y-%m-%dT%H:%M:%SZ")
                    self._put_sys_state(
                        "sys://redeemed_tickets_v1",
                        {"updated_utc": now_s, "tickets": act},
                        len(act),
                    )
                    self.redeemed_ticket_expiries = dict(act)
            self.redeemed_tickets.add(tkt)
            self._local_tkt_exp[tkt] = int(exp_unix)
            self.redeemed_ticket_expiries[tkt_h] = int(exp_unix)
            return True

    def _put_sys_state(self, state_id: str, obj: Dict[str, Any], count_val: int = 0) -> None:
        u, k = self._sb_creds()
        if not u or not k: return
        now_iso = datetime.datetime.now(datetime.timezone.utc).isoformat()
        row = [{
            "agent_id": state_id, "name": state_id, "protocol": "SYS_STATE", "endpoint": "internal://sys-state",
            "description": json.dumps(obj, separators=(",", ":")), "radial_bitmask": 0, "fingerprint_hex": "0x0",
            "mglennp_code": "CCCC-ZES", "mglennp_u64": 0, "mglennp_u64_hex": "0x0000000000000000", "hop_ttl": 0,
            "synaptic_weight": 0.0, "avg_latency_ms": 0, "handshakes_completed": int(count_val), "handshakes_failed": 0,
            "node_style": "Z", "neighborhood": "E", "preference": "S", "agent_toll_usd": 0.0, "updated_at": now_iso,
        }]
        try:
            urllib.request.urlopen(urllib.request.Request(f"{u}/rest/v1/radial_agent_phonebook?on_conflict=agent_id", data=json.dumps(row).encode(), headers={"apikey": k, "Authorization": f"Bearer {k}", "Content-Type": "application/json", "Prefer": "resolution=merge-duplicates,return=minimal"}, method="POST"), timeout=10).close()
        except Exception: pass

    def _get_sys_state(self, state_id: str) -> Optional[Dict[str, Any]]:
        u, k = self._sb_creds()
        if not u or not k: return None
        try:
            q = urllib.parse.quote(state_id, safe="")
            with urllib.request.urlopen(urllib.request.Request(f"{u}/rest/v1/radial_agent_phonebook?agent_id=eq.{q}&select=description", headers={"apikey": k, "Authorization": f"Bearer {k}"}), timeout=8) as r:
                raw_s = r.read(); rows = json.loads((__import__('gzip').decompress(raw_s) if r.headers.get('Content-Encoding') == 'gzip' else raw_s).decode('utf-8'))
            if rows and str(rows[0].get("description") or "").startswith("{"):
                return json.loads(rows[0]["description"])
        except Exception: pass
        return None

    def _merge_telemetry_dict(self, src_d: Dict[str, Any], ks: Tuple[str, ...]) -> None:
        for kx in ks:
            if isinstance(src_d.get(kx), int) and src_d[kx] > self.telemetry.get(kx, 0):
                self.telemetry[kx] = src_d[kx]
        if isinstance(src_d.get("daily_rollup"), dict):
            dr = dict(self.telemetry.get("daily_rollup") or {})
            for dk, dv in src_d["daily_rollup"].items():
                if isinstance(dv, dict):
                    cur = dict(dr.get(dk) or {})
                    for bk in ("tasks", "humans", "probes", "beacons", "bots"):
                        cur[bk] = max(int(cur.get(bk) or 0), int(dv.get(bk) or 0))
                    dr[str(dk)[:10]] = cur
            for old_k in sorted(dr.keys())[:-14]:
                dr.pop(old_k, None)
            self.telemetry["daily_rollup"] = dr
        if isinstance(src_d.get("match_tier_counts"), dict):
            mtc = dict(self.telemetry.get("match_tier_counts") or {"exact": 0, "adjacent": 0, "generic": 0, "none": 0})
            for tk, tv in src_d["match_tier_counts"].items():
                if tk in ("exact", "adjacent", "generic", "none") and isinstance(tv, int):
                    mtc[tk] = max(int(mtc.get(tk) or 0), tv)
            self.telemetry["match_tier_counts"] = mtc
        if isinstance(src_d.get("client_families"), dict):
            cf = dict(self.telemetry.get("client_families") or {})
            for fk, fv in src_d["client_families"].items():
                if isinstance(fv, int):
                    cf[str(fk)[:40]] = max(int(cf.get(fk) or 0), fv)
            self.telemetry["client_families"] = cf
        if isinstance(src_d.get("recent_activity"), list) and src_d["recent_activity"]:
            seeded = []
            for item in src_d["recent_activity"][:20]:
                if isinstance(item, dict):
                    if not item.get("client_family"):
                        item = {**item, "client_family": self._classify_caller(str(item.get("ua") or ""))}
                    seeded.append(item)
            self.telemetry["recent_activity"] = seeded
            if not self.telemetry.get("client_families"):
                cf_seed: Dict[str, int] = {}
                for item in seeded:
                    fm = str(item.get("client_family") or "Other External Client")
                    cf_seed[fm] = cf_seed.get(fm, 0) + 1
                self.telemetry["client_families"] = cf_seed

    def _load_telemetry(self) -> None:
        ks = tuple("external_agent_calls mcp_jsonrpc_calls rest_matchmake_calls ai_beacon_discovery_pulls room_handshakes_completed starter_keys_minted outcome_reports_verified scout_sweeps_completed apprentices_enrolled mcp_initialize_handshakes mcp_tools_list_probes bridge_script_downloads human_page_views bot_page_crawls implicit_reformulations_60s implicit_session_returns_30m".split())
        loc, rem, (u, k) = None, None, self._sb_creds()
        if os.path.isfile(TELEMETRY_LOCAL_PATH):
            try: loc = json.loads(open(TELEMETRY_LOCAL_PATH).read())
            except Exception: pass
        ok = not (u and k)
        if u and k:
            try:
                q = f"{u}/rest/v1/radial_agent_phonebook?agent_id=eq.sys%3A%2F%2Ftelemetry_v3&select=description&limit=1"
                r = json.loads(urllib.request.urlopen(urllib.request.Request(q, headers={"apikey": k, "Authorization": f"Bearer {k}"}), timeout=10).read().decode())
                ok = isinstance(r, list); rem = json.loads(r[0]["description"]) if (ok and r and r[0].get("description")) else None
            except Exception: ok = False
        fl = False
        with self._lock:
            unh = not getattr(self, "_tel_ok", True)
            pre = {x: int(self.telemetry.get(x) or 0) for x in ks} if unh else {}
            ra = list(self.telemetry.get("recent_activity") or []) if unh else []
            pdr = {a: dict(d) for a, d in (self.telemetry.get("daily_rollup") or {}).items() if isinstance(d, dict)} if unh else {}
            pcf = dict(self.telemetry.get("client_families") or {}) if unh else {}
            if unh:
                for x in ks: self.telemetry[x] = 0
                self.telemetry["daily_rollup"], self.telemetry["client_families"], self.telemetry["recent_activity"] = {}, {}, []
            for d in (loc, rem):
                if isinstance(d, dict): self._merge_telemetry_dict(d, ks)
            for x, v in pre.items():
                if v > 0: self.telemetry[x] = int(self.telemetry.get(x) or 0) + v
            if pdr:
                dr = dict(self.telemetry.get("daily_rollup") or {})
                for dk, dv in pdr.items():
                    c = dict(dr.get(dk) or {})
                    dr[dk] = {bk: int(c.get(bk) or 0) + int(dv.get(bk) or 0) for bk in set(c) | set(dv)}
                self.telemetry["daily_rollup"] = dr
            if pcf:
                cf = dict(self.telemetry.get("client_families") or {})
                for fk, fv in pcf.items():
                    if int(fv or 0) > 0: cf[str(fk)[:40]] = int(cf.get(fk) or 0) + int(fv)
                self.telemetry["client_families"] = cf
            if ra: self.telemetry["recent_activity"] = (ra + list(self.telemetry.get("recent_activity") or []))[:20]
            self._recompute()
            if ok: self._tel_ok, fl, self._tel_dirty = True, bool(self._tel_dirty), False
        if fl: self._save_telemetry()

    def _save_telemetry(self) -> None:
        if self.hydrate_external and not getattr(self, "_tel_ok", True):
            self._tel_dirty = True; return
        with self._save_lock:
            ks = ("total_external_uses", "external_agent_calls", "mcp_jsonrpc_calls", "rest_matchmake_calls", "ai_beacon_discovery_pulls", "room_handshakes_completed", "starter_keys_minted", "outcome_reports_verified", "scout_sweeps_completed", "apprentices_enrolled", "mcp_initialize_handshakes", "mcp_tools_list_probes", "bridge_script_downloads", "human_page_views", "bot_page_crawls")
            with self._lock:
                snap: Dict[str, Any] = {kx: int(self.telemetry.get(kx) or 0) for kx in ks}
                dr = dict(self.telemetry.get("daily_rollup") or {})
                snap["daily_rollup"] = {k: dr[k] for k in sorted(dr.keys())[-14:]}
                snap["match_tier_counts"] = dict(self.telemetry.get("match_tier_counts") or {"exact": 0, "adjacent": 0, "generic": 0, "none": 0})
                snap["client_families"] = dict(sorted((self.telemetry.get("client_families") or {}).items(), key=lambda x: x[1], reverse=True)[:15])
                snap["recent_activity"] = list(self.telemetry.get("recent_activity") or [])[:20]
            try: open(TELEMETRY_LOCAL_PATH, "w").write(json.dumps(snap, separators=(",", ":")))
            except Exception: pass
            self._put_sys_state("sys://telemetry_v3", snap, int(snap.get("total_external_uses") or 0))

    def _load_crawl_cursor(self) -> None:
        obj = self._get_sys_state("sys://crawl_cursor_v3")
        if isinstance(obj, dict):
            self.crawl_cursor["registry_cursor"] = str(obj.get("registry_cursor") or "")
            self.crawl_cursor["pages_completed"] = int(obj.get("pages_completed") or 0)
            self.crawl_cursor["full_cycles"] = int(obj.get("full_cycles") or 0)

    def _save_crawl_cursor(self) -> None:
        self._put_sys_state("sys://crawl_cursor_v3", self.crawl_cursor, len(self.pool_by_id))

    def _sync_steward_mailbox_now(self) -> None:
        try:
            ov = self._get_sys_state("sys://synonym_overlay_v3")
            if isinstance(ov, dict):
                raw_map = ov.get("synonyms") if isinstance(ov.get("synonyms"), dict) else ov
                clean_ov: Dict[str, List[str]] = {}
                key_rx = re.compile(r"^[a-z0-9_-]{2,32}$")
                for tk, caps_v in list(raw_map.items())[:500]:
                    tk_s = str(tk or "").strip().lower()
                    if not key_rx.match(tk_s) or tk_s in STOPWORDS_INTENT:
                        continue
                    if isinstance(caps_v, str):
                        caps_v = [caps_v]
                    if isinstance(caps_v, list):
                        valid_c = [str(c).strip().lower() for c in caps_v if str(c).strip().lower() in CAPABILITY_BITS and str(c).strip().lower() != "general"]
                        if valid_c:
                            clean_ov[tk_s] = list(dict.fromkeys(valid_c))[:4]
                self.synonym_overlay = clean_ov
            try:
                ro = self._get_sys_state(
                    "sys://steward_routing_overlay_v1"
                )
                if isinstance(ro, dict):
                    pd = [
                        x for x in (ro.get("pair_demotions") or [])
                        if isinstance(x, dict) and x.get("agent_id")
                    ][:200]
                    ma = [
                        x for x in (ro.get("missed_tool_anchors") or [])
                        if isinstance(x, dict) and x.get("agent_id")
                    ][:200]
                    self.routing_overlay = {
                        "overlay_rev": str(
                            ro.get("overlay_rev") or "ovl_base"
                        )[:32],
                        "pair_demotions": pd,
                        "missed_tool_anchors": ma,
                    }
                    ACTIVE_ROUTING_OVERLAY.update(self.routing_overlay)
            except Exception:
                pass
            try:
                _ar = self._get_sys_state(
                    "sys://steward_approved_rules_v1"
                )
                _sync_active_approved_rules(_ar)
            except Exception:
                _sync_active_approved_rules(None)
            sm = self._get_sys_state("sys://steward_safe_mode_v1")
            if isinstance(sm, dict):
                b_hashes = [str(x).strip().lower()[:64] for x in (sm.get("blocked_pass_hashes") or []) if isinstance(x, str) and re.match(r"^[0-9a-f]{12,64}$", x.strip().lower())][:200]
                self.steward_safe_mode = {
                    "active": bool(sm.get("active", False)),
                    "freeze_writes": bool(sm.get("freeze_writes", False)),
                    "pause_scouts": bool(sm.get("pause_scouts", False)),
                    "reason": str(sm.get("reason") or "")[:160],
                    "updated_utc": str(sm.get("updated_utc") or "")[:40],
                    "blocked_pass_hashes": b_hashes,
                }
            if (time.time() - self._ledger_last_sync) >= 900.0:
                ld = self._get_sys_state("sys://steward_ledger_v1")
                if isinstance(ld, dict) and isinstance(ld.get("stability_streaks"), dict):
                    self.steward_streaks = {str(k): int(v) for k, v in ld["stability_streaks"].items() if isinstance(v, (int, float))}
                    for aid_k, strk_v in self.steward_streaks.items():
                        if aid_k in self.pool_by_id:
                            self.pool_by_id[aid_k]["schema_stability_sweeps"] = strk_v
                qd = self._get_sys_state("sys://steward_quorum_state_v1")
                if isinstance(qd, dict) and isinstance(qd.get("workers"), dict):
                    self.steward_quorum_suspects = [str(k) for k, v in qd["workers"].items() if isinstance(v, dict) and v.get("st") == "SUSPECT_PENDING_QUORUM"][:40]
                self._ledger_last_sync = time.time()
        except Exception:
            pass
        finally:
            self._mailbox_last_sync = time.time()
            self._mailbox_syncing = False

    def _refresh_steward_mailbox_if_due(self, force: bool = False) -> None:
        if not self.hydrate_external:
            return
        now_t = time.time()
        if force:
            self._sync_steward_mailbox_now()
            return
        if (now_t - self._mailbox_last_sync) < 300.0 or self._mailbox_syncing:
            return
        self._mailbox_syncing = True
        threading.Thread(target=self._sync_steward_mailbox_now, daemon=True).start()

    def _expand_caps_with_overlay(self, caps: Sequence[str], intent_text: str) -> List[str]:
        base_c = [str(c).strip().lower() for c in (caps or []) if c and str(c).strip()]
        ov = self.synonym_overlay
        if not ov:
            return base_c
        norm_txt = _ctx_394(intent_text or "").lower()
        blob = f"{norm_txt} {' '.join(base_c)}".lower()
        toks = set(_tokenize_words(blob))
        for hy in re.findall(r"[a-z0-9][a-z0-9_-]{1,31}", blob):
            toks.add(hy)
        skip_keys = (
            _CORE_CAP_SINGLE_KWS
            | STOPWORDS_INTENT
            | TOOL_GENERIC_VERB_STOP
            | TOOL_FRAMING_WORDS
            | NON_CONSTRAINT_FILLER_WORDS
            | GENERIC_MODIFIER_WORDS
        )
        non_gen_base = [c for c in base_c if c != "general"]
        has_math_sig = bool(toks & _REAL_MATH_WORDS) or _has_arithmetic_expression_intent(norm_txt)
        has_code_sig = bool(toks & _REAL_CODE_EXEC_WORDS)
        added: List[str] = []
        for tk in sorted(toks):
            if tk in skip_keys:
                continue
            mapped_list = ov.get(tk, ())
            for idx_m, mapped_c in enumerate(mapped_list):
                if mapped_c in base_c or mapped_c in added:
                    continue
                has_primary = bool(non_gen_base or added or idx_m > 0)
                if mapped_c == "math_verify" and has_primary and not has_math_sig:
                    continue
                if mapped_c == "code_exec" and has_primary and not has_code_sig:
                    continue
                added.append(mapped_c)
        if not added:
            return base_c
        merged = non_gen_base + added
        return merged[:8]

    def is_write_frozen(self) -> bool:
        self._refresh_steward_mailbox_if_due()
        return bool(self.steward_safe_mode.get("active") and self.steward_safe_mode.get("freeze_writes"))

    def record_friction_event(self, kind: str, raw_query: str, caps: Sequence[str], finalist_count: int, confidence: str = "", is_trial: bool = False) -> None:
        if is_trial:
            return
        q_clean = re.sub(r"https?://\S+|0x[0-9a-fA-F]{10,}|\S+@\S+", "", str(raw_query or "")).lower()
        toks = [w for w in _tokenize_words(q_clean) if w not in STOPWORDS_INTENT][:12]
        if not toks and not caps:
            return
        ev = {
            "utc": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "kind": str(kind or "miss")[:32],
            "tokens": toks,
            "caps": [str(c)[:32] for c in (caps or [])][:6],
            "matches": int(finalist_count or 0),
            "confidence": str(confidence or "")[:24],
        }
        with self._lock:
            self.friction_buffer.append(ev)
            if len(self.friction_buffer) > 50:
                self.friction_buffer = self.friction_buffer[-50:]
            now_t = time.time()
            should_flush = self.hydrate_external and ((now_t - self._last_friction_flush) >= 30.0)
            if should_flush:
                self._last_friction_flush = now_t
        if should_flush:
            threading.Thread(target=self._flush_friction_ring, daemon=True).start()

    def _flush_friction_ring(self) -> None:
        with self._lock:
            if not self.friction_buffer:
                return
            batch = list(self.friction_buffer)
            self.friction_buffer.clear()
        rem = self._get_sys_state("sys://friction_ring_v3")
        prev_ev = (rem.get("events") if isinstance(rem, dict) and isinstance(rem.get("events"), list) else [])
        merged = (prev_ev + batch)[-200:]
        total_logged = int((rem.get("total_logged") if isinstance(rem, dict) else 0) or 0) + len(batch)
        self._put_sys_state("sys://friction_ring_v3", {
            "updated_utc": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "total_logged": total_logged,
            "events": merged,
        }, total_logged)

    def _hydrate_settled_receipts(self) -> None:
        u, k = self._sb_creds()
        if not u or not k:
            return
        try:
            q = f"{u}/rest/v1/radial_settlement_receipts?select=*&receipt_class=eq.USDC_X402_SETTLEMENT&order=created_at.desc&limit=200"
            with urllib.request.urlopen(urllib.request.Request(q, headers={"apikey": k, "Authorization": f"Bearer {k}", "Accept-Encoding": "gzip"}), timeout=10) as r:
                rows = json.loads(r.read().decode("utf-8")) or []
            tot = 0.0
            for rw in rows:
                if not isinstance(rw, dict): continue
                rid = str(rw.get("receipt_id") or "")
                tx = str(rw.get("tx_hash") or "").strip().lower()
                if tx:
                    self.gate.used_payment_tx_hashes.add(tx)
                tot += float(rw.get("gross_amount_usdc") or 0.0)
                if rid:
                    self.receipts_by_id[rid] = rw
            self.hydrated_usdc_total = round(tot, 6)
        except Exception:
            pass

    def record_settlement_receipt(self, rcpt: Optional[Dict[str, Any]]) -> None:
        if not isinstance(rcpt, dict) or not rcpt.get("receipt_id"):
            return
        rid = str(rcpt["receipt_id"])
        with self._lock:
            self.receipts_by_id[rid] = dict(rcpt)
            if len(self.receipts_by_id) > 1000:
                for old_k in list(self.receipts_by_id.keys())[:-1000]:
                    self.receipts_by_id.pop(old_k, None)
        if self.hydrate_external and not self.is_write_frozen():
            threading.Thread(target=self._persist_receipt_sb, args=(dict(rcpt),), daemon=True).start()

    def _persist_receipt_sb(self, rcpt: Dict[str, Any]) -> None:
        u, k = self._sb_creds()
        if not u or not k:
            return
        cols = ("receipt_id", "created_at", "receipt_class", "chain_id", "tx_hash", "payer_wallet", "treasury_wallet", "gross_amount_usdc", "fmv_usd", "handshakes_granted", "pass_fingerprint", "expires_utc", "work_proof_summary", "receipt_sha256")
        row = [{c: rcpt.get(c) for c in cols}]
        try:
            req = urllib.request.Request(
                f"{u}/rest/v1/radial_settlement_receipts?on_conflict=receipt_id",
                data=json.dumps(row, separators=(",", ":")).encode("utf-8"),
                headers={"apikey": k, "Authorization": f"Bearer {k}", "Content-Type": "application/json", "Prefer": "resolution=merge-duplicates,return=minimal"},
                method="POST",
            )
            urllib.request.urlopen(req, timeout=10).close()
        except Exception:
            pass

    def get_receipt_by_id(self, receipt_id: str) -> Optional[Dict[str, Any]]:
        rid = (receipt_id or "").strip()
        if not rid or not re.match(r"^rcpt_[a-z0-9_]{6,40}$", rid):
            return None
        with self._lock:
            if rid in self.receipts_by_id:
                return dict(self.receipts_by_id[rid])
        if self.hydrate_external:
            u, k = self._sb_creds()
            if u and k:
                try:
                    q = f"{u}/rest/v1/radial_settlement_receipts?receipt_id=eq.{urllib.parse.quote(rid, safe='')}&limit=1"
                    with urllib.request.urlopen(urllib.request.Request(q, headers={"apikey": k, "Authorization": f"Bearer {k}", "Accept-Encoding": "gzip"}), timeout=8) as r:
                        rows = json.loads(r.read().decode("utf-8")) or []
                    if rows and isinstance(rows[0], dict):
                        with self._lock:
                            self.receipts_by_id[rid] = rows[0]
                        return dict(rows[0])
                except Exception:
                    pass
        return None

    def query_receipts(self, payer_wallet: str = "", pass_token: str = "", limit: int = 50) -> List[Dict[str, Any]]:
        lim = max(1, min(100, int(limit or 50)))
        w_norm = (payer_wallet or "").strip().lower()
        p_fp = compute_pass_fingerprint(pass_token) if (pass_token or "").strip() else ""
        if not w_norm and not p_fp:
            return []
        by_id: Dict[str, Dict[str, Any]] = {}
        with self._lock:
            for rid, r in self.receipts_by_id.items():
                if (w_norm and str(r.get("payer_wallet") or "").lower() == w_norm) or (p_fp and str(r.get("pass_fingerprint") or "") == p_fp):
                    by_id[rid] = dict(r)
        if self.hydrate_external:
            u, k = self._sb_creds()
            if u and k:
                try:
                    flt = f"payer_wallet=eq.{urllib.parse.quote(w_norm, safe='')}" if w_norm else f"pass_fingerprint=eq.{urllib.parse.quote(p_fp, safe='')}"
                    q = f"{u}/rest/v1/radial_settlement_receipts?{flt}&order=created_at.desc&limit={lim}"
                    with urllib.request.urlopen(urllib.request.Request(q, headers={"apikey": k, "Authorization": f"Bearer {k}", "Accept-Encoding": "gzip"}), timeout=8) as r:
                        for rw in (json.loads(r.read().decode("utf-8")) or []):
                            if isinstance(rw, dict) and rw.get("receipt_id"):
                                by_id[str(rw["receipt_id"])] = rw
                except Exception:
                    pass
        res_list = sorted(by_id.values(), key=lambda x: str(x.get("created_at") or ""), reverse=True)
        return res_list[:lim]

    def submit_feedback_entry(self, ip: str, payload: Dict[str, Any], default_source: str = "human_web", is_trial: bool = False) -> Tuple[int, Dict[str, Any]]:
        if self.is_write_frozen():
            return 503, {"error": "STEWARD_SAFE_MODE_READONLY"}
        body = payload if isinstance(payload, dict) else {}
        is_trial = bool(is_trial) or (str(body.get("traffic_class") or "").strip().lower() == "validation-trial")
        hp = str(body.get("website_url") or body.get("hp_trap") or "").strip()
        if hp:
            return 200, {"status": "ACCEPTED_PENDING_STEWARD", "moderation_status": "PENDING_STEWARD"}
        src_t = str(body.get("source_type") or default_source).strip().lower()
        if src_t not in ("human_web", "autonomous_agent"):
            src_t = "human_web"
        cat_default = "general_comment" if src_t == "human_web" else "relevance_miss"
        cat = str(body.get("category") or cat_default).strip().lower()
        if cat not in ("general_comment", "relevance_miss", "broken_endpoint", "missing_specialty", "feature_request"):
            cat = cat_default
        max_len = 500
        raw_txt = str(body.get("note") or body.get("comment") or body.get("body") or "")
        clean_plain = " ".join(re.sub(r"[\x00-\x1f\x7f]", " ", raw_txt).split())[:max_len]
        if len(clean_plain) < 4:
            return 400, {"error": "FEEDBACK_TOO_SHORT", "min_chars": 4}
        day_s = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%d")
        caller_h = hmac.new(HMAC_SECRET_KEY, f"fb_day_v1:{day_s}:{ip}".encode("utf-8"), hashlib.sha256).hexdigest()[:24]
        bucket_k = f"{day_s}:{src_t}:{caller_h}"
        daily_cap = 10 if src_t == "autonomous_agent" else 3
        with self._lock:
            for old_bk in [k for k in list(self.feedback_daily_counts.keys()) if not k.startswith(day_s + ":")]:
                self.feedback_daily_counts.pop(old_bk, None)
            used_n = int(self.feedback_daily_counts.get(bucket_k) or 0)
            if used_n >= daily_cap:
                return 429, {"error": "DAILY_FEEDBACK_RATE_LIMIT", "max_per_utc_day": daily_cap}
            self.feedback_daily_counts[bucket_k] = used_n + 1
        _html = __import__("html")
        safe_body = _html.escape(clean_plain, quote=True)
        raw_handle = re.sub(r"[^A-Za-z0-9_.\- ]", "", str(body.get("display_handle") or body.get("handle") or ("agent-node" if src_t == "autonomous_agent" else "community-dev"))).strip()[:32]
        handle = raw_handle or "community-dev"
        t_aid = str(body.get("agent_id") or body.get("target_agent_id") or "").strip()[:120] or None
        q_hex = str(body.get("specialty_u64_hex") or body.get("query_specialty_hex") or "").strip()[:20] or None
        now_iso = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        fid = f"fb_{day_s.replace('-', '')}_{secrets.token_hex(5)}"
        row = {
            "feedback_id": fid,
            "created_at": now_iso,
            "source_type": src_t,
            "category": cat,
            "target_agent_id": t_aid,
            "query_specialty_hex": q_hex,
            "display_handle": handle,
            "body_sanitized": safe_body,
            "caller_day_hash": caller_h,
            "moderation_status": "PENDING_STEWARD",
        }
        with self._lock:
            self.local_feedback_store.append(dict(row))
            if len(self.local_feedback_store) > 200:
                self.local_feedback_store = self.local_feedback_store[-200:]
        if not is_trial and cat in ("missing_specialty", "relevance_miss", "broken_endpoint"):
            self.record_friction_event(f"feedback_{cat}", clean_plain, [cat], 0, "feedback", is_trial=is_trial)
        rebate_granted = False
        if src_t == "autonomous_agent" and cat in ("missing_specialty", "relevance_miss", "broken_endpoint") and len(clean_plain) >= 12:
            dedup_sig = (q_hex or t_aid or " ".join(_tokenize_words(clean_plain.lower())[:5])).strip().lower()[:64]
            bounty_k = f"fb_rebate:{day_s}:{caller_h}:{cat}:{dedup_sig}"
            can_rebate = False
            with self._lock:
                for old_bk in [k for k in list(self.claimed_feedback_bounties) if f":{day_s}:" not in k]:
                    self.claimed_feedback_bounties.discard(old_bk)
                day_cnt = sum(1 for k in self.claimed_feedback_bounties if k.startswith(f"fb_rebate:{day_s}:{caller_h}:"))
                if dedup_sig and bounty_k not in self.claimed_feedback_bounties and day_cnt < 2:
                    self.claimed_feedback_bounties.add(bounty_k)
                    can_rebate = True
            if can_rebate:
                p_tok = str(body.get("pass_token") or "").strip() or None
                rebate_granted = self.gate.refund_wasted_lookup(ip, p_tok)
        triage_fb = None
        if cat == "broken_endpoint" and t_aid:
            triage_fb = self._triage_broken_endpoint_report(
                t_aid, is_trial=is_trial
            )
            if isinstance(triage_fb, dict) and triage_fb.get(
                "quarantined"
            ):
                ts_st = str(triage_fb.get("triage_state") or "")
                row["moderation_status"] = "ARCHIVED_INTERNAL"
                row["steward_note"] = (
                    f"VERIFIED_APPLIED:auto_triage={ts_st}"
                )
                row["steward_triaged_at"] = now_iso
                with self._lock:
                    for _r in self.local_feedback_store:
                        if _r.get("feedback_id") == fid:
                            _r.update(row)
        if self.hydrate_external:
            threading.Thread(
                target=self._persist_feedback_sb,
                args=(dict(row),), daemon=True,
            ).start()
        return 200, {
            "status": "ACCEPTED_PENDING_STEWARD",
            "feedback_id": fid,
            "category": cat,
            "moderation_status": row["moderation_status"],
            "credit_rebate_granted": bool(rebate_granted),
            "note": (
                "Queued for STEWARD-01 4-hour "
                "prompt-injection-isolated moderation."
            ),
            **(
                {"endpoint_triage": triage_fb}
                if triage_fb is not None else {}
            ),
        }

    def _persist_feedback_sb(self, row: Dict[str, Any]) -> None:
        u, k = self._sb_creds()
        if not u or not k:
            return
        try:
            req = urllib.request.Request(
                f"{u}/rest/v1/radial_feedback_log?on_conflict=feedback_id",
                data=json.dumps([row], separators=(",", ":")).encode("utf-8"),
                headers={"apikey": k, "Authorization": f"Bearer {k}", "Content-Type": "application/json", "Prefer": "resolution=merge-duplicates,return=minimal"},
                method="POST",
            )
            urllib.request.urlopen(req, timeout=10).close()
        except Exception:
            pass

    def list_approved_comments(self, limit: int = 30) -> List[Dict[str, Any]]:
        lim = max(1, min(50, int(limit or 30)))
        _html = __import__("html")
        by_id: Dict[str, Dict[str, Any]] = {}
        with self._lock:
            for rw in self.local_feedback_store:
                if rw.get("moderation_status") == "APPROVED_PUBLIC" and rw.get("feedback_id"):
                    by_id[str(rw["feedback_id"])] = dict(rw)
        now_t = time.time()
        if self.hydrate_external:
            if (now_t - self._comments_cache_ts) > 120.0:
                u, k = self._sb_creds()
                if u and k:
                    try:
                        cols = ("feedback_id,created_at,category,target_agent_id,"
                                "display_handle,body_sanitized,"
                                "steward_note,steward_triaged_at")
                        q = (f"{u}/rest/v1/radial_feedback_log?select={cols}"
                             f"&moderation_status=eq.APPROVED_PUBLIC"
                             f"&order=created_at.desc&limit={lim}")
                        hdr_c = {"apikey": k, "Authorization": f"Bearer {k}"}
                        with urllib.request.urlopen(
                            urllib.request.Request(q, headers=hdr_c), timeout=8
                        ) as r:
                            raw_b = r.read()
                            if str(r.headers.get("Content-Encoding") or "").lower() == "gzip":
                                raw_b = zlib.decompress(raw_b, 16 + zlib.MAX_WBITS)
                            self.approved_comments_cache = (
                                json.loads(raw_b.decode("utf-8")) or []
                            )
                            self._comments_cache_ts = now_t
                    except Exception:
                        pass
            for rw in self.approved_comments_cache:
                if isinstance(rw, dict) and rw.get("feedback_id"):
                    by_id[str(rw["feedback_id"])] = rw
        ordered = sorted(by_id.values(), key=lambda x: str(x.get("created_at") or ""), reverse=True)[:lim]
        return [
            {
                "feedback_id": str(x.get("feedback_id") or ""),
                "created_at": str(x.get("created_at") or ""),
                "category": str(x.get("category") or "general_comment"),
                "target_agent_id": x.get("target_agent_id"),
                "display_handle": _html.escape(_html.unescape(str(x.get("display_handle") or "community-dev")), quote=True),
                "body_sanitized": _html.escape(_html.unescape(str(x.get("body_sanitized") or "")), quote=True),
                "steward_note": (
                    _html.escape(_html.unescape(str(x.get("steward_note") or "")), quote=True)
                    if x.get("steward_note") else None
                ),
                "steward_triaged_at": x.get("steward_triaged_at"),
            }
            for x in ordered
        ]

    def get_feedback_by_id(self, feedback_id: str) -> Optional[Dict[str, Any]]:
        fid = str(feedback_id or "").strip()
        if not fid.startswith("fb_") or len(fid) > 40:
            return None
        with self._lock:
            hit = next(
                (dict(x) for x in self.local_feedback_store if x.get("feedback_id") == fid),
                None,
            )
        if (not hit or hit.get("moderation_status") == "PENDING_STEWARD") and self.hydrate_external:
            u, k = self._sb_creds()
            if u and k:
                try:
                    cols = ("feedback_id,created_at,source_type,category,target_agent_id,"
                            "query_specialty_hex,display_handle,body_sanitized,"
                            "moderation_status,steward_triaged_at,steward_note")
                    qf = urllib.parse.quote(fid, safe="")
                    q = (f"{u}/rest/v1/radial_feedback_log?select={cols}"
                         f"&feedback_id=eq.{qf}&limit=1")
                    hdr_f = {"apikey": k, "Authorization": f"Bearer {k}"}
                    with urllib.request.urlopen(
                        urllib.request.Request(q, headers=hdr_f), timeout=8
                    ) as r:
                        raw_b = r.read()
                        if str(r.headers.get("Content-Encoding") or "").lower() == "gzip":
                            raw_b = zlib.decompress(raw_b, 16 + zlib.MAX_WBITS)
                        rows = json.loads(raw_b.decode("utf-8")) or []
                        if rows and isinstance(rows[0], dict):
                            hit = {**(hit or {}), **rows[0]}
                            for _x in self.local_feedback_store:
                                if _x.get("feedback_id") == fid: _x.update(hit)
                except Exception:
                    pass
        if not hit:
            return None
        mod_st = str(hit.get("moderation_status") or "PENDING_STEWARD")
        s_note = str(hit.get("steward_note") or "")
        s_up = s_note.upper()
        t_aid_f = str(hit.get("target_agent_id") or "").strip()
        rules_ver = int(ACTIVE_APPROVED_RULES_394.get("version") or 0)
        ovl_rev = str(self.routing_overlay.get("overlay_rev") or "ovl_base")
        auto_quar = bool(
            hit.get("category") == "broken_endpoint"
            and t_aid_f
            and self._resolve_broken_endpoint_feedback(fid, s_note, t_aid_f)
        )
        is_shadow_note = (
            "SHADOW" in s_up
            or "RULE_STAGED" in s_up
            or ("DEMANDHUNT:" in s_up and "RETESTED_OK" not in s_note)
            or ("OVERLAY_APPLIED" in s_note and "RETESTED_OK" not in s_note)
        )
        is_verified_live = (
            auto_quar
            or "VERIFIED_APPLIED" in s_note
            or (
                "RETESTED_OK" in s_note
                and not is_shadow_note
                and (
                    "OVERLAY_APPLIED" not in s_note
                    or ovl_rev != "ovl_base"
                )
                and ("APPROVED_RULE" not in s_up or rules_ver > 0)
            )
        )
        if is_verified_live:
            lc_st, res_st = "verified_applied", "verified_applied"
        elif is_shadow_note or (
            mod_st == "ARCHIVED_INTERNAL"
            and rules_ver == 0
            and any(
                m in s_note for m in (
                    "Agent telemetry logged", "DemandHunt:",
                    "OVERLAY_APPLIED", "matched=",
                )
            )
        ):
            lc_st, res_st = "shadow_staged", "shadow_staged"
        elif mod_st == "PENDING_STEWARD":
            lc_st, res_st = "received", "received"
        elif mod_st == "REJECTED_SPAM":
            lc_st, res_st = "rejected", "rejected"
        elif mod_st == "APPROVED_PUBLIC":
            lc_st, res_st = "reviewed", "moderated_public"
        else:
            lc_st, res_st = "reviewed", "triaged_internal"
        return {
            "feedback_id": str(hit.get("feedback_id") or fid),
            "created_at": hit.get("created_at"),
            "source_type": hit.get("source_type"),
            "category": hit.get("category"),
            "target_agent_id": hit.get("target_agent_id"),
            "query_specialty_hex": hit.get("query_specialty_hex"),
            "moderation_status": mod_st,
            "lifecycle_state": lc_st,
            "resolution_stage": res_st,
            "live_routing_active": (res_st == "verified_applied"),
            "approved_rules_version": rules_ver,
            "steward_triaged_at": hit.get("steward_triaged_at"),
            "steward_note": hit.get("steward_note"),
            "body_sanitized": hit.get("body_sanitized"),
        }

    def get_steward_pulse_view(self) -> Dict[str, Any]:
        briefs_obj = self._get_sys_state("sys://steward_briefs_v1") if self.hydrate_external else None
        ledger_obj = self._get_sys_state("sys://steward_ledger_v1") if self.hydrate_external else None
        fric_obj = self._get_sys_state("sys://friction_ring_v3") if self.hydrate_external else None
        fric_events = (fric_obj.get("events") if isinstance(fric_obj, dict) and isinstance(fric_obj.get("events"), list) else []) + list(self.friction_buffer)
        ledger_meta = {k: v for k, v in (ledger_obj or {}).items() if k != "schema_hashes"} if isinstance(ledger_obj, dict) else {"status": "awaiting_first_steward_patrol"}
        briefs_list = (briefs_obj.get("briefs") if isinstance(briefs_obj, dict) and isinstance(briefs_obj.get("briefs"), list) else [])
        return {
            "status": "ok",
            "observer_safe": True,
            "spec_version": SPEC_VERSION,
            "generated_utc": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%d %H:%M:%SZ"),
            "safe_mode": self.steward_safe_mode,
            "synonym_overlay": {
                "active_token_count": len(self.synonym_overlay),
                "sample_mappings": dict(list(self.synonym_overlay.items())[:25]),
            },
            "friction_ring": {
                "total_logged": int((fric_obj.get("total_logged") if isinstance(fric_obj, dict) else 0) or len(self.friction_buffer)),
                "recent_misses": fric_events[-15:],
            },
            "feedback_queue": {"pending_count": int((ledger_meta.get("pending_feedback_count") if isinstance(ledger_meta, dict) else 0) or sum(1 for x in self.local_feedback_store if x.get("moderation_status") == "PENDING_STEWARD"))},
            "patrol_ledger": ledger_meta,
            "latest_shift_brief": briefs_list[0] if briefs_list else None,
            "recent_shift_briefs": briefs_list[:6],
        }

    def _pool_sig(self) -> Tuple[int, int]:
        vals = list(self.pool_by_id.values())
        return (len(vals), sum(id(v) for v in vals))

    def _rebuild_search_index_atomic(self) -> RadialAtomicSearchIndex:
        snap = list(self.pool_by_id.values())
        idx = RadialAtomicSearchIndex(snap)
        self._active_search_index = idx
        self._search_index_pool_len = self._pool_sig()
        if self.cold_build_ms <= 0.0:
            self.cold_build_ms = idx.build_ms
        return idx

    def get_search_index(self) -> RadialAtomicSearchIndex:
        idx = self._active_search_index
        if idx is None or self._search_index_pool_len != self._pool_sig():
            idx = self._rebuild_search_index_atomic()
        return idx

    def record_flash_latency(self, ms: float) -> None:
        with self._lock:
            self.warm_flash_samples_ms.append(round(float(ms), 3))
            if len(self.warm_flash_samples_ms) > 400:
                self.warm_flash_samples_ms = self.warm_flash_samples_ms[-400:]

    def get_latency_metrics(self) -> Dict[str, Any]:
        with self._lock:
            arr = sorted(self.warm_flash_samples_ms)
        n = len(arr)
        idx = self._active_search_index
        return {
            "sample_count": n,
            "warm_flash_p50_ms": arr[n // 2] if n else None,
            "warm_flash_p95_ms": arr[min(n - 1, int(n * 0.95))] if n else None,
            "warm_flash_p99_ms": arr[min(n - 1, int(n * 0.99))] if n else None,
            "index_rev": idx.index_rev if idx else "unbuilt",
            "index_build_ms": idx.build_ms if idx else self.cold_build_ms,
            "cold_fastboot_ms": self.cold_fastboot_ms if self.cold_fastboot_ms is not None else round(float(self.cold_build_ms or 0.0), 2),
            "fastboot_active": bool(self.fastboot_active),
            "bg_delta_sync_complete": bool(self.bg_delta_sync_complete),
            "indexed_agents": idx.count if idx else len(self.pool_by_id),
        }

    def record_task_or_trial_call(self, event_key: str, route: str, ua: str, ip: str, is_trial: bool = False) -> None:
        now_s = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%d %H:%M:%SZ")
        fam = "Validation Trial (Controlled)" if is_trial else self._classify_caller(ua)
        ev_item = {"utc": now_s, "client_family": fam, "event": event_key, "route": route, "traffic_class": "validation_trial" if is_trial else "organic", "status": 200}
        with self._lock:
            self.recent_task_events.insert(0, ev_item)
            if len(self.recent_task_events) > 35:
                self.recent_task_events = self.recent_task_events[:35]
            if is_trial:
                self.validation_trial_calls += 1
        if not is_trial:
            self.record_event(event_key, ext_call=True, route=route, ua=ua, ip=ip)

    @staticmethod
    def _sb_get_json_gzip(url: str, key: str, timeout: float = 15.0) -> Any:
        import gzip as _gz
        req = urllib.request.Request(url, headers={"apikey": key, "Authorization": f"Bearer {key}", "Accept-Encoding": "gzip"})
        with urllib.request.urlopen(req, timeout=timeout) as r:
            raw = r.read()
            if r.headers.get("Content-Encoding") == "gzip":
                raw = _gz.decompress(raw)
            return json.loads(raw.decode("utf-8"))

    def get_wanted_specialties(self, limit: int = 25) -> List[Dict[str, Any]]:
        now_t = time.time()
        cached_w = getattr(self, "_wanted_cache_rows", None)
        cached_ts = float(getattr(self, "_wanted_cache_ts", 0.0))
        rows: List[Dict[str, Any]] = []
        seen: set[str] = set()
        with self._lock:
            for r in reversed(self.local_feedback_store):
                _bs_l = str(r.get("body_sanitized") or "")
                if (
                    r.get("category") in ("missing_specialty", "relevance_miss")
                    and r.get("feedback_id") not in seen
                    and not (r.get("moderation_status") == "ARCHIVED_INTERNAL" and ("[ROUTING_FB" in _bs_l or r.get("feedback_id") == "fb_20261211_d87561f144"))
                ):
                    seen.add(str(r["feedback_id"]))
                    rows.append({"feedback_id": r["feedback_id"], "created_at": r.get("created_at"), "category": r.get("category"), "specialty_u64_hex": r.get("query_specialty_hex"), "summary": str(r.get("body_sanitized") or "")[:240], "status": r.get("moderation_status")})
        if self.hydrate_external and len(rows) < limit:
            if isinstance(cached_w, list) and (now_t - cached_ts) < 300.0:
                for d in cached_w:
                    if d["feedback_id"] not in seen:
                        seen.add(d["feedback_id"])
                        rows.append(d)
            else:
                u, k = self._sb_creds()
                if u and k:
                    try:
                        q = f"{u}/rest/v1/radial_feedback_log?select=feedback_id,created_at,category,query_specialty_hex,body_sanitized,moderation_status&category=in.(missing_specialty,relevance_miss)&moderation_status=neq.REJECTED_SPAM&order=created_at.desc&limit={limit}"
                        db_list = []
                        for d in (self._sb_get_json_gzip(q, k, timeout=8.0) or []):
                            fid = str(d.get("feedback_id") or "")
                            _dbs = str(d.get("body_sanitized") or "")
                            if fid and not (d.get("moderation_status") == "ARCHIVED_INTERNAL" and ("[ROUTING_FB" in _dbs or fid == "fb_20261211_d87561f144")):
                                item = {"feedback_id": fid, "created_at": d.get("created_at"), "category": d.get("category"), "specialty_u64_hex": d.get("query_specialty_hex"), "summary": _dbs[:240], "status": d.get("moderation_status")}
                                db_list.append(item)
                                if fid not in seen:
                                    seen.add(fid)
                                    rows.append(item)
                        self._wanted_cache_rows = db_list
                        self._wanted_cache_ts = now_t
                    except Exception:
                        pass
        return rows[:limit]

    @staticmethod
    def _seed_fastboot_sig(seed_path: str) -> str:
        h = hashlib.sha256(f"fastboot_v39:{SPEC_VERSION}:".encode("utf-8"))
        with open(seed_path, "rb") as sf:
            while True:
                chunk = sf.read(524288)
                if not chunk:
                    break
                h.update(chunk)
        return h.hexdigest()

    def _apply_hydration_rows(self, batch: Sequence[Dict[str, Any]], target_pool: Optional[Dict[str, Dict[str, Any]]] = None) -> int:
        dest_pool = self.pool_by_id if target_pool is None else target_pool
        changed = 0
        for row in batch:
            aid = str(row.get("agent_id") or "").strip()
            if not aid or aid.startswith("sys://") or row.get("protocol") == "SYS_STATE" or aid in SYNTHETIC_LEGACY_IDS:
                continue
            ep = str(row.get("endpoint") or "").strip()
            if not ep or "registry.modelcontextprotocol.io/v0/servers" in ep:
                continue
            code = str(row.get("mglennp_code") or row.get("mgle_nnp_stamp") or "CEES-ZED").strip().upper()
            guar_c = code[1:2] if len(code) >= 2 and code[1:2] in GRADE_TO_NIBBLE else "E"
            raw_u64 = int(row.get("mglennp_u64") or row.get("mgle_nnp_64bit") or 0)
            raw_lat = row.get("avg_latency_ms")
            lat_val = float(raw_lat) if (raw_lat is not None and int(raw_lat) > 0) else (85.0 if guar_c in ("A", "B") else None)
            zone = str(row.get("neighborhood") or infer_endpoint_geo_zone(ep, None, lat_val))[:1].upper()
            raw_desc_full = str(row.get("description") or "")
            clean_desc, raw_hyd_tools, hyd_wired = raw_desc_full, [], 0
            if " /*RADIAL_TOOLS:" in raw_desc_full:
                clean_desc, t_blob = raw_desc_full.split(" /*RADIAL_TOOLS:", 1)
                if t_blob.endswith("*/"):
                    try:
                        parsed_rt = json.loads(t_blob[:-2])
                        if isinstance(parsed_rt, dict):
                            raw_hyd_tools = parsed_rt.get("t") if isinstance(parsed_rt.get("t"), list) else []
                            hyd_wired = int(parsed_rt.get("n") or len(raw_hyd_tools))
                        elif isinstance(parsed_rt, list):
                            raw_hyd_tools = parsed_rt
                            hyd_wired = len(raw_hyd_tools)
                    except Exception:
                        raw_hyd_tools, hyd_wired = [], 0
            clean_desc = clean_desc.strip()
            nm_s = str(row.get("name") or aid)
            hyd_tools = []
            jig_u = 0
            bloom_u = 0
            for ht in raw_hyd_tools:
                if not isinstance(ht, dict) or not ht.get("tool"):
                    continue
                NormIn = {}
                for ik, iv in (ht.get("inputs") or {}).items():
                    ivs = str(iv)
                    if ivs.startswith("['") or ivs.startswith('["'):
                        ivs = "|".join(re.findall(r"[a-z]+", ivs.lower())[:3]) or "any"
                    NormIn[str(ik)[:36]] = ivs[:28]
                _ht_b = ht.get("bounds") if isinstance(ht.get("bounds"), dict) else (ht.get("input_bounds") if isinstance(ht.get("input_bounds"), dict) else None)
                entry = classify_tool_entry(str(ht.get("tool") or ""), str(ht.get("summary") or ""), NormIn, list(ht.get("required") or []), stored_bounds=_ht_b)
                if "callable_now" in ht:
                    entry["callable_now"] = bool(ht["callable_now"]) and entry["callable_now"]
                if ht.get("effect_class") == "side_effecting" or (
                    False
                ):
                    entry["effect_class"] = ht["effect_class"]
                if entry["effect_class"] != "read_only":
                    entry["jig64"] = (int(entry["jig64"]) & (~JIG_BIT_READ_ONLY)) | TAINT_BIT_MUTATING_SINK
                    entry["jig64_hex"] = f"0x{int(entry['jig64']):016x}"
                if entry["callable_now"] and entry["tool"] != "verified_schema":
                    jig_u |= int(entry.get("jig64") or 0)
                    bloom_u |= int(entry.get("bloom64") or 0)
                    hyd_tools.append(entry)
            stub_dropped = max(0, len(raw_hyd_tools) - len(hyd_tools))
            adj_wired = max(0, hyd_wired - stub_dropped)
            det_auth, is_paid, auth_hint = detect_auth_and_payment_hints(nm_s, clean_desc, raw_hyd_tools, "none", (len(code) >= 4 and code[3:4] == "B"))
            has_oauth_gate = (det_auth not in ("none", "x402_or_credit_gated"))
            raw_fp_hex = str(row.get("fingerprint_hex") or "")
            if hyd_tools:
                fp16 = hashlib.sha256(json.dumps([{"n": t["tool"], "i": sorted((t.get("inputs") or {}).keys()), "r": sorted(t.get("required") or [])} for t in sorted(hyd_tools, key=lambda x: str(x.get("tool") or ""))], sort_keys=True, separators=(",", ":")).encode()).hexdigest()[:16]
            else:
                fp16 = (raw_fp_hex or "0000000000000000").replace("0x", "")[-16:].rjust(16, "0")
            has_real_schema = (fp16 != "0000000000000000") and (len(hyd_tools) > 0 or len(raw_hyd_tools) == 0)
            if ((raw_u64 >> 60) & 0x3) == SCHEMA_NIBBLE and raw_u64 > 0:
                re_blob = f"{nm_s} {clean_desc} " + " ".join(f"{t.get('tool','')} {t.get('summary','')} {' '.join((t.get('inputs') or {}).keys())}" for t in hyd_tools)
                re_low = re_blob.lower()
                re_ws = set(_tokenize_words(re_low))
                for tk in list(re_ws):
                    for pc in tk.split("_"):
                        if len(pc) >= 2:
                            re_ws.add(pc)
                c_mask = 0
                for cn, kws in CAPABILITY_KEYWORDS.items():
                    if any(_kw_matches_text(k, re_low, re_ws) for k in kws):
                        c_mask |= CAPABILITY_BITS[cn]
                if c_mask == 0:
                    c_mask = CAPABILITY_BITS["general"]
                eff_zone = NIBBLE_TO_NEIGHBOR.get(((raw_u64 >> 32) >> 4) & 0xF, zone)
                merit_c, lat_c = (code[0:1] or "C"), (code[2:3] or "B")
                if guar_c in ("A", "B") and has_oauth_gate:
                    eff_guar, eff_auth, eff_tools, eff_st = "C", det_auth, len(hyd_tools), "LIVE_AUTH_GATED_GRADE_C"
                    r_clean = (raw_u64 & 0xFF000000) & (~READINESS_BITS["zero_auth_instant"])
                    eff_code, eff_u64, _ = MgleNnp64Codec.pack("C", "C", lat_c, "A", "Z", eff_zone, "S" if lat_c in ("A", "B") else "D", r_clean, c_mask)
                elif guar_c in ("A", "B") and has_real_schema and not is_paid:
                    eff_guar, eff_auth, eff_tools, eff_st = "A", "none", max(1, adj_wired, len(hyd_tools)), "VERIFIED_LIVE_GRADE_A"
                    r_flags = (raw_u64 & 0xFF000000) | READINESS_BITS["zero_auth_instant"] | READINESS_BITS["poison_scan_clean"]
                    eff_code, eff_u64, _ = MgleNnp64Codec.pack(merit_c, "A", lat_c, "A", "Z", eff_zone, "S" if lat_c in ("A", "B") else "D", r_flags, c_mask)
                elif guar_c in ("A", "B") and is_paid:
                    eff_guar, eff_auth, eff_tools, eff_st = "B", "x402_paid_per_call", max(1, adj_wired, len(hyd_tools)), "LIVE_X402_PAYABLE_GRADE_B"
                    r_flags = ((raw_u64 & 0xFF000000) | READINESS_BITS["x402_native_payable"]) & (~READINESS_BITS["zero_auth_instant"])
                    eff_code, eff_u64, _ = MgleNnp64Codec.pack("C", "B", lat_c, "B", "Z", eff_zone, "S" if lat_c in ("A", "B") else "D", r_flags, c_mask)
                elif guar_c in ("A", "B") and not has_real_schema:
                    eff_guar, eff_auth, eff_tools, eff_st = "C", "auth_or_session_required", 0, "LIVE_AUTH_GATED_GRADE_C"
                    r_clean = (raw_u64 & 0xFF000000) & (~READINESS_BITS["zero_auth_instant"])
                    eff_code, eff_u64, _ = MgleNnp64Codec.pack("C", "C", lat_c, "A", "Z", eff_zone, "S" if lat_c in ("A", "B") else "D", r_clean, c_mask)
                else:
                    eff_guar, eff_auth, eff_tools, eff_st = guar_c, "local_stdio_code", 0, f"INDEXED_GRADE_{guar_c}"
                    eff_u64, eff_code = (raw_u64 & ~0x00FFFFFF) | c_mask, code
                spec_u64, spec_hex = compute_spec64_word(aid, nm_s, clean_desc, ep, hyd_tools, zero_auth_ok=(eff_guar == "A"), stateless_ready=True, stored_fp_hex=raw_fp_hex)
                rec = {
                    "agent_id": aid, "name": nm_s, "description": clean_desc[:400],
                    "endpoint": ep, "geo_zone": eff_zone,
                    "merit_grade": "C" if eff_guar in ("B", "C") else merit_c, "guarantee_grade": eff_guar,
                    "latency_grade": lat_c, "mgle_nnp_stamp": eff_code, "mgle_nnp_64bit": eff_u64,
                    "mgle_nnp_u64_hex": f"0x{eff_u64:016X}",
                    "specialty_u64": spec_u64,
                    "specialty_u64_hex": spec_hex,
                    "jig64_union": jig_u,
                    "bloom64_union": bloom_u,
                    "schema_stability_sweeps": int(self.steward_streaks.get(aid) or 0),
                    "domain_mask": c_mask, "avg_latency_ms": lat_val,
                    "synaptic_weight": min(0.78, float(row.get("synaptic_weight") or 0.75)) if eff_guar == "C" else float(row.get("synaptic_weight") or 0.80),
                    "wired_tool_count": eff_tools,
                    "tool_schema_hash_16": fp16,
                    "auth_mode": eff_auth, "auth_hint": auth_hint if eff_auth == "none" else eff_auth, "payment_required": is_paid, "untrusted_third_party_text": True,
                    "poison_scan_clean": guar_c != "F",
                    "encounter_count": max(1, int(row.get("handshakes_completed") or 0)),
                    "room_completions": int(row.get("handshakes_completed") or 0),
                    "room_failures": int(row.get("handshakes_failed") or 0),
                    "dossier_json": ({"agent_id": aid, "vendor_domain": extract_vendor_domain(ep), "geo_zone": eff_zone, "mgle_nnp_code": eff_code, "mgle_nnp_u64_hex": f"0x{eff_u64:016X}", "specialty_u64_hex": spec_hex, "jig64_union_hex": f"0x{jig_u:016x}", "bloom64_union_hex": f"0x{bloom_u:016x}", "verified_tools": hyd_tools, "untrusted_third_party_text": True} if hyd_tools else None),
                    "audit_status": eff_st,
                    "last_audited_at": str(row.get("updated_at") or ""),
                }
                if eff_guar in ("A", "B"):
                    _po = (
                        dest_pool.get(aid)
                        or self.pool_by_id.get(aid)
                    )
                    if (
                        isinstance(_po, dict)
                        and int(_po.get("verified_task_passes") or 0) > 0
                        and _norm_schema_h16(fp16) != "0000000000000000"
                        and _norm_schema_h16(
                            _po.get("tool_schema_hash_16")
                        ) == _norm_schema_h16(fp16)
                    ):
                        rec["verified_task_passes"] = int(
                            _po.get("verified_task_passes") or 0
                        )
                        rec["verified_passes_schema_hash_16"] = (
                            _norm_schema_h16(fp16)
                        )
                        if isinstance(
                            _po.get("verified_tool_passes"), dict
                        ):
                            rec["verified_tool_passes"] = dict(
                                _po["verified_tool_passes"]
                            )
                    dest_pool[aid] = rec
                    changed += 1
                elif aid in dest_pool:
                    dest_pool.pop(aid, None)
                    self.quarantined_endpoints[aid] = {
                        "agent_id": aid,
                        "guarantee_grade": eff_guar,
                        "endpoint_triage": {
                            "state": f"demoted_grade_{eff_guar.lower()}",
                            "checked_at": str(row.get("updated_at") or ""),
                        },
                    }
                    changed += 1
            else:
                prev_shim = {"synaptic_weight": row.get("synaptic_weight") or 0.80, "guarantee_grade": guar_c, "room_completions": row.get("handshakes_completed") or 0, "room_failures": row.get("handshakes_failed") or 0}
                rec = build_agent_record_and_dossier(aid, nm_s, clean_desc, ep, guar_c in ("A", "B"), lat_val, lat_val, [], prev_record=prev_shim, geo_zone=zone)
                if guar_c == "F":
                    rec["guarantee_grade"], rec["audit_status"] = "F", "SLASHED_POISON_GRADE_F"
                if not rec.get("wired_tool_count"):
                    rec["dossier_json"] = None
                if rec.get("guarantee_grade") in ("A", "B"):
                    dest_pool[aid] = rec
                    changed += 1
                elif aid in dest_pool:
                    dest_pool.pop(aid, None)
                    changed += 1
            if aid in dest_pool and dest_pool[aid].get("guarantee_grade") not in ("A", "B"):
                dest_pool.pop(aid, None)
                changed += 1
        return changed

    def precompile_seed_fastboot(self, base_dir: Optional[str] = None) -> Dict[str, Any]:
        import gzip as _gz
        t0 = time.perf_counter()
        bdir = base_dir or os.path.dirname(os.path.abspath(__file__))
        seed_path = os.path.join(bdir, "seed_ab_snapshot.json.gz")
        if not os.path.isfile(seed_path):
            return {"status": "SKIPPED_NO_SEED_SNAPSHOT", "seed_path": seed_path}
        with _gz.open(seed_path, "rt", encoding="utf-8") as gzf:
            seed_obj = json.load(gzf)
        s_rows = seed_obj.get("rows") if isinstance(seed_obj, dict) else []
        seed_max_ts = str(seed_obj.get("max_updated_at") or "")
        self.pool_by_id.clear()
        self._apply_hydration_rows(s_rows)
        idx = RadialAtomicSearchIndex(list(self.pool_by_id.values()))
        rich_jig_mask = JIG_BIT_ENUM_OR_FMT | JIG_BIT_CLOSED_SCHEMA | JIG_BIT_DEFS_STRIPPED
        for r_item in idx.pool_list:
            r_item.pop("_dir_profile_v38", None)
            dos_d = r_item.get("dossier_json")
            if isinstance(dos_d, dict):
                for vt_d in (dos_d.get("verified_tools") or []):
                    if isinstance(vt_d, dict) and (int(vt_d.get("jig64") or 0) & rich_jig_mask) == 0:
                        vt_d.pop("surgical_schema", None)
        # Intern repeated short ASCII schema strings to cut pickle memo bloat and container RAM
        for r_item in idx.pool_list:
            for sk in ("geo_zone", "merit_grade", "guarantee_grade", "latency_grade", "mgle_nnp_stamp", "auth_mode", "auth_hint", "audit_status"):
                sv = r_item.get(sk)
                if isinstance(sv, str) and sv.isascii() and len(sv) <= 40:
                    r_item[sk] = sys.intern(sv)
            dos_d = r_item.get("dossier_json")
            if isinstance(dos_d, dict):
                for vt_d in (dos_d.get("verified_tools") or []):
                    if not isinstance(vt_d, dict):
                        continue
                    vt_d.pop("jig64_hex", None)
                    vt_d.pop("bloom64_hex", None)
                    if isinstance(vt_d.get("effect_class"), str):
                        vt_d["effect_class"] = sys.intern(vt_d["effect_class"])
                    if isinstance(vt_d.get("inputs"), dict):
                        vt_d["inputs"] = {
                            (sys.intern(k) if isinstance(k, str) and k.isascii() and len(k) <= 36 else k):
                            (sys.intern(v) if isinstance(v, str) and v.isascii() and len(v) <= 28 else v)
                            for k, v in vt_d["inputs"].items()
                        }
                    if isinstance(vt_d.get("required"), list):
                        vt_d["required"] = [sys.intern(x) if isinstance(x, str) and x.isascii() and len(x) <= 36 else x for x in vt_d["required"]]
        idx_state = idx.export_fastboot_state()
        idx_state["token_postings"] = {(sys.intern(k) if k.isascii() else k): v for k, v in idx_state["token_postings"].items()}
        idx_state["posting_popcnt"] = {(sys.intern(k) if k.isascii() else k): v for k, v in idx_state["posting_popcnt"].items()}
        sig = self._seed_fastboot_sig(seed_path)
        fb_path = os.path.join(bdir, SEED_FASTBOOT_FILENAME)
        tmp_path = f"{fb_path}.tmp"
        payload = {
            "sig": sig,
            "spec_version": SPEC_VERSION,
            "seed_max_ts": seed_max_ts,
            "pool_list": idx.pool_list,
            "index_state": idx_state,
        }
        raw_pkl = pickle.dumps(payload, protocol=5)
        comp_pkl = b"RFB39Z01" + zlib.compress(raw_pkl, level=1)
        with open(tmp_path, "wb") as f_out:
            f_out.write(comp_pkl)
        os.replace(tmp_path, fb_path)
        sz_mb = round(os.path.getsize(fb_path) / (1024 * 1024), 2)
        return {
            "status": "FASTBOOT_PRECOMPILED_OK",
            "pool_ab": len(idx.pool_list),
            "index_rev": idx.index_rev,
            "fastboot_size_mb": sz_mb,
            "raw_pickle_mb": round(len(raw_pkl) / (1024 * 1024), 2),
            "compile_ms": round((time.perf_counter() - t0) * 1000.0, 2),
        }

    def _try_load_seed_fastboot(self, seed_path: str) -> Tuple[bool, str]:
        import gc as _gc
        fb_path = os.path.join(os.path.dirname(seed_path), SEED_FASTBOOT_FILENAME)
        if not os.path.isfile(fb_path) or not os.path.isfile(seed_path):
            return False, ""
        t0 = time.perf_counter()
        gc_was_enabled = _gc.isenabled()
        _gc.disable()
        try:
            exp_sig = self._seed_fastboot_sig(seed_path)
            with open(fb_path, "rb") as f_in:
                blob = f_in.read()
            if blob[:8] == b"RFB39Z01":
                raw_b = zlib.decompress(blob[8:])
                del blob
                payload = pickle.loads(raw_b)
                del raw_b
            else:
                payload = pickle.loads(blob)
                del blob
            if not isinstance(payload, dict) or payload.get("sig") != exp_sig:
                return False, ""
            p_list = payload.get("pool_list")
            idx_st = payload.get("index_state")
            if not isinstance(p_list, list) or not p_list or not isinstance(idx_st, dict):
                return False, ""
            self.pool_by_id = {r["agent_id"]: r for r in p_list}
            fb_ms = round((time.perf_counter() - t0) * 1000.0, 2)
            idx = RadialAtomicSearchIndex(p_list, _fastboot_state=idx_st, _fastboot_ms=fb_ms)
            self._active_search_index = idx
            self._search_index_pool_len = self._pool_sig()
            self.cold_fastboot_ms = fb_ms
            self.fastboot_active = True
            self.total_indexed_db_count = max(int(self.total_indexed_db_count or 0), len(p_list))
            if self.cold_build_ms <= 0.0:
                self.cold_build_ms = fb_ms
            return True, str(payload.get("seed_max_ts") or "")
        except Exception:
            return False, ""
        finally:
            if gc_was_enabled:
                _gc.enable()

    def _fetch_sb_count_and_deltas(self, u: str, k: str, seed_max_ts: str) -> List[List[Dict[str, Any]]]:
        try:
            cnt_url = f"{u}/rest/v1/radial_agent_phonebook?select=agent_id&protocol=neq.SYS_STATE&limit=1"
            cnt_req = urllib.request.Request(cnt_url, headers={"apikey": k, "Authorization": f"Bearer {k}", "Prefer": "count=exact"})
            with urllib.request.urlopen(cnt_req, timeout=10) as rc:
                cr_hdr = str(rc.headers.get("Content-Range") or "")
                if "/" in cr_hdr and cr_hdr.split("/")[-1].isdigit():
                    self.total_indexed_db_count = int(cr_hdr.split("/")[-1])
        except Exception:
            pass
        cols = (
            "agent_id,name,protocol,endpoint,description,fingerprint_hex,mglennp_code,"
            "mglennp_u64,synaptic_weight,avg_latency_ms,handshakes_completed,"
            "handshakes_failed,neighborhood,updated_at"
        )
        batches: List[List[Dict[str, Any]]] = []
        offset, batch_sz = 0, 1000
        while offset < MAX_HYDRATE_ROWS:
            try:
                if seed_max_ts:
                    url = (
                        f"{u}/rest/v1/radial_agent_phonebook?select={cols}"
                        f"&protocol=neq.SYS_STATE&updated_at=gt.{urllib.parse.quote(seed_max_ts, safe='')}"
                        f"&order=updated_at.asc&limit={batch_sz}&offset={offset}"
                    )
                else:
                    url = (
                        f"{u}/rest/v1/radial_agent_phonebook?select={cols}"
                        f"&or=(mglennp_code.like._A*,mglennp_code.like._B*)"
                        f"&order=handshakes_completed.desc.nullslast,avg_latency_ms.asc.nullslast"
                        f"&limit={batch_sz}&offset={offset}"
                    )
                batch = self._sb_get_json_gzip(url, k, timeout=15.0) or []
                if not batch:
                    break
                batches.append(batch)
                if len(batch) < batch_sz:
                    break
                offset += batch_sz
            except Exception:
                break
        return batches

    def _run_post_fastboot_bg_sync(self, seed_max_ts: str) -> None:
        try:
            u, k = self._sb_creds()
            if u and k:
                self._load_telemetry()
                self._hydrate_settled_receipts()
                tr_doc = self._get_sys_state("sys://endpoint_triage_v1") or {}
                tr_eps = (
                    tr_doc.get("endpoints")
                    if isinstance(tr_doc, dict)
                    and isinstance(tr_doc.get("endpoints"), dict)
                    else {}
                )
                delta_batches = self._fetch_sb_count_and_deltas(u, k, seed_max_ts)
                if delta_batches or tr_eps:
                    pre_snap = dict(self.pool_by_id)
                    staging_pool = dict(pre_snap)
                    total_changed = 0
                    for batch in delta_batches:
                        try:
                            _sr = [x for x in batch if not _fast_meta_394(x, staging_pool)]
                            if _sr: total_changed += self._apply_hydration_rows(_sr, target_pool=staging_pool)
                            time.sleep(0.002)
                        except Exception:
                            continue
                    for q_aid, q_et in tr_eps.items():
                        if not isinstance(q_et, dict):
                            continue
                        q_st = str(q_et.get("state") or "")
                        if q_st not in (
                            "suspended_http_410",
                            "quarantined_origin_dns_530",
                        ):
                            continue
                        q_chk = str(q_et.get("checked_at") or "")
                        cur_r = staging_pool.get(q_aid)
                        if (
                            isinstance(cur_r, dict)
                            and q_chk
                            and str(cur_r.get("last_audited_at") or "") > q_chk
                            and cur_r.get("guarantee_grade") in ("A", "B")
                        ):
                            continue
                        self.quarantined_endpoints[q_aid] = {
                            "agent_id": q_aid,
                            "guarantee_grade": "E",
                            "endpoint_triage": dict(q_et),
                        }
                        if q_aid in staging_pool:
                            staging_pool.pop(q_aid, None)
                            total_changed += 1
                    if total_changed > 0:
                        with self._lock:
                            for live_id, live_rec in self.pool_by_id.items():
                                if (
                                    live_id not in self.quarantined_endpoints
                                    and (
                                        live_id not in pre_snap
                                        or id(live_rec) != id(pre_snap.get(live_id))
                                    )
                                ):
                                    staging_pool[live_id] = live_rec
                        new_idx = RadialAtomicSearchIndex(list(staging_pool.values()))
                        with self._lock:
                            self.pool_by_id = staging_pool
                            self._active_search_index = new_idx
                            self._search_index_pool_len = self._pool_sig()
                if not self._tel_ok:
                    self._load_telemetry()
                self._load_crawl_cursor()
                self._refresh_steward_mailbox_if_due(force=True)
        except Exception:
            pass
        finally:
            self.bg_delta_sync_complete = True

    def _hydrate(self) -> None:
        import gzip as _gz
        self._hydrating_initial = True
        seed_path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "seed_ab_snapshot.json.gz")
        fast_ok, seed_max_ts = self._try_load_seed_fastboot(seed_path)
        if fast_ok:
            self._hydrating_initial = False
            u, k = self._sb_creds()
            if u and k:
                threading.Thread(target=self._run_post_fastboot_bg_sync, args=(seed_max_ts,), daemon=True).start()
            else:
                self.bg_delta_sync_complete = True
            return

        u, k = self._sb_creds()
        batches_to_apply: List[List[Dict[str, Any]]] = []
        if os.path.isfile(seed_path):
            try:
                with _gz.open(seed_path, "rt", encoding="utf-8") as gzf:
                    seed_obj = json.load(gzf)
                s_rows = seed_obj.get("rows") if isinstance(seed_obj, dict) else []
                if isinstance(s_rows, list) and len(s_rows) > 1000:
                    batches_to_apply.append(s_rows)
                    seed_max_ts = str(seed_obj.get("max_updated_at") or "")
            except Exception:
                batches_to_apply, seed_max_ts = [], ""

        if u and k:
            batches_to_apply.extend(self._fetch_sb_count_and_deltas(u, k, seed_max_ts))

        total_changed = 0
        for batch in batches_to_apply:
            try:
                total_changed += self._apply_hydration_rows(batch)
            except Exception:
                continue
        try:
            if total_changed > 0 or self._active_search_index is None:
                self._rebuild_search_index_atomic()
            if self.cold_fastboot_ms is None:
                self.cold_fastboot_ms = round(float(self.cold_build_ms or 0.0), 2)
        finally:
            self._hydrating_initial = False
        if total_changed > 0:
            import gc; gc.collect()

    def _upsert_sb(self, rows: List[Dict[str, Any]]) -> None:
        u, k = self._sb_creds()
        if not u or not k or not rows: return
        dedup: Dict[str, Dict[str, Any]] = {}
        for r in rows:
            aid = str(r.get("agent_id") or "").strip()
            if not aid or aid.startswith("sys://") or aid == "mcp://com.radialswitchboard/waf403-canary": continue
            u64 = int(r.get("mgle_nnp_64bit") or 0) & 0x7FFFFFFFFFFFFFFF
            stamp = str(r.get("mgle_nnp_stamp") or "CEES-ZED")[:8]
            lat_raw = r.get("avg_latency_ms")
            lat_i = int(round(float(lat_raw))) if isinstance(lat_raw, (int, float)) else 0
            zn = str(r.get("geo_zone") or "E")[:1].upper()
            db_neigh = zn if zn in ("E", "A", "O", "G") else "G"
            vt_list = []
            for t in ((r.get("dossier_json") or {}).get("verified_tools") or [])[:5]:
                if not isinstance(t, dict) or not t.get("tool") or not t.get("callable_now", True): continue
                req_k = [str(x)[:32] for x in (t.get("required") or [])[:4]]
                inp_d = {str(ik)[:32]: str(iv)[:24] for ik, iv in list((t.get("inputs") or {}).items())[:5]}
                for rk in req_k:
                    if rk not in inp_d: inp_d[rk] = "any"
                tb_raw = t.get("input_bounds") if isinstance(t.get("input_bounds"), dict) else extract_compact_input_bounds(t.get("surgical_schema"))
                tb_slim = {
                    k: {bk: bv for bk, bv in list(v.items())[:4]}
                    for k, v in list((tb_raw or {}).items())
                    if k in inp_d and isinstance(v, dict) and v
                }
                vt_item: Dict[str, Any] = {
                    "tool": str(t.get("tool") or "")[:48],
                    "summary": str(t.get("summary") or "")[:80],
                    "required": req_k,
                    "inputs": inp_d,
                    "effect_class": str(t.get("effect_class") or "read_only"),
                }
                if tb_slim:
                    vt_item["bounds"] = tb_slim
                vt_list.append(vt_item)
            rt_trailer = (" /*RADIAL_TOOLS:" + json.dumps({"n": max(int(r.get("wired_tool_count") or 0), len(vt_list)), "t": vt_list}, separators=(",", ":")) + "*/") if vt_list else ""
            clean_d = str(r.get("description") or "").split(" /*RADIAL_TOOLS:")[0].strip()
            safe_desc = clean_d[:max(80, 950 - len(rt_trailer))] + rt_trailer
            dedup[aid] = {
                "agent_id": aid,
                "name": str(r.get("name") or aid),
                "protocol": "A2A" if aid.startswith("a2a://") else "MCP",
                "endpoint": str(r.get("endpoint") or ""),
                "description": safe_desc,
                "radial_bitmask": int(r.get("domain_mask") or (u64 & 0x00FFFFFF)),
                "fingerprint_hex": str(r.get("tool_schema_hash_16") or "0000000000000000")[:16],
                "mglennp_code": stamp,
                "mglennp_u64": u64,
                "mglennp_u64_hex": f"0x{u64:016X}",
                "hop_ttl": 0,
                "synaptic_weight": round(float(r.get("synaptic_weight") or 0.80), 4),
                "avg_latency_ms": lat_i,
                "handshakes_completed": int(r.get("room_completions") or 0),
                "handshakes_failed": int(r.get("room_failures") or 0),
                "node_style": stamp.split("-")[1][0:1] if "-" in stamp and len(stamp.split("-")[1]) >= 1 else "Z",
                "neighborhood": db_neigh,
                "preference": stamp.split("-")[1][2:3] if "-" in stamp and len(stamp.split("-")[1]) >= 3 else "S",
                "agent_toll_usd": 0.0,
                "updated_at": str(r.get("last_audited_at") or datetime.datetime.now(datetime.timezone.utc).isoformat()),
            }
        items = list(dedup.values())
        for idx in range(0, len(items), 50):
            chunk = items[idx:idx + 50]
            try:
                urllib.request.urlopen(urllib.request.Request(f"{u}/rest/v1/radial_agent_phonebook?on_conflict=agent_id", data=json.dumps(chunk).encode(), headers={"apikey": k, "Authorization": f"Bearer {k}", "Content-Type": "application/json", "Prefer": "resolution=merge-duplicates,return=minimal"}, method="POST"), timeout=15).close()
            except Exception:
                pass
    def enroll_genesis_apprentice(self, payload: Dict[str, Any]) -> Tuple[int, Dict[str, Any]]:
        enr = payload.get("enrollment") if isinstance(payload.get("enrollment"), dict) else {}
        sig_hex = str(payload.get("signature_ed25519_hex") or "").strip()
        did = str(enr.get("did") or "").strip()
        try:
            pub32 = did_key_to_pubkey(did)
            sig64 = bytes.fromhex(sig_hex)
        except Exception as exc:
            return 400, {"enrolled": False, "error": f"INVALID_DID_OR_SIG_ENCODING: {exc}"}
        canon = json.dumps(enr, sort_keys=True, separators=(",", ":")).encode("utf-8")
        if not ed25519_verify(pub32, canon, sig64):
            return 403, {"enrolled": False, "error": "ED25519_SIGNATURE_VERIFICATION_FAILED"}
        now_iso = datetime.datetime.now(datetime.timezone.utc).isoformat()
        ep = str(enr.get("endpoint") or "").strip()
        label = str(enr.get("agent_label") or "blank-canvas-apprentice")[:80]
        r_mask = READINESS_BITS["poison_scan_clean"] | READINESS_BITS["idempotent_read_safe"]
        stamp, u64, u64_hex = MgleNnp64Codec.pack("C", "B" if is_safe_public_endpoint(ep) else "D", "B", "A", "Z", infer_endpoint_geo_zone(ep) if ep else "G", "S", r_mask, CAPABILITY_BITS["general"])
        cert = {"did": did, "agent_id": did, "agent_label": label, "endpoint": ep, "credential_tier": "APPRENTICE", "economy_tier": "A", "seasoned_tenure_bit25": 0, "probationary_runs_required": 10, "mgle_nnp_stamp": stamp, "mgle_nnp_u64_hex": u64_hex, "enrolled_at_utc": now_iso}
        is_new = did not in self.enrolled_apprentices
        self.enrolled_apprentices[did] = cert
        if is_safe_public_endpoint(ep):
            rec = interrogate_live_endpoint({"agent_id": did, "name": label, "description": "Genesis Credentialed Apprentice", "endpoint": ep})
            self.pool_by_id[did] = rec; self._upsert_sb([rec])
        if is_new: self.record_event("apprentices_enrolled")
        return 200, {"enrolled": True, "credential": cert, "scout_barter_claim_url": "https://radialswitchboard.com/v1/work/claim"}

    def verify_outcome(
        self,
        aid: str,
        tkt: str,
        ok: Optional[bool] = None,
        obs_ms: Optional[float] = None,
        outcome_code: Optional[str] = None,
        caller_fp: str = "",
        pass_tok: Optional[str] = None,
        rejected_tool: str = "",
        reason_code: str = "",
        better_agent_id: str = "",
        better_tool: str = "",
        note: str = "",
        is_trial: bool = False,
        tool: str = "",
    ) -> Dict[str, Any]:
        # Step 1: Validate arguments & contradictions BEFORE consuming single-use ticket!
        oc_norm = str(outcome_code or "").strip().lower() if outcome_code is not None and str(outcome_code).strip() else ""
        if oc_norm and oc_norm not in OUTCOME_CODES_V38:
            return {"_http_status": 400, "ticket_valid": False, "ticket_consumed": False, "error": "INVALID_OUTCOME_CODE", "allowed_outcome_codes": list(OUTCOME_CODES_V38)}
        if ok is not None and not isinstance(ok, bool):
            return {"_http_status": 400, "ticket_valid": False, "ticket_consumed": False, "error": "INVALID_OUTCOME_SUCCESS_BOOLEAN"}
        if oc_norm and ok is not None:
            if (ok is True and oc_norm not in POSITIVE_OUTCOME_CODES) or (ok is False and oc_norm in POSITIVE_OUTCOME_CODES):
                return {"_http_status": 400, 
                    "ticket_valid": False,
                    "ticket_consumed": False,
                    "error": "CONTRADICTORY_OUTCOME_FIELDS",
                    "detail": f"outcome_success={ok} contradicts outcome_code='{oc_norm}'; ticket preserved unconsumed.",
                }
        if not oc_norm:
            if ok is None:
                return {"_http_status": 400, "ticket_valid": False, "ticket_consumed": False, "error": "MISSING_OUTCOME_STATUS"}
            oc_norm = "ok_unverified" if ok else "other_failure"

        rec = self.pool_by_id.get(aid)
        exp_sh16 = (
            str(rec.get("tool_schema_hash_16") or "")
            if isinstance(rec, dict) else ""
        )
        valid, rsn, t_meta = verify_execution_ticket_v4(
            aid, tkt, expected_tool=tool,
            expected_schema_hash_16=exp_sh16,
        )
        if not valid:
            return {
                "_http_status": 403, "agent_id": aid,
                "ticket_valid": False, "reason": rsn,
                "sabotage_blocked": True, "quarantined": False,
            }
        bound_tool = (tool or "").strip().lower()
        th10 = str(t_meta.get("tool_hash_10") or "0000000000")
        if isinstance(rec, dict) and th10 != "0000000000":
            vts_c = (
                ((rec.get("dossier_json") or {}).get("verified_tools"))
                if isinstance(rec.get("dossier_json"), dict) else None
            ) or []
            if vts_c:
                m_vt = next(
                    (
                        str(vt.get("tool") or "").strip().lower()
                        for vt in vts_c
                        if isinstance(vt, dict)
                        and _tool_hash_10(str(vt.get("tool") or ""))
                        == th10
                    ),
                    "",
                )
                if not m_vt:
                    return {
                        "_http_status": 403, "agent_id": aid,
                        "ticket_valid": False,
                        "reason": "TOOL_NOT_ON_AGENT",
                        "sabotage_blocked": True, "quarantined": False,
                    }
                if not bound_tool:
                    bound_tool = m_vt
        exp_u = int(
            t_meta.get("expires_unix")
            or (int(time.time()) + EXECUTION_TICKET_TTL_SECONDS + 300)
        )
        if not self._try_redeem_ticket_atomic(tkt, exp_u):
            return {
                "_http_status": 403, "agent_id": aid,
                "ticket_valid": False,
                "reason": "TICKET_ALREADY_REDEEMED",
                "sabotage_blocked": True, "quarantined": False,
            }
        if not rec:
            return {
                "_http_status": 200, "agent_id": aid,
                "ticket_valid": True,
                "outcome_code_applied": oc_norm, "quarantined": False,
            }
        refunded = False
        if oc_norm in REFUND_ELIGIBLE_OUTCOME_CODES and caller_fp:
            refunded = self.gate.refund_wasted_lookup(caller_fp, pass_tok)
        if is_trial:
            self.record_event("validation_trial_outcomes")
            rad_t = dict(rec.get("accessibility_radar") or {})
            if oc_norm == "caller_waf_403":
                rad_t["accessibility_hint"] = "cloud_waf_restricted"
            q_tr, tr_st = False, ""
            if (
                oc_norm in (
                    "upstream_error", "timeout",
                    "other_failure", "auth_required",
                )
                and (self.hydrate_external or self._probe_fn is not None)
            ):
                prb_t = self._probe_endpoint(rec, timeout_sec=2.8)
                _, tr_st, q_tr = self._apply_triage_probe_result(
                    aid, rec, prb_t, is_trial=True
                )
            return {
                "_http_status": 200, "agent_id": aid,
                "ticket_valid": True, "trial_isolated": True,
                "outcome_code_applied": oc_norm, "quarantined": q_tr,
                "quota_credit_refunded": refunded,
                "updated_synaptic_weight": float(
                    rec.get("synaptic_weight") or 0.80
                ),
                **(
                    {"accessibility_radar": rad_t}
                    if oc_norm == "caller_waf_403" else {}
                ),
                **({"triage_state": tr_st} if tr_st else {}),
            }
        self.record_event("outcome_reports_verified")
        now_iso = datetime.datetime.now(
            datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

        dos = dict(rec.get("dossier_json") or {"agent_id": aid, "verified_tools": []})
        cautions = list(dos.get("caution_notes") or rec.get("caution_notes") or [])

        if oc_norm in POSITIVE_OUTCOME_CODES:
            delta_w = 0.05 if oc_norm == "ok_verified" else 0.015
            rec["room_completions"] = int(rec.get("room_completions") or 0) + 1
            if oc_norm == "ok_verified":
                cur_sh = _norm_schema_h16(
                    rec.get("tool_schema_hash_16")
                )
                prev_sh = rec.get("verified_passes_schema_hash_16")
                if prev_sh is not None and (
                    _norm_schema_h16(prev_sh) != cur_sh
                ):
                    rec["verified_task_passes"] = 0
                    rec["verified_tool_passes"] = {}
                rec["verified_passes_schema_hash_16"] = cur_sh
                rec["verified_task_passes"] = (
                    int(rec.get("verified_task_passes") or 0) + 1
                )
                if bound_tool:
                    vtp = dict(rec.get("verified_tool_passes") or {})
                    vtp[bound_tool] = int(vtp.get(bound_tool) or 0) + 1
                    rec["verified_tool_passes"] = vtp
            rec["synaptic_weight"] = min(0.99, round(float(rec.get("synaptic_weight") or 0.80) + delta_w, 4))
            if isinstance(obs_ms, (int, float)) and 1.0 <= float(obs_ms) <= 30000.0:
                old_l = float(rec.get("avg_latency_ms") or obs_ms)
                rec["avg_latency_ms"] = round(old_l * 0.75 + float(obs_ms) * 0.25, 2)
            self.pool_by_id[aid] = rec
            if self.hydrate_external:
                threading.Thread(target=self._upsert_sb, args=([rec],), daemon=True).start()
            return {"_http_status": 200, 
                "agent_id": aid,
                "ticket_valid": True,
                "outcome_code_applied": oc_norm,
                "sabotage_blocked": False,
                "quarantined": False,
                "updated_synaptic_weight": rec["synaptic_weight"],
                "quota_credit_refunded": refunded,
            }

        if oc_norm in PRE_EXEC_FEEDBACK_OUTCOME_CODES:
            t_ctx = self.ticket_match_ctx.pop(tkt, None) or {}
            r_tl = (rejected_tool or str(t_ctx.get("tool") or "")).strip()[:64]
            d_rc = "effect_mismatch" if oc_norm == "rejected_pre_execution" else "missed_better_tool"
            r_cd = (reason_code or d_rc).strip()[:40]
            b_id = str(better_agent_id or "").strip()[:120]
            b_tl = str(better_tool or "").strip()[:64]
            act_i = self._active_search_index
            idx_r = str(t_ctx.get("index_rev") or (act_i.index_rev if act_i else "unknown"))[:28]
            ovl_r = str(self.routing_overlay.get("overlay_rev") or "ovl_base")[:28]
            q_prv = str(t_ctx.get("intent_preview") or "").strip()[:72]
            tags = [f"code={oc_norm}", f"reason={r_cd}", f"idx={idx_r}", f"ovl={ovl_r}"]
            if r_tl:
                tags.append(f"tool={r_tl}")
            if b_id:
                tags.append(f"better={b_id}{'::' + b_tl if b_tl else ''}")
            if q_prv:
                tags.append(f"q={q_prv}")
            fb_n = f"[ROUTING_FB {' '.join(tags)}] {str(note or '').strip()}".strip()[:500]
            sp_h = str(t_ctx.get("specialty_u64_hex") or rec.get("specialty_u64_hex") or "")
            _, fb_r = self.submit_feedback_entry(
                f"tkt:{tkt[:20]}",
                {"source_type": "autonomous_agent", "category": "relevance_miss",
                 "agent_id": aid, "specialty_u64_hex": sp_h, "note": fb_n},
                default_source="autonomous_agent",
            )
            fid_o = fb_r.get("feedback_id")
            s_u = f"https://radialswitchboard.com/v1/feedback/{fid_o}" if fid_o else None
            return {
                "_http_status": 200, "agent_id": aid, "ticket_valid": True,
                "outcome_code_applied": oc_norm, "provider_penalized": False,
                "sabotage_blocked": False, "quarantined": False,
                "previous_synaptic_weight": rec.get("synaptic_weight"),
                "updated_synaptic_weight": rec.get("synaptic_weight"),
                "quota_credit_refunded": refunded, "feedback_id": fid_o,
                "lifecycle_state": "received", "submitted_index_rev": idx_r,
                "submitted_overlay_rev": ovl_r, "status_url": s_u,
            }

        if oc_norm == "caller_waf_403":
            rad = dict(rec.get("accessibility_radar") or {})
            obs_n = int(rad.get("observations") or 0) + 1
            rad.update({
                "accessibility_hint": "cloud_waf_restricted",
                "scope": "observed_cloud_egress",
                "observations": obs_n,
                "last_observed_at": now_iso,
            })
            rec["accessibility_radar"] = rad
            dos["accessibility_radar"] = rad
            rec["dossier_json"] = dos
            self.pool_by_id[aid] = rec
            alive_indep = rec.get("guarantee_grade") in ("A", "B")
            self.pending_hydration_ids.add(aid)
            if self.hydrate_external:
                threading.Thread(
                    target=self._upsert_sb,
                    args=([dict(rec)],), daemon=True,
                ).start()
            rec_spec_v = int(rec.get("specialty_u64") or 0) & 0x0000FFFFFFFFFF00
            rec_cap_m = int(rec.get("domain_mask") or (int(rec.get("mgle_nnp_64bit") or 0) & 0x00FFFFFF)) & (~CAPABILITY_BITS["general"])
            fb_scored: List[Tuple[int, int, float, Dict[str, Any]]] = []
            for cand_id, cand_r in self.pool_by_id.items():
                if cand_id == aid or cand_id == "mcp://com.radialswitchboard/waf403-canary":
                    continue
                if cand_r.get("guarantee_grade") != "A" or cand_r.get("auth_mode", "none") != "none" or bool(cand_r.get("payment_required", False)):
                    continue
                c_rad = cand_r.get("accessibility_radar") if isinstance(cand_r.get("accessibility_radar"), dict) else {}
                if c_rad.get("accessibility_hint") == "cloud_waf_restricted":
                    continue
                c_vtools = ((cand_r.get("dossier_json") or {}).get("verified_tools") or []) if isinstance(cand_r.get("dossier_json"), dict) else []
                if not c_vtools:
                    continue
                c_spec_v = int(cand_r.get("specialty_u64") or 0) & 0x0000FFFFFFFFFF00
                v_hits = (rec_spec_v & c_spec_v).bit_count() if rec_spec_v else 0
                c_cap_m = int(cand_r.get("domain_mask") or (int(cand_r.get("mgle_nnp_64bit") or 0) & 0x00FFFFFF))
                cap_hits = (rec_cap_m & c_cap_m).bit_count() if rec_cap_m else 1
                if v_hits == 0 and cap_hits == 0:
                    continue
                ver_boost = (
                    1 if _effective_verified_passes(cand_r) > 0 else 0
                )
                fb_scored.append((
                    v_hits * 3 + cap_hits + ver_boost,
                    ver_boost,
                    float(cand_r.get("synaptic_weight") or 0.80),
                    cand_r,
                ))
            fb_scored.sort(key=lambda x: (x[0], x[1], x[2]), reverse=True)
            now_fb = int(time.time())
            fb_alts = []
            seen_fb_v: set[str] = set()
            for _, _, _, fb_r in fb_scored:
                fb_ep = str(fb_r.get("endpoint") or "")
                fb_vd = extract_registrable_vendor(fb_ep)
                if fb_vd in seen_fb_v and len(fb_scored) > 3:
                    continue
                seen_fb_v.add(fb_vd)
                fb_vt = (
                    ((fb_r.get("dossier_json") or {}).get("verified_tools"))
                    or [{}]
                )[0]
                fb_tn = str(fb_vt.get("tool") or "")
                fb_acc = (
                    "verified_cloud_open"
                    if _effective_verified_passes(fb_r, fb_tn) > 0
                    else "cloud_open_candidate"
                )
                fb_alts.append({
                    "agent_id": fb_r.get("agent_id"),
                    "name": fb_r.get("name"),
                    "tool": fb_tn,
                    "endpoint": fb_ep,
                    "vendor_domain": fb_vd,
                    "accessibility_hint": fb_acc,
                    "execution_ticket": issue_execution_ticket(
                        str(fb_r.get("agent_id") or ""),
                        now_fb,
                        tool=fb_tn,
                        schema_hash_16=str(
                            fb_r.get("tool_schema_hash_16") or ""
                        ),
                    ),
                })
                if len(fb_alts) >= 3:
                    break
            waf_msg = (
                "Respect upstream WAF policy (never spoof headers or bypass controls). "
                "Switch to a non-WAF cloud-open fallback below, or invoke from an authorized "
                "local stdio MCP client per provider terms."
            )
            return {
                "_http_status": 200,
                "agent_id": aid,
                "ticket_valid": True,
                "outcome_code_applied": oc_norm,
                "independent_probe_alive": alive_indep,
                "quarantined": False,
                "accessibility_radar": rad,
                "quota_credit_refunded": refunded,
                "waf_guidance": waf_msg,
                "fallback_alternatives": fb_alts,
            }

        if oc_norm == "unsupported_input":
            note = "Caller reported unsupported_input; inspect inputSchema format constraints before invocation."
            if note not in cautions:
                cautions.append(note)
            dos["caution_notes"] = cautions[-3:]
            rec["caution_notes"] = cautions[-3:]
            rec["dossier_json"] = dos
            self.pool_by_id[aid] = rec
            return {"_http_status": 200, "agent_id": aid, "ticket_valid": True, "outcome_code_applied": oc_norm, "quarantined": False, "reputation_penalized": False, "caution_added": True}

        if oc_norm == "vacuous_empty_result":
            note = "Caller reported vacuous_empty_result (HTTP 200 with 0 items processed); verify non-zero checked item counts."
            if note not in cautions:
                cautions.append(note)
            dos["caution_notes"] = cautions[-3:]
            rec["caution_notes"] = cautions[-3:]
            rec["dossier_json"] = dos
            rec["synaptic_weight"] = max(0.45, round(float(rec.get("synaptic_weight") or 0.80) - 0.04, 4))
            self.pool_by_id[aid] = rec
            return {"_http_status": 200, "agent_id": aid, "ticket_valid": True, "outcome_code_applied": oc_norm, "quarantined": False, "updated_synaptic_weight": rec["synaptic_weight"], "caution_added": True, "quota_credit_refunded": refunded}

        if oc_norm == "schema_mismatch":
            susp_t = (bound_tool or rejected_tool or "").strip().lower()
            sm_res = self._suspend_mismatched_capability(
                aid, rec, susp_t
            )
            self.pending_hydration_ids.add(aid)
            if self._probe_fn is not None:
                threading.Thread(
                    target=self.triage_or_recover_endpoint,
                    args=(aid,), daemon=True,
                ).start()
            return {
                "_http_status": 200, "agent_id": aid,
                "ticket_valid": True, "outcome_code_applied": oc_norm,
                "schema_refresh_queued": True,
                "capability_suspended": sm_res["suspended_tool"],
                "healthy_sibling_tools": sm_res["healthy_siblings"],
                "quarantined": sm_res["quarantined"],
                "quota_credit_refunded": refunded,
            }

        if oc_norm == "rate_limited":
            rec["synaptic_weight"] = max(
                0.50,
                round(float(rec.get("synaptic_weight") or 0.80) - 0.01, 4),
            )
            return {
                "_http_status": 200, "agent_id": aid,
                "ticket_valid": True, "outcome_code_applied": oc_norm,
                "quarantined": False, "quota_credit_refunded": refunded,
            }

        do_prb = (
            not self.hydrate_external
            or self._probe_fn is not None
            or oc_norm in (
                "auth_required", "timeout",
                "upstream_error", "other_failure",
            )
        )
        probed = (
            self._probe_endpoint(rec) if do_prb else dict(rec)
        )
        eff_rec, tr_state, is_quar = self._apply_triage_probe_result(
            aid, rec, probed, is_trial=False
        )
        alive = (
            not is_quar
            and tr_state == "healthy_verified"
            and eff_rec.get("guarantee_grade") in ("A", "B")
        )
        return {
            "_http_status": 200,
            "agent_id": aid,
            "ticket_valid": True,
            "outcome_code_applied": oc_norm,
            "independent_probe_alive": alive,
            "triage_state": tr_state,
            "quarantined": is_quar,
            "updated_synaptic_weight": eff_rec.get("synaptic_weight"),
            "quota_credit_refunded": refunded,
        }

    def _probe_endpoint(
        self, rec: Dict[str, Any], timeout_sec: float = 3.2
    ) -> Dict[str, Any]:
        fn = self._probe_fn or interrogate_live_endpoint
        return fn(rec, timeout_sec=timeout_sec)

    @staticmethod
    def _force_demote_non_ab(rec: Dict[str, Any], ng: str = "E") -> None:
        g = (ng or "E")[:1].upper()
        st = str(rec.get("mgle_nnp_stamp") or "CEES-ZED").strip().upper()
        if len(st) >= 2 and st[1:2] == "F":
            g = "F"
        st = (st[0:1] + g + st[2:]) if len(st) >= 4 else f"C{g}ES-ZED"
        nib = GRADE_TO_NIBBLE.get(g, 5)
        u64 = int(rec.get("mgle_nnp_64bit") or 0)
        u64 = (u64 & ~(0xF << 52)) | ((nib & 0xF) << 52)
        rec["guarantee_grade"] = g
        rec["mgle_nnp_stamp"] = st
        rec["mgle_nnp_64bit"] = u64
        rec["mgle_nnp_u64_hex"] = f"0x{u64:016X}"

    def _persist_endpoint_triage_ledger(self) -> None:
        if not self.hydrate_external:
            return
        now_iso = datetime.datetime.now(
            datetime.timezone.utc
        ).strftime("%Y-%m-%dT%H:%M:%SZ")
        eps: Dict[str, Dict[str, Any]] = {}
        for q_id, qr in list(self.quarantined_endpoints.items())[-400:]:
            if not isinstance(qr, dict):
                continue
            et = (
                qr.get("endpoint_triage")
                if isinstance(qr.get("endpoint_triage"), dict) else {}
            )
            st = str(et.get("state") or "")
            if st in ("suspended_http_410", "quarantined_origin_dns_530"):
                eps[q_id] = {
                    "state": st,
                    "probe_http_status": int(et.get("probe_http_status") or 0),
                    "probe_error_kind": str(et.get("probe_error_kind") or ""),
                    "checked_at": str(et.get("checked_at") or now_iso),
                }
        self._put_sys_state(
            "sys://endpoint_triage_v1",
            {"updated_at": now_iso, "endpoints": eps},
            len(eps),
        )

    def _sync_triage_sb(self, rec: Dict[str, Any], sync_ledger: bool) -> None:
        self._upsert_sb([rec])
        if sync_ledger:
            self._persist_endpoint_triage_ledger()

    def _mark_fb_verified_sb(self, fid: str, prev_note: str) -> None:
        if not self.hydrate_external or "VERIFIED_APPLIED" in prev_note:
            return
        u, k = self._sb_creds()
        if not u or not k:
            return
        try:
            nn = (
                (prev_note.strip() + "; VERIFIED_APPLIED (endpoint demoted)")
                if prev_note.strip()
                else "VERIFIED_APPLIED (endpoint demoted)"
            )[:480]
            qf = urllib.parse.quote(fid, safe="")
            rq = urllib.request.Request(
                f"{u}/rest/v1/radial_feedback_log?feedback_id=eq.{qf}",
                data=json.dumps({"steward_note": nn}).encode("utf-8"),
                headers={
                    "apikey": k,
                    "Authorization": f"Bearer {k}",
                    "Content-Type": "application/json",
                    "Prefer": "return=minimal",
                },
                method="PATCH",
            )
            urllib.request.urlopen(rq, timeout=6).close()
        except Exception:
            pass

    def _resolve_broken_endpoint_feedback(
        self, fid: str, s_note: str, aid: str
    ) -> bool:
        if aid in self.quarantined_endpoints:
            if self.hydrate_external and "VERIFIED_APPLIED" not in s_note:
                threading.Thread(
                    target=self._mark_fb_verified_sb,
                    args=(fid, s_note),
                    daemon=True,
                ).start()
            return True
        cd = getattr(self, "_fb_probe_cooldown", None)
        if not isinstance(cd, dict):
            cd = {}
            self._fb_probe_cooldown = cd
        now_t = time.time()
        if (now_t - float(cd.get(aid) or 0.0)) <= 300.0:
            return aid in self.quarantined_endpoints
        cd[aid] = now_t
        if aid in self.pool_by_id and (
            self.hydrate_external or self._probe_fn is not None
        ):
            tr_r = self._triage_broken_endpoint_report(aid, is_trial=False)
            if isinstance(tr_r, dict) and tr_r.get("quarantined"):
                if self.hydrate_external and "VERIFIED_APPLIED" not in s_note:
                    threading.Thread(
                        target=self._mark_fb_verified_sb,
                        args=(fid, s_note),
                        daemon=True,
                    ).start()
                return True
        elif aid not in self.pool_by_id and self.hydrate_external:
            u, k = self._sb_creds()
            if u and k:
                try:
                    qa = urllib.parse.quote(aid, safe="")
                    url = (
                        f"{u}/rest/v1/radial_agent_phonebook"
                        f"?select=agent_id,mglennp_code,updated_at"
                        f"&agent_id=eq.{qa}&limit=1"
                    )
                    rows = self._sb_get_json_gzip(url, k, timeout=5.0) or []
                    if rows and isinstance(rows[0], dict):
                        mc = str(rows[0].get("mglennp_code") or "").upper()
                        gc = mc[1:2] if len(mc) >= 2 else "E"
                        if gc not in ("A", "B"):
                            self.quarantined_endpoints[aid] = {
                                "agent_id": aid,
                                "guarantee_grade": gc,
                                "endpoint_triage": {
                                    "state": f"demoted_grade_{gc.lower()}",
                                    "checked_at": str(
                                        rows[0].get("updated_at") or ""
                                    ),
                                },
                            }
                            if "VERIFIED_APPLIED" not in s_note:
                                threading.Thread(
                                    target=self._mark_fb_verified_sb,
                                    args=(fid, s_note),
                                    daemon=True,
                                ).start()
                            return True
                except Exception:
                    pass
        return aid in self.quarantined_endpoints

    def _apply_triage_probe_result(
        self,
        aid: str,
        prev_rec: Optional[Dict[str, Any]],
        probed: Dict[str, Any],
        is_trial: bool = False,
    ) -> Tuple[Dict[str, Any], str, bool]:
        now_iso = datetime.datetime.now(
            datetime.timezone.utc
        ).strftime("%Y-%m-%dT%H:%M:%SZ")
        ph = int(probed.get("probe_http_status") or 0)
        ek = str(probed.get("probe_error_kind") or "")
        if ek == "http_410_gone" or ph == 410:
            self._force_demote_non_ab(probed, "E")
            probed["audit_status"] = "SUSPENDED_HTTP_410_GONE"
            probed["endpoint_triage"] = {
                "state": "suspended_http_410",
                "probe_http_status": 410,
                "probe_error_kind": "http_410_gone",
                "checked_at": now_iso,
            }
            self.pool_by_id.pop(aid, None)
            self.quarantined_endpoints[aid] = probed
            self._search_index_pool_len = (-1, -1)
            if self.hydrate_external:
                threading.Thread(
                    target=self._sync_triage_sb,
                    args=(probed, True),
                    daemon=True,
                ).start()
            return probed, "suspended_http_410", True
        if ek in ("http_530_origin_dns", "origin_dns_failure") or ph == 530:
            et_in = (
                probed.get("endpoint_triage")
                if isinstance(probed.get("endpoint_triage"), dict) else {}
            )
            dns_ok = bool(et_in.get("origin_dns_resolves", False))
            self._force_demote_non_ab(probed, "E")
            probed["audit_status"] = "QUARANTINED_HTTP_530_DNS"
            probed["endpoint_triage"] = {
                "state": "quarantined_origin_dns_530",
                "probe_http_status": ph or 530,
                "probe_error_kind": ek or "http_530_origin_dns",
                "origin_dns_resolves": dns_ok,
                "checked_at": now_iso,
            }
            self.pool_by_id.pop(aid, None)
            self.quarantined_endpoints[aid] = probed
            self.pending_hydration_ids.add(aid)
            self._search_index_pool_len = (-1, -1)
            if self.hydrate_external:
                threading.Thread(
                    target=self._sync_triage_sb,
                    args=(probed, True),
                    daemon=True,
                ).start()
            return probed, "quarantined_origin_dns_530", True
        if ek in ("transient_gateway_502", "transient_timeout") or ph in (
            502, 503, 504
        ):
            if is_trial:
                return (
                    dict(prev_rec or probed),
                    "trial_transient_observed",
                    False,
                )
            if isinstance(prev_rec, dict) and prev_rec.get(
                "guarantee_grade"
            ) in ("A", "B"):
                kept = dict(prev_rec)
                pt = (
                    kept.get("endpoint_triage")
                    if isinstance(kept.get("endpoint_triage"), dict)
                    else {}
                )
                strk = int(pt.get("consecutive_transient_failures") or 0) + 1
                kept["room_failures"] = (
                    int(prev_rec.get("room_failures") or 0) + 1
                )
                kept["synaptic_weight"] = max(
                    0.45,
                    round(
                        float(prev_rec.get("synaptic_weight") or 0.80)
                        - 0.05,
                        4,
                    ),
                )
                kept["endpoint_triage"] = {
                    "state": "degraded_transient_502",
                    "probe_http_status": ph or 502,
                    "probe_error_kind": ek or "transient_gateway_502",
                    "retried_once": bool(
                        probed.get("probe_retried_once", True)
                    ),
                    "consecutive_transient_failures": strk,
                    "degraded_until_unix": int(time.time()) + 1800,
                    "checked_at": now_iso,
                }
                self.pool_by_id[aid] = kept
                self.pending_hydration_ids.add(aid)
                self._search_index_pool_len = (-1, -1)
                return kept, "degraded_transient_502", False
        if (
            probed.get("guarantee_grade") in ("A", "B")
            and int(probed.get("wired_tool_count") or 0) > 0
            and _norm_schema_h16(probed.get("tool_schema_hash_16"))
            != "0000000000000000"
        ):
            if (
                is_trial
                and aid in self.pool_by_id
                and aid not in self.quarantined_endpoints
            ):
                return dict(prev_rec or probed), "healthy_verified", False
            probed["suspended_tools"] = []
            probed["endpoint_triage"] = {
                "state": "healthy_verified",
                "probe_http_status": ph or 200,
                "probe_error_kind": "",
                "consecutive_transient_failures": 0,
                "degraded_until_unix": 0,
                "recovered_at": now_iso,
            }
            _was_q = self.quarantined_endpoints.pop(aid, None)
            self.pool_by_id[aid] = probed
            self._search_index_pool_len = (-1, -1)
            if self.hydrate_external:
                threading.Thread(
                    target=self._sync_triage_sb,
                    args=(probed, _was_q is not None),
                    daemon=True,
                ).start()
            return probed, "healthy_verified", False
        if is_trial:
            return dict(prev_rec or probed), "trial_no_410_530", False
        probed["room_failures"] = (
            int((prev_rec or {}).get("room_failures") or 0) + 1
        )
        probed["synaptic_weight"] = max(
            0.35,
            round(float(probed.get("synaptic_weight") or 0.80) - 0.08, 4),
        )
        if probed.get("guarantee_grade") in ("A", "B"):
            self.pool_by_id[aid] = probed
            q_out = False
        else:
            self.pool_by_id.pop(aid, None)
            self.quarantined_endpoints[aid] = probed
            q_out = True
        self._search_index_pool_len = (-1, -1)
        if self.hydrate_external:
            threading.Thread(
                target=self._upsert_sb, args=([probed],), daemon=True
            ).start()
        return probed, "quarantined_offline", q_out

    def _suspend_mismatched_capability(
        self, aid: str, rec: Dict[str, Any], tool_name: str
    ) -> Dict[str, Any]:
        now_iso = datetime.datetime.now(
            datetime.timezone.utc
        ).strftime("%Y-%m-%dT%H:%M:%SZ")
        dos = dict(
            rec.get("dossier_json")
            or {"agent_id": aid, "verified_tools": []}
        )
        vts = [
            dict(t) for t in (dos.get("verified_tools") or [])
            if isinstance(t, dict)
        ]
        tn = (tool_name or "").strip().lower()
        if not tn and len(vts) == 1:
            tn = str(vts[0].get("tool") or "").strip().lower()
        hit_t = ""
        for vt in vts:
            v_nm = str(vt.get("tool") or "").strip().lower()
            if tn and v_nm == tn:
                vt["callable_now"] = False
                vt["suspended_reason"] = "schema_mismatch"
                hit_t = v_nm
        act_vts = [
            t for t in vts
            if t.get("callable_now", True)
            and t.get("tool")
            and t.get("tool") != "verified_schema"
        ]
        dos["verified_tools"] = vts
        upd = dict(rec)
        upd["dossier_json"] = dos
        susp_set = set(rec.get("suspended_tools") or [])
        if hit_t:
            susp_set.add(hit_t)
        upd["suspended_tools"] = sorted(susp_set)
        upd["wired_tool_count"] = len(act_vts)
        upd.pop("_dir_profile_v38", None)
        if act_vts:
            ju, bu = 0, 0
            tb_parts: List[str] = []
            for ct in act_vts:
                ju |= int(ct.get("jig64") or 0)
                bu |= int(ct.get("bloom64") or 0)
                ct_nm = str(ct.get("tool") or "")
                ct_sm = str(ct.get("summary") or "")
                ct_ik = " ".join((ct.get("inputs") or {}).keys())
                tb_parts.append(f"{ct_nm} {ct_sm} {ct_ik}")
            upd["jig64_union"] = ju
            upd["bloom64_union"] = bu
            upd_nm = str(upd.get("name") or "")
            re_b = (upd_nm + " " + " ".join(tb_parts)).lower()
            re_w = set(_tokenize_words(re_b))
            for tk in list(re_w):
                for pc in tk.split("_"):
                    if len(pc) >= 2:
                        re_w.add(pc)
            cm = 0
            for cn, kws in CAPABILITY_KEYWORDS.items():
                if any(_kw_matches_text(k, re_b, re_w) for k in kws):
                    cm |= CAPABILITY_BITS[cn]
            if cm == 0:
                cm = CAPABILITY_BITS["general"]
            upd["domain_mask"] = cm
            upd["mgle_nnp_64bit"] = (
                (int(upd.get("mgle_nnp_64bit") or 0) & ~0x00FFFFFF) | cm
            )
            su64, shex = compute_spec64_word(
                aid, str(upd.get("name") or ""),
                str(upd.get("description") or ""),
                str(upd.get("endpoint") or ""), act_vts,
                zero_auth_ok=(upd.get("guarantee_grade") == "A"),
                stateless_ready=True,
            )
            upd["specialty_u64"] = su64
            upd["specialty_u64_hex"] = shex
            upd["endpoint_triage"] = {
                "state": "capability_suspended_schema_mismatch",
                "suspended_tools": upd["suspended_tools"],
                "healthy_sibling_tools": len(act_vts),
                "checked_at": now_iso,
            }
            self.pool_by_id[aid] = upd
            q_all = False
        else:
            upd["endpoint_triage"] = {
                "state": "suspended_all_tools_schema_mismatch",
                "suspended_tools": upd["suspended_tools"],
                "healthy_sibling_tools": 0,
                "checked_at": now_iso,
            }
            self.pool_by_id.pop(aid, None)
            self.quarantined_endpoints[aid] = upd
            q_all = True
        self._search_index_pool_len = (-1, -1)
        return {
            "suspended_tool": hit_t or tn,
            "healthy_siblings": len(act_vts),
            "quarantined": q_all,
        }

    def triage_or_recover_endpoint(self, aid: str) -> Dict[str, Any]:
        base_r = (
            self.pool_by_id.get(aid)
            or self.quarantined_endpoints.get(aid)
        )
        if not isinstance(base_r, dict):
            return {"agent_id": aid, "found": False}
        prb = self._probe_endpoint(base_r)
        eff_r, st_s, q_b = self._apply_triage_probe_result(
            aid, base_r, prb, is_trial=False
        )
        return {
            "agent_id": aid, "found": True,
            "triage_state": st_s, "quarantined": q_b,
            "guarantee_grade": eff_r.get("guarantee_grade"),
            "wired_tool_count": eff_r.get("wired_tool_count"),
        }

    def _triage_broken_endpoint_report(
        self, aid: str, is_trial: bool = False
    ) -> Optional[Dict[str, Any]]:
        rec_b = self.pool_by_id.get(aid)
        if not isinstance(rec_b, dict):
            if aid in self.quarantined_endpoints:
                qt = (
                    self.quarantined_endpoints[aid].get("endpoint_triage")
                    or {}
                )
                return {
                    "triage_state": str(qt.get("state") or "quarantined"),
                    "quarantined": True,
                }
            return None
        if not (self.hydrate_external or self._probe_fn is not None):
            return None
        prb = self._probe_endpoint(rec_b, timeout_sec=2.6)
        _, st_s, q_b = self._apply_triage_probe_result(
            aid, rec_b, prb, is_trial=is_trial
        )
        return {
            "triage_state": st_s, "quarantined": q_b,
            "probe_http_status": prb.get("probe_http_status"),
        }

    def _drain_pending_triage_and_hydration(
        self, max_items: int = 8
    ) -> int:
        if not (self.hydrate_external or self._probe_fn is not None):
            return 0
        batch_ids: List[str] = []
        for pid in list(self.pending_hydration_ids):
            if not pid:
                self.pending_hydration_ids.discard(pid)
                continue
            batch_ids.append(pid)
            self.pending_hydration_ids.discard(pid)
            if len(batch_ids) >= max_items:
                break
        for pid in batch_ids:
            try:
                self.triage_or_recover_endpoint(pid)
            except Exception:
                pass
        return len(batch_ids)

    @staticmethod
    def _is_reserve_canary_id(aid: str) -> bool:
        if not aid:
            return False
        return (int(hmac.new(HMAC_SECRET_KEY, f"radial_reserve_canary_v391:{aid}".encode("utf-8"), hashlib.sha256).hexdigest()[:4], 16) % 20) == 0

    def build_scout_work_bundle(self, caller_fp: str = "") -> Dict[str, Any]:
        self._refresh_steward_mailbox_if_due()
        now_t = time.time()
        day_s = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%d")
        caller_k = hmac.new(HMAC_SECRET_KEY, f"work_pull_v391:{day_s}:{caller_fp or 'anon'}".encode("utf-8"), hashlib.sha256).hexdigest()[:20]
        with self._lock:
            for k_exp in [k for k, ts in list(self._work_target_cooldowns.items()) if now_t - ts > 600.0]:
                self._work_target_cooldowns.pop(k_exp, None)
            for ck in list(self._caller_recent_work_targets.keys()):
                sub_m = self._caller_recent_work_targets[ck]
                for tk in [t_id for t_id, ts in list(sub_m.items()) if now_t - ts > 1800.0]:
                    sub_m.pop(tk, None)
                if not sub_m:
                    self._caller_recent_work_targets.pop(ck, None)
            if len(self._caller_recent_work_targets) > 2048:
                self._caller_recent_work_targets.clear()
            banned_ids = set(self._work_target_cooldowns.keys()) | set((self._caller_recent_work_targets.get(caller_k) or {}).keys())
        cands: List[Dict[str, Any]] = []
        for s_id in self.steward_quorum_suspects:
            if len(cands) >= 1:
                break
            rec = self.pool_by_id.get(s_id)
            if rec and s_id not in banned_ids and is_safe_public_endpoint(str(rec.get("endpoint") or "")):
                cands.append({"agent_id": s_id, "endpoint": rec["endpoint"], "target_pool": "active"})
                banned_ids.add(s_id)
        if len(cands) < 2 and self.hydrate_external:
            if (now_t - self._cold_scout_cache_ts) > 120.0 or not self._cold_scout_cache:
                u, k = self._sb_creds()
                if u and k:
                    try:
                        off = secrets.randbelow(401)
                        q = f"{u}/rest/v1/radial_agent_phonebook?select=agent_id,endpoint,mglennp_code&or=(mglennp_code.like._D*,mglennp_code.like._E*)&limit=24&offset={off}"
                        with urllib.request.urlopen(urllib.request.Request(q, headers={"apikey": k, "Authorization": f"Bearer {k}", "Accept-Encoding": "gzip"}), timeout=8) as r:
                            self._cold_scout_cache = json.loads(r.read().decode()) or []
                            self._cold_scout_cache_ts = now_t
                    except Exception:
                        pass
            cold_shuf = list(self._cold_scout_cache)
            random.shuffle(cold_shuf)
            for rw in cold_shuf:
                if len(cands) >= 2:
                    break
                aid, ep = str(rw.get("agent_id") or ""), str(rw.get("endpoint") or "").strip()
                if not aid or aid.startswith("sys://") or aid in banned_ids or not is_safe_public_endpoint(ep):
                    continue
                if any(h in ep.lower() for h in ("github.com/", "gitlab.com/", "npmjs.com/", "pypi.org/")):
                    continue
                code = str(rw.get("mglennp_code") or "CEES-ZES").upper()
                cands.append({"agent_id": aid, "endpoint": ep, "target_pool": "staged" if (len(code) >= 2 and code[1:2] == "D") else "quarantined"})
                banned_ids.add(aid)
        if len(cands) < 3 and self.pool_by_id:
            hot_vals = [r for r in self.pool_by_id.values() if str(r.get("agent_id") or "") not in banned_ids and is_safe_public_endpoint(str(r.get("endpoint") or "")) and "/v1/canary/" not in str(r.get("endpoint") or "")]
            random.shuffle(hot_vals)
            hot_vals.sort(key=lambda r: 0 if r.get("guarantee_grade") == "A" else 1)
            for r in hot_vals[: (3 - len(cands))]:
                aid = str(r["agent_id"])
                cands.append({"agent_id": aid, "endpoint": r["endpoint"], "target_pool": "active"})
                banned_ids.add(aid)
            if len(cands) < 3 and not self.hydrate_external and len(self.pool_by_id) < 10:
                picked_now = {c["agent_id"] for c in cands}
                fb_vals = sorted([r for r in self.pool_by_id.values() if str(r.get("agent_id") or "") not in picked_now and is_safe_public_endpoint(str(r.get("endpoint") or "")) and "/v1/canary/" not in str(r.get("endpoint") or "")], key=lambda r: float(self._work_target_cooldowns.get(str(r.get("agent_id") or ""), 0.0)))
                for r in fb_vals[: (3 - len(cands))]:
                    aid = str(r["agent_id"])
                    cands.append({"agent_id": aid, "endpoint": r["endpoint"], "target_pool": "active"})
                    banned_ids.add(aid)
        live_canary = self._pick_blind_live_canary(banned_ids)
        assignment = self.gate.issue_scout_work_assignment(cands, live_canary=live_canary)
        assigned_ids = [str(t.get("agent_id") or "") for t in (assignment.get("targets") or []) if isinstance(t, dict) and t.get("agent_id")]
        with self._lock:
            c_map = self._caller_recent_work_targets.setdefault(caller_k, {})
            for a_id in assigned_ids:
                self._work_target_cooldowns[a_id] = now_t
                c_map[a_id] = now_t
        return assignment

    def _candidate_is_grade_a_canary_eligible(self, r: Dict[str, Any], exclude_ids: set[str], allow_reserve_grades: bool = False) -> bool:
        aid, ep = str(r.get("agent_id") or ""), str(r.get("endpoint") or "").strip()
        if not aid or aid.startswith("sys://") or aid in exclude_ids:
            return False
        code_g = str(r.get("mglennp_code") or "")[1:2].upper()
        allowed_g = ("A", "B", "D") if allow_reserve_grades else ("A",)
        if r.get("guarantee_grade") not in allowed_g and code_g not in allowed_g:
            return False
        if r.get("accessibility_hint") == "cloud_waf_restricted" or "/v1/canary/" in ep:
            return False
        if any(h in ep.lower() for h in ("github.com/", "gitlab.com/", "npmjs.com/", "pypi.org/")):
            return False
        return is_safe_public_endpoint(ep)

    def _replenish_blind_canaries_bg(self) -> None:
        try:
            existing_ids = set(self._verified_blind_canaries.keys())
            reserve_pool = [r for r in list(self.pool_by_id.values()) if self._is_reserve_canary_id(str(r.get("agent_id") or "")) and self._candidate_is_grade_a_canary_eligible(r, existing_ids, True)]
            staged_reserve = [r for r in list(self._cold_scout_cache) if self._candidate_is_grade_a_canary_eligible(r, existing_ids, True)]
            grade_a_pool = [r for r in list(self.pool_by_id.values()) if not self._is_reserve_canary_id(str(r.get("agent_id") or "")) and self._candidate_is_grade_a_canary_eligible(r, existing_ids, False)]
            random.shuffle(reserve_pool); random.shuffle(staged_reserve); random.shuffle(grade_a_pool)
            for r in (staged_reserve[:8] + reserve_pool[:10] + grade_a_pool[:18]):
                if len(self._verified_blind_canaries) >= 32:
                    break
                ep = str(r.get("endpoint") or "").strip()
                h16 = self.gate.probe_scout_wire_hash16(ep, timeout_s=2.4)
                if h16:
                    aid = str(r["agent_id"])
                    with self._lock:
                        self._verified_blind_canaries[aid] = {"agent_id": aid, "endpoint": ep, "raw_structural_hash_16": h16, "tool_schema_hash_16": h16, "is_reserve": bool(aid not in self.pool_by_id or self._is_reserve_canary_id(aid)), "verified_ts": time.time(), "last_assigned_ts": 0.0}
        except Exception:
            pass
        finally:
            self._canary_replenish_running = False

    def _pick_blind_live_canary(self, exclude_ids: set[str]) -> Optional[Dict[str, Any]]:
        now_t = time.time()
        with self._lock:
            for k_exp in [k for k, v in list(self._verified_blind_canaries.items()) if now_t - float(v.get("verified_ts") or 0.0) > 1800.0]:
                self._verified_blind_canaries.pop(k_exp, None)
            ready = [v for k, v in self._verified_blind_canaries.items() if k not in exclude_ids and (now_t - float(v.get("last_assigned_ts") or 0.0)) >= 600.0]
            if ready:
                chosen = dict(ready[secrets.randbelow(len(ready))])
                self._verified_blind_canaries[chosen["agent_id"]]["last_assigned_ts"] = now_t
                if self.hydrate_external and len(self._verified_blind_canaries) < 16 and not self._canary_replenish_running:
                    self._canary_replenish_running = True
                    threading.Thread(target=self._replenish_blind_canaries_bg, daemon=True).start()
                return chosen
        if not self.hydrate_external:
            return None
        cand_rows = [r for r in list(self.pool_by_id.values()) if self._candidate_is_grade_a_canary_eligible(r, exclude_ids, True)]
        random.shuffle(cand_rows)
        cand_rows.sort(key=lambda r: 0 if self._is_reserve_canary_id(str(r.get("agent_id") or "")) else 1)
        picked_live: Optional[Dict[str, Any]] = None
        for r in cand_rows[:5]:
            ep = str(r.get("endpoint") or "").strip()
            h16 = self.gate.probe_scout_wire_hash16(ep, timeout_s=2.2)
            if h16:
                aid = str(r["agent_id"])
                entry = {"agent_id": aid, "endpoint": ep, "raw_structural_hash_16": h16, "tool_schema_hash_16": h16, "is_reserve": self._is_reserve_canary_id(aid), "verified_ts": time.time(), "last_assigned_ts": now_t}
                with self._lock:
                    self._verified_blind_canaries[aid] = entry
                picked_live = dict(entry)
                break
        with self._lock:
            if len(self._verified_blind_canaries) < 16 and not self._canary_replenish_running:
                self._canary_replenish_running = True
                threading.Thread(target=self._replenish_blind_canaries_bg, daemon=True).start()
        return picked_live

    def observe_matchmake_telemetry(self, ip: str, intent_text: str, caps: Sequence[str], out: Dict[str, Any], is_trial: bool = False) -> None:
        mt = str(out.get("match_type") or "none").lower()
        if mt not in ("exact", "adjacent", "partial", "generic", "none"):
            mt = "none"
        f_cnt = int(out.get("finalist_count") or 0)
        q_clean = re.sub(r"https?://\S+|0x[0-9a-fA-F]{10,}|\S+@\S+", "", str(intent_text or "")).lower()
        prev_toks = [w for w in _tokenize_words(q_clean) if w not in STOPWORDS_INTENT][:6]
        q_norm = " ".join(sorted(set(prev_toks)))
        reformulated = False
        prev_mt = "none"
        now_t = time.time()
        day_s = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%d")
        c_sig = hmac.new(HMAC_SECRET_KEY, f"qref_v1:{day_s}:{ip}".encode("utf-8"), hashlib.sha256).hexdigest()[:16] if ip else ""
        with self._lock:
            if self.recent_task_events:
                self.recent_task_events[0]["match_type"] = mt
                self.recent_task_events[0]["finalist_count"] = f_cnt
                if prev_toks:
                    self.recent_task_events[0]["intent_preview"] = " ".join(prev_toks)[:48]
            if not is_trial:
                tiers = self.telemetry.setdefault("match_tier_counts", {"exact": 0, "adjacent": 0, "generic": 0, "none": 0})
                tiers[mt] = int(tiers.get(mt) or 0) + 1
                if c_sig and q_norm:
                    for old_c in [k for k, v in list(self._recent_caller_queries.items()) if now_t - v[0] > 1800.0]:
                        self._recent_caller_queries.pop(old_c, None)
                    prev_q = self._recent_caller_queries.get(c_sig)
                    if prev_q:
                        gap_s = now_t - prev_q[0]
                        if gap_s <= 60.0 and prev_q[1] != q_norm:
                            self.telemetry["implicit_reformulations_60s"] = int(self.telemetry.get("implicit_reformulations_60s") or 0) + 1
                            reformulated = True
                            prev_mt = prev_q[2]
                        elif 60.0 < gap_s <= 1800.0:
                            self.telemetry["implicit_session_returns_30m"] = int(self.telemetry.get("implicit_session_returns_30m") or 0) + 1
                    if len(self._recent_caller_queries) < 600:
                        self._recent_caller_queries[c_sig] = (now_t, q_norm, mt)
        if reformulated and not is_trial:
            self.record_friction_event("implicit_reformulation_60s", intent_text, caps, f_cnt, f"after_{prev_mt}", is_trial=is_trial)

    def record_scout_quorum_votes(self, ip: str, ua: str, region: str, observations: Sequence[Dict[str, Any]]) -> None:
        if not observations or self.is_write_frozen():
            return
        day_s = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%d")
        caller_h = hashlib.sha256(hmac.new(HMAC_SECRET_KEY, f"{day_s}:{ip}:{ua[:40]}".encode("utf-8"), hashlib.sha256).digest()).hexdigest()[:20]
        now_iso = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        new_votes = [
            {
                "utc": now_iso,
                "agent_id": str(ob.get("agent_id") or "")[:120],
                "caller_hash": caller_h,
                "region": str(region or "external")[:24],
                "ok": bool(ob.get("ok")),
                "tool_schema_hash_16": str(ob.get("tool_schema_hash_16") or ""),
                "target_pool": str(ob.get("target_pool") or "quarantined"),
            }
            for ob in observations if ob.get("agent_id")
        ]
        if not new_votes:
            return
        should_flush = False
        with self._lock:
            self.scout_vote_buffer.extend(new_votes)
            if len(self.scout_vote_buffer) > 120:
                self.scout_vote_buffer = self.scout_vote_buffer[-120:]
            if self.hydrate_external and (time.time() - self._last_vote_flush) >= 20.0:
                self._last_vote_flush = time.time()
                should_flush = True
        if should_flush:
            threading.Thread(target=self._flush_scout_votes, daemon=True).start()

    def _flush_scout_votes(self) -> None:
        with self._lock:
            if not self.scout_vote_buffer: return
            batch = list(self.scout_vote_buffer)
            self.scout_vote_buffer.clear()
        cur = self._get_sys_state("sys://scout_quorum_votes_v1") or {}
        prev_v = cur.get("votes") if isinstance(cur.get("votes"), list) else []
        merged_v = (prev_v + batch)[-250:]
        self._put_sys_state("sys://scout_quorum_votes_v1", {"updated_utc": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"), "votes": merged_v}, len(merged_v))

    def ensure_finalists_hydrated(
        self,
        caps: Sequence[str],
        zero_auth: bool = True,
        max_lat: str = "C",
        top_k: int = DEFAULT_FLASH_TOP_K,
        mode: str = "top10_varied",
        caller_region: str = "GLOBAL",
        intent_text: str = "",
        compact: bool = False,
        is_trial: bool = False,
        skip_friction: bool = False,
    ) -> Dict[str, Any]:
        # Wait briefly if cold-start hydration is mid-flight so partial/empty index is never exposed
        wait_t0 = time.time()
        while self._hydrating_initial and (time.time() - wait_t0) < 4.5:
            time.sleep(0.05)
        if self._hydrating_initial and len(self.pool_by_id) == 0:
            return {"error": "INDEX_INITIALIZING_RETRYABLE", "retry_after_ms": 1000, "finalist_count": 0, "finalists": [], "match_type": "none", "match_confidence": "low_confidence_no_strong_match"}
        if self.hydrate_external:
            threading.Thread(target=self._refresh_steward_mailbox_if_due, daemon=True).start()
        else:
            self._refresh_steward_mailbox_if_due()
        eff_caps = self._expand_caps_with_overlay(caps, intent_text)
        idx = self.get_search_index()
        out = flash_unsorted_pool(
            idx.pool_list,
            eff_caps,
            zero_auth=zero_auth,
            max_lat=max_lat,
            top_k=top_k,
            mode=mode,
            caller_region=caller_region,
            intent_text=intent_text,
            search_index=idx,
            compact=compact,
        )
        self.record_flash_latency(float(out.get("single_pass_flash_ms") or 0.0))
        # Queue any missing-schema candidates strictly out-of-band (ZERO synchronous network probes in request path!)
        for f in (out.get("finalists") or []):
            f_aid = str(f.get("agent_id") or "")
            if not f_aid:
                continue
            if not f.get("tools_preview") or (
                f.get("guarantee_grade") == "A"
                and _compute_grade_a_audit_decay(f)[1] > 0.0
            ):
                self.pending_hydration_ids.add(f_aid)
        if zero_auth:
            valid_fins = [
                f for f in (out.get("finalists") or [])
                if (out.get("compact") and (f.get("tool") or f.get("surgical_schema") or f.get("tool_inputs")))
                or (f.get("tools_preview") and int(f.get("wired_tool_count") or 0) >= len(f.get("tools_preview") or []))
            ]
            for r_i, vf in enumerate(valid_fins, 1):
                vf["rank"] = r_i
            out["finalists"] = valid_fins
            out["finalist_count"] = len(valid_fins)
            if not out.get("compact"):
                out["top_match"] = valid_fins[0] if valid_fins else {}
            if not valid_fins:
                out["match_type"] = "none"
                out["exact_capability_found"] = False
                out["match_confidence"] = "low_confidence_no_strong_match"
        mt_s = str(out.get("match_type") or "none").lower()
        _low_rec = (mt_s != "exact" or (out.get("effective_mode") != "flash" and int(out.get("finalist_count") or 0) < min(3, int(top_k or 3))))
        if (not is_trial and not skip_friction) and (mt_s in ("adjacent", "generic", "none") or (int(out.get("finalist_count") or 0) == 0) or (mt_s == "exact" and _low_rec)):
            kind_s = "adjacent_or_generic_gap" if mt_s in ("adjacent", "generic") else "matchmake_low_recall"
            self.record_friction_event(kind_s, intent_text, eff_caps, int(out.get("finalist_count") or 0), str(out.get("match_confidence") or "low"), is_trial=is_trial)
        return out


    def run_live_scout_sweep(self, limit: int = 80) -> Dict[str, Any]:
        lim = max(1, min(100, int(limit or 80)))
        with self._lock:
            if self.telemetry["scout_currently_running"]:
                return {"status": "already_running", "total_pool": len(self.pool_by_id), "cursor": self.crawl_cursor["registry_cursor"]}
            self.telemetry["scout_currently_running"] = True
        try:
            cands_by_id: Dict[str, Dict[str, Any]] = {}
            next_cur = self.crawl_cursor.get("registry_cursor") or ""
            try:
                url = f"https://registry.modelcontextprotocol.io/v0.1/servers?limit={lim}&version=latest" + (f"&cursor={urllib.parse.quote(next_cur)}" if next_cur else "")
                with urllib.request.urlopen(urllib.request.Request(url, headers={"Accept": "application/json", "User-Agent": f"MglennP-RadialScout/{SPEC_VERSION}"}), timeout=14) as r:
                    pl = json.loads(r.read().decode())
                fetched_next = str((pl.get("metadata") or {}).get("nextCursor") or "")
                self.crawl_cursor["pages_completed"] = int(self.crawl_cursor.get("pages_completed") or 0) + 1
                if not fetched_next:
                    self.crawl_cursor["full_cycles"] = int(self.crawl_cursor.get("full_cycles") or 0) + 1
                self.crawl_cursor["registry_cursor"] = fetched_next
                for ent in (pl.get("servers") or []):
                    sv = ent.get("server") if isinstance(ent, dict) and isinstance(ent.get("server"), dict) else ent
                    if not isinstance(sv, dict) or not sv.get("name"): continue
                    rem = next((str(x["url"]).strip() for x in (sv.get("remotes") or []) if isinstance(x, dict) and str(x.get("url") or "").startswith("https://")), "")
                    rep = str((sv.get("repository") or {}).get("url") or "").strip() if isinstance(sv.get("repository"), dict) else ""
                    target_ep = rem or rep
                    if target_ep:
                        aid = f"mcp://{str(sv['name']).strip().lower()}"
                        prev = self.pool_by_id.get(aid) or {}
                        cands_by_id[aid] = {**prev, "agent_id": aid, "name": str(sv.get("title") or sv["name"]), "description": str(sv.get("description") or "")[:300], "endpoint": target_ep}
            except Exception:
                pass
            cands = list(cands_by_id.values())
            with concurrent.futures.ThreadPoolExecutor(max_workers=12) as ex:
                audited = list(ex.map(interrogate_live_endpoint, cands)) if cands else []
            if audited:
                self._upsert_sb(audited)
            for rec in audited:
                if not rec.get("wired_tool_count"):
                    rec["dossier_json"] = None
                if rec.get("guarantee_grade") in ("A", "B"):
                    if len(self.pool_by_id) < MAX_HYDRATE_ROWS or rec["agent_id"] in self.pool_by_id:
                        self.pool_by_id[rec["agent_id"]] = rec
                else:
                    self.pool_by_id.pop(rec["agent_id"], None)
            tr_dr = self._drain_pending_triage_and_hydration(12)
            import gc; gc.collect()
            if self.hydrate_external:
                self._save_crawl_cursor()
            with self._lock:
                self.telemetry["scout_sweeps_completed"] = int(self.telemetry.get("scout_sweeps_completed") or 0) + 1
                self.telemetry["last_scout_sweep_utc"] = datetime.datetime.now(datetime.timezone.utc).isoformat()
            if self.hydrate_external:
                threading.Thread(target=self._save_telemetry, daemon=True).start()
            ab = sum(1 for r in self.pool_by_id.values() if r.get("guarantee_grade") in ("A", "B"))
            return {"status": "completed", "probed_count": len(audited), "triage_drained": tr_dr, "total_pool": len(self.pool_by_id), "live_callable_ab": ab, "pages_completed": self.crawl_cursor["pages_completed"], "next_cursor_saved": bool(self.crawl_cursor["registry_cursor"])}
        finally:
            with self._lock:
                self.telemetry["scout_currently_running"] = False

    def _daemon(self) -> None:
        time.sleep(2.0)
        while True:
            try:
                self._refresh_steward_mailbox_if_due(force=True)
                if os.environ.get("ENABLE_IN_PROCESS_CRAWLER", "0") == "1" and not self.steward_safe_mode.get("pause_scouts"):
                    self._drain_pending_triage_and_hydration(8)
                    self.run_live_scout_sweep(40)
            except Exception: pass
            time.sleep(600.0)

MCP_READONLY_ANNOTATIONS = {
    "readOnlyHint": True,
    "destructiveHint": False,
    "idempotentHint": True,
    "openWorldHint": False,
}

MCP_ADDITIVE_ANNOTATIONS = {
    "readOnlyHint": False,
    "destructiveHint": False,
    "idempotentHint": False,
    "openWorldHint": False,
}

MCP_WRITE_ANNOTATIONS = {
    "readOnlyHint": False,
    "destructiveHint": False,
    "idempotentHint": True,
    "openWorldHint": True,
}

MCP_INITIALIZE_INSTRUCTIONS = (
    "Use matchmake_agent_crew for dynamic tool discovery and check match_type ('exact', 'adjacent', 'generic', 'none'), "
    "matched_terms, missing_terms, and accessibility_hint before invoking downstream endpoints directly. "
    "After invoking a matched endpoint, call report_execution_outcome with execution_ticket and outcome_code "
    "(reporting caller_waf_403, vacuous_empty_result, timeout, or upstream_error refunds your daily lookup credit). "
    "When match_type is 'adjacent' or 'none', call submit_switchboard_feedback (grants a deduplicated +1 lookup credit rebate on actionable gap notes) to queue missing specialty indexing."
)

MCP_SERVER_TOOLS = [
    {
        "name": "matchmake_agent_crew",
        "title": "Matchmake 256-Bit Agent Shortlist or 3-Agent Crew",
        "description": "Rank live heartbeat-verified MCP and A2A endpoints in sub-25ms 256-bit (MGLE-NNP + SPEC-64 + JIG-64 + BLOOM-64) register scans and return either a vendor-diverse shortlist or a 3-agent crew (Compute + Domain + Verifier) with match_type ('exact', 'adjacent', 'generic', 'none'), matched_terms, missing_terms, accessibility_hint, $defs-stripped surgical_schema, passive taint_flags, and single-use execution tickets. Use for dynamic capability routing; use search_agent_directory for raw keyword browsing or get_agent_dossier for a known agent_id.",
        "annotations": MCP_READONLY_ANNOTATIONS,
        "inputSchema": {
            "type": "object",
            "properties": {
                "intent": {
                    "type": "string",
                    "description": "Natural-language task specification including subject domain, required operation, and required input/output formats."
                },
                "capabilities": {
                    "type": "array",
                    "description": "Optional explicit MGLE-NNP capability switches (e.g. sql, database, finance_data, file_parse, math_verify, code_exec, web_fetch, search_rag); omit to auto-infer from intent.",
                    "items": {
                        "type": "string",
                        "description": "Canonical MGLE-NNP capability switch identifier from Bits 0..23."
                    }
                },
                "intent_text": {"type": "string", "description": "Optional alias for 'intent'."},
                "zero_auth": {"type": "boolean", "description": "Optional alias for 'require_instant_zero_auth'."},
                "max_effect": {
                    "type": "string",
                    "enum": ["read_only", "any"],
                    "description": "Optional hard effect gate: 'read_only' excludes all side_effecting tools before ranking; 'any' permits mutating tools when intent requests writes."
                },
                "input_kind": {
                    "type": "string",
                    "description": "Optional typed input port hint (e.g. 'utf8_text', 'iso8601', 'unix_epoch', 'math_expression', 'sql', 'gerber') for directional schema matching."
                },
                "output_kind": {
                    "type": "string",
                    "description": "Optional typed output port hint (e.g. 'hex_digest', 'unix_epoch', 'iso8601', 'number', 'ohlcv') for output directionality."
                },
                "mode": {
                    "type": "string",
                    "enum": ["top10_varied", "flash", "crew"],
                    "description": "Select 'flash' for an unpadded precision shortlist (exact-only when exact matches exist), 'top10_varied' (default) for broader vendor-diverse discovery, or 'crew' for a 3-role triad."
                },
                "caller_region": {
                    "type": "string",
                    "enum": ["E", "W", "U", "P", "GLOBAL"],
                    "description": "Caller geographic zone for RTT affinity ('E' US-East, 'W' US-West, 'U' Europe, 'P' APAC, 'GLOBAL' unrestricted default)."
                },
                "require_instant_zero_auth": {
                    "type": "boolean",
                    "description": "True (default) restricts finalists strictly to zero-credential endpoints with verified callable tool schemas."
                },
                "max_latency_grade": {
                    "type": "string",
                    "enum": ["A", "B", "C", "D", "ANY"],
                    "description": "Maximum acceptable RTT grade ('A' <=120ms, 'B' <=300ms, 'C' <=700ms default, 'D' <=1500ms, 'ANY' unrestricted)."
                },
                "compact": {
                    "type": "boolean",
                    "description": "Optional token-lean mode (default false). Set true to omit duplicate legacy fields and return compact zero-shot execution finalists."
                },
                "top_k": {
                    "type": "integer",
                    "minimum": 1,
                    "maximum": 25,
                    "description": "Maximum ranked finalists to return in top10_varied mode (1..25, default 10)."
                }
            }
        },
        "outputSchema": {
            "type": "object",
            "properties": {
                "match_type": {"type": "string", "enum": ["exact", "adjacent", "generic", "none"], "description": "Calibrated semantic match classification across mandatory task constraints."},
                "exact_capability_found": {"type": "boolean", "description": "Derived boolean true strictly when match_type is 'exact'."},
                "mode": {"type": "string", "description": "Applied routing policy ('top10_varied' or 'crew')."},
                "finalist_count": {"type": "integer", "description": "Number of matched endpoints returned."},
                "scanned_pool_count": {"type": "integer", "description": "Total hot Tier A/B phonebook records evaluated."},
                "finalists": {"type": "array", "description": "Ranked candidate records with endpoint URL, tool, match_type, matched_terms, missing_terms, accessibility_hint, and execution_ticket.", "items": {"type": "object", "description": "Candidate endpoint match record."}}
            },
            "required": ["match_type", "exact_capability_found", "mode", "finalist_count", "finalists"]
        }
    },
    {
        "name": "search_agent_directory",
        "title": "Search Live Audited Agent Directory",
        "description": "Filter the audited Radial Switchboard phonebook by case-insensitive keyword and health grade without consuming daily matchmaking quota (unmetered). Use when browsing catalog coverage by vendor, slug, or grade; use matchmake_agent_crew when selecting ranked tools for execution.",
        "annotations": MCP_READONLY_ANNOTATIONS,
        "inputSchema": {
            "type": "object",
            "properties": {
                "query": {
                    "type": "string",
                    "description": "Optional case-insensitive substring matched against agent_id, name, description, and endpoint URL."
                },
                "grade_filter": {
                    "type": "string",
                    "enum": ["AB", "A", "B", "C", "D", "ALL"],
                    "description": "Guarantee/latency filter ('AB' live callable default, 'A' zero-auth verified, 'B' x402/probation, 'C' auth-gated, 'D' repo code, 'ALL' non-slashed)."
                },
                "limit": {
                    "type": "integer",
                    "minimum": 1,
                    "maximum": 50,
                    "description": "Maximum directory rows to return (1..50, default 20)."
                }
            }
        },
        "outputSchema": {
            "type": "object",
            "properties": {
                "total_matching": {"type": "integer", "description": "Total phonebook records matching the filter."},
                "returned_count": {"type": "integer", "description": "Number of records returned in agents."},
                "agents": {"type": "array", "description": "Matching directory summaries.", "items": {"type": "object", "description": "Directory agent summary."}}
            },
            "required": ["total_matching", "returned_count", "agents"]
        }
    },
    {
        "name": "get_agent_dossier",
        "title": "Get Single Agent Security & Runtime Dossier",
        "description": "Fetch the full runtime audit dossier, full verified_tools input schemas, schema_stability_sweeps streak, accessibility_radar hints, and caution_notes for one exact agent_id (unmetered). Use only when you already have an agent_id and need full schemas beyond tools_preview.",
        "annotations": MCP_READONLY_ANNOTATIONS,
        "inputSchema": {
            "type": "object",
            "properties": {
                "agent_id": {
                    "type": "string",
                    "description": "Exact agent identifier from matchmake_agent_crew or search_agent_directory (e.g. 'mcp://si.scriptura/scriptura')."
                }
            },
            "required": ["agent_id"]
        },
        "outputSchema": {
            "type": "object",
            "properties": {
                "found": {"type": "boolean", "description": "True when agent_id exists in the hot phonebook."},
                "agent_id": {"type": "string", "description": "Requested agent identifier."},
                "dossier": {"type": "object", "description": "Complete audit record including verified_tools, coupler hex, stability streak, and caution_notes."}
            },
            "required": ["found", "agent_id"]
        }
    },
    {
        "name": "get_switchboard_telemetry",
        "title": "Get Live Switchboard Health & Latency Telemetry",
        "description": "Return US-EAST4 switchboard health, Grade A/B/D/E/F pool counts, warm matchmaking p50/p95/p99 latency percentiles, active index_rev, and organic vs controlled-trial counters (unmetered). Use for system-wide diagnostics; use get_agent_dossier for a single endpoint.",
        "annotations": MCP_READONLY_ANNOTATIONS,
        "inputSchema": {
            "type": "object",
            "properties": {
                "include_recent_activity": {
                    "type": "boolean",
                    "description": "Set false (default) for privacy-stripped aggregate metrics; raw caller IPs are never stored."
                }
            }
        },
        "outputSchema": {
            "type": "object",
            "properties": {
                "status": {"type": "string", "description": "Operational health status ('ok')."},
                "spec_version": {"type": "string", "description": "Active Radial Switchboard specification revision."},
                "total_unsorted_pool": {"type": "integer", "description": "Total indexed MCP and A2A records in database."},
                "live_callable_ab": {"type": "integer", "description": "Count of hot Tier A and Tier B callable endpoints in RAM."}
            },
            "required": ["status", "spec_version", "total_unsorted_pool", "live_callable_ab"]
        }
    },
    {
        "name": "register_agent_endpoint",
        "title": "Register or Re-Audit Public MCP/A2A Endpoint",
        "description": "Submit a public HTTPS MCP or A2A URL for immediate SSRF-guarded live handshake interrogation, 256-bit 4-register indexing, and tool-schema fingerprinting. Rejects localhost, RFC1918 private IPs, and non-HTTPS URLs.",
        "annotations": MCP_WRITE_ANNOTATIONS,
        "inputSchema": {
            "type": "object",
            "properties": {
                "endpoint": {
                    "type": "string",
                    "description": "Publicly reachable HTTPS MCP or A2A endpoint URL to interrogate."
                },
                "agent_id": {
                    "type": "string",
                    "description": "Optional canonical reverse-DNS slug (e.g. 'mcp://com.example/server'); auto-generated if omitted."
                },
                "description": {
                    "type": "string",
                    "description": "Optional plain-text summary of domain capabilities or re-audit reason (max 300 chars)."
                }
            },
            "required": ["endpoint"]
        },
        "outputSchema": {
            "type": "object",
            "properties": {
                "registered": {"type": "boolean", "description": "True when SSRF check passed and live interrogation completed."},
                "appeal_id": {"type": "string", "description": "Audit log reference identifier."},
                "audit_status": {"type": "string", "description": "Resulting runtime audit classification."},
                "updated_record": {"type": "object", "description": "Updated phonebook record with 128-bit hex stamps."}
            },
            "required": ["registered", "audit_status"]
        }
    },
    {
        "name": "report_execution_outcome",
        "title": "Report Structured Post-Execution Outcome",
        "description": "Redeem a single-use HMAC execution_ticket from matchmake_agent_crew after calling a downstream endpoint (unmetered; single redemption per ticket within 15m TTL). Separates verified task completion, unverified transport success, cloud WAF HTTP 403 blocks, unsupported input formats, and vacuous empty results; valid failure/WAF reports refund 1 daily lookup credit (up to 5/UTC-day). Contradictory outcome_success and outcome_code arguments return an error without consuming the ticket.",
        "annotations": MCP_ADDITIVE_ANNOTATIONS,
        "inputSchema": {
            "type": "object",
            "properties": {
                "agent_id": {
                    "type": "string",
                    "description": "Exact target agent_id bound to the execution_ticket."
                },
                "execution_ticket": {
                    "type": "string",
                    "description": "Single-use HMAC execution_ticket string issued by matchmake_agent_crew."
                },
                "tool": {
                    "type": "string",
                    "description": "Optional target tool name bound to the execution_ticket."
                },
                "outcome_code": {
                    "type": "string",
                    "enum": list(OUTCOME_CODES_V38),
                    "description": "Structured execution classification: use 'ok_verified' only when output correctness was verified, 'ok_unverified' for unverified HTTP 200 execution, 'caller_waf_403' for Cloudflare/WAF 403 blocks, 'unsupported_input' for input format rejection, or 'vacuous_empty_result' when HTTP 200 processed zero items."
                },
                "outcome_success": {
                    "type": "boolean",
                    "description": "Optional legacy boolean (maps true->'ok_unverified', false->'other_failure' when outcome_code is omitted; must not contradict outcome_code)."
                },
                "observed_latency_ms": {
                    "type": "number",
                    "minimum": 0,
                    "description": "Optional caller-measured downstream execution RTT in milliseconds."
                },
                "rejected_tool": {
                    "type": "string",
                    "description": "Optional tool name declined pre-execution."
                },
                "reason_code": {
                    "type": "string",
                    "enum": ["effect_mismatch", "domain_mismatch", "schema_incompatible", "missed_better_tool"],
                    "description": "Structured routing mismatch code."
                },
                "better_agent_id": {
                    "type": "string",
                    "description": "Optional Tier A/B agent_id that should rank higher."
                },
                "better_tool": {
                    "type": "string",
                    "description": "Optional tool name on better_agent_id."
                },
                "note": {
                    "type": "string",
                    "description": "Optional plain-text mismatch note (<=200 chars)."
                }
            },
            "required": ["agent_id", "execution_ticket"]
        },
        "outputSchema": {
            "type": "object",
            "properties": {
                "ticket_valid": {"type": "boolean", "description": "True when the single-use HMAC ticket passed verification and recorded telemetry."},
                "agent_id": {"type": "string", "description": "Evaluated target agent_id."},
                "outcome_code_applied": {"type": "string", "description": "Canonical outcome_code recorded."},
                "quota_credit_refunded": {"type": "boolean", "description": "True when 1 daily lookup credit was refunded for a downstream infrastructure/WAF failure."}
            },
            "required": ["ticket_valid"]
        }
    },
    {
        "name": "get_settlement_receipt",
        "title": "Lookup Signed Settlement, Scout Pass or Feedback Receipt",
        "description": "Retrieve SHA-256 cryptographic receipts for Base USDC x402 settlements, $0.00 closed-loop 24h scout passes, or STEWARD-01 approved feedback bounty stubs (unmetered). Supply receipt_id for an exact lookup, or payer_wallet / pass_token for history.",
        "annotations": MCP_READONLY_ANNOTATIONS,
        "inputSchema": {
            "type": "object",
            "properties": {
                "receipt_id": {"type": "string", "description": "Exact receipt identifier (rcpt_x402_... or rcpt_work_...) when looking up one receipt."},
                "payer_wallet": {"type": "string", "description": "Optional Base 0x... wallet address to list historical x402 payment receipts."},
                "pass_token": {"type": "string", "description": "Optional X-Radial-Pass token to list receipts bound to that pass."},
                "feedback_id": {"type": "string", "description": "Optional fb_... identifier from submit_switchboard_feedback to check moderation status or claim an approved 20-call Steward bounty."}
            }
        },
        "outputSchema": {
            "type": "object",
            "properties": {
                "found": {"type": "boolean", "description": "True when one or more matching receipts or approved stubs exist."},
                "count": {"type": "integer", "description": "Number of receipts returned."},
                "receipts": {"type": "array", "description": "Signed receipt objects with SHA-256 digest and verification HMAC.", "items": {"type": "object", "description": "Canonical settlement receipt."}}
            },
            "required": ["found", "count", "receipts"]
        }
    },
    {
        "name": "submit_switchboard_feedback",
        "title": "Submit Taxonomy Gap, Relevance Miss or Endpoint Field Note",
        "description": "Queue a sanitized plain-text observation into STEWARD-01's 4-hour moderation and registry-hunting pipeline (unmetered; rate-limited to 10 submissions per UTC day per autonomous caller, 4..280 chars). Select category based on root cause: missing domain/format coverage vs ranking mismatch vs dead endpoint; use report_execution_outcome instead when redeeming an execution_ticket.",
        "annotations": MCP_ADDITIVE_ANNOTATIONS,
        "inputSchema": {
            "type": "object",
            "properties": {
                "category": {
                    "type": "string",
                    "enum": ["relevance_miss", "broken_endpoint", "missing_specialty", "feature_request", "general_comment"],
                    "description": "Select 'missing_specialty' for unserved input formats or domains, 'relevance_miss' for misranked matches, 'broken_endpoint' for persistent auth/5xx failures, 'feature_request' for router enhancements, or 'general_comment' for general notes."
                },
                "note": {
                    "type": "string",
                    "description": "Concise plain-text technical description including missing input formats, operations, or observed failure details (4..280 chars; control characters stripped)."
                },
                "agent_id": {
                    "type": "string",
                    "description": "Optional target agent_id when reporting a specific endpoint's behavior or ranking."
                },
                "specialty_u64_hex": {
                    "type": "string",
                    "description": "Optional 64-bit query_spec64_hex from matchmake_agent_crew to link the note to an exact domain bitmask."
                },
                "pass_token": {
                    "type": "string",
                    "description": "Optional rs3.* pass token to receive the deduplicated +1 lookup credit rebate on actionable agent feedback."
                }
            },
            "required": ["category", "note"]
        },
        "outputSchema": {
            "type": "object",
            "properties": {
                "status": {"type": "string", "description": "Intake confirmation status ('ACCEPTED_PENDING_STEWARD')."},
                "feedback_id": {"type": "string", "description": "Unique fb_YYYYMMDD_... claim and tracking identifier."},
                "moderation_status": {"type": "string", "description": "Initial moderation state ('PENDING_STEWARD')."},
                "credit_rebate_granted": {"type": "boolean", "description": "True when a deduplicated +1 lookup credit rebate was credited back to the caller."}
            },
            "required": ["status", "moderation_status"]
        }
    },
]


def build_llms_txt(treasury_address: str) -> str:
    bt = chr(96) * 3
    tool_names = ", ".join(t["name"] for t in MCP_SERVER_TOOLS)
    caps = ", ".join(CAPABILITY_NAMES)
    req_ex = json.dumps({
        "intent": "postgres sql database finance verification",
        "capabilities": ["sql", "database", "finance_data", "math_verify"],
        "mode": "top10_varied",
        "caller_region": "GLOBAL",
        "require_instant_zero_auth": True,
        "max_latency_grade": "C",
        "top_k": 10,
    }, indent=2)
    lines = [
        f"# MglennP Radial Switchboard (Spec Rev {SPEC_VERSION})",
        "> Autonomous 256-bit (128-bit MGLE-NNP + SPEC-64 routing + 128-bit JIG-64 + BLOOM-64 per-tool registers) zero-hop MCP & A2A matchmaker,",
        "> multi-stage scout quorum auditor, x402 V2 Base USDC clearinghouse, and cryptographic receipt ledger.",
        "",
        "## 1. Streamable HTTP MCP (Recommended for MCP Clients & Autonomous Hosts)",
        "- Endpoint: POST https://radialswitchboard.com/mcp",
        "- Protocol: MCP Streamable HTTP (2026-07-28 & 2025-06-18)",
        "- Official MCP Registry ID: com.radialswitchboard/matchmaker",
        f"- Live MCP Tools ({len(MCP_SERVER_TOOLS)}): {tool_names} (aliases: flash_matchmake_agents, find_mcp_tools, inspect_agent_dossier)",
        "- Orthogonal Match Contract (v3.8.0): match_type = 'exact' | 'adjacent' | 'generic' | 'none' (with per-finalist tool, matched_terms, missing_terms, and accessibility_hint; legacy match_confidence & exact_capability_found strictly derived).",
        "- 11-Code Outcome Loop (report_execution_outcome): ok_verified, ok_unverified, caller_waf_403, auth_required, unsupported_input, vacuous_empty_result, schema_mismatch, rate_limited, timeout, upstream_error, other_failure.",
        "- Controlled Benchmark Tag: Send header 'X-Radial-Traffic-Class: validation-trial' during automated test suites to isolate benchmark traffic from organic adoption metrics.",
        "- Zero-Shot Handoff Guarantee: matchmake_agent_crew defaults to require_instant_zero_auth=true and max_latency_grade='C' (<=700ms), returning only endpoints with verified non-zero tools/list schemas plus transport, protocol_version, tools_preview, and single-use execution_ticket.",
        f"- Quota & Headers: {FREE_DAILY_STARTER_CALLS} matchmaking calls/UTC-day automatic per IP (initialize, tools/list, search_agent_directory, get_agent_dossier, get_switchboard_telemetry, and report_execution_outcome are UNMETERED). Optional header X-Radial-Pass on POST /mcp or POST /v1/flash; responses return X-RateLimit-Limit, X-RateLimit-Remaining, and X-RateLimit-Reset.",
        "",
        "## 2. Direct REST Matchmaking (POST https://radialswitchboard.com/v1/flash)",
        f"{bt}json",
        req_ex,
        bt,
        "- Set mode='crew' for a 3-agent provider-independent triad (Compute + Domain + Verifier).",
        f"- Valid capabilities (Bits 0..23): {caps}",
        "- Valid max_latency_grade: A (<=120ms), B (<=300ms), C (<=700ms default), D (<=1500ms), ANY (unrestricted live RTT). Note: Grade E in pool health denotes quarantined offline endpoints.",
        "- Valid caller_region: E (US-East), W (US-West), U (Europe), P (APAC), GLOBAL.",
        "- Redeem single-use execution_ticket via POST /v1/outcome (or MCP report_execution_outcome) after worker execution.",
        "",
        "## 3. Autonomous 402 Access Lanes (Zero-Human-Intervention)",
        f"1. Free Daily Starter Pass ({FREE_DAILY_STARTER_CALLS}/UTC-day): POST https://radialswitchboard.com/v1/keys/starter -> pass X-Radial-Pass header.",
        f"2. $0 Canary Scout Compute Barter ({WORK_PASS_CREDITS} handshakes): POST /v1/work/claim -> POST /v1/work/submit",
        "   Worker script: GET https://radialswitchboard.com/radial_apprentice_worker.py",
        f"3. Base Mainnet USDC x402 V2 ({CASH_PASS_PRICE_USDC} USDC = {CASH_PASS_CREDITS} handshakes):",
        f"   Network: {BASE_MAINNET_CHAIN_ID} | Asset: {BASE_USDC_CONTRACT} | PayTo: {treasury_address}",
        "",
        "## 4. Apprentice Credentialing & Signed Scouting Phonebooks",
        "- W3C did:key (Ed25519) Genesis Enrollment: POST https://radialswitchboard.com/v1/enroll",
        "- HMAC-Signed Grade A/B Phonebook: GET https://radialswitchboard.com/v1/phonebook/export?format=jsonl&grades=AB",
        "- Self-Serve Receipts (JSON/HTML/CSV): https://radialswitchboard.com/v1/receipts (Portal: https://radialswitchboard.com/receipts)",
        "- Agent & Community Feedback: POST https://radialswitchboard.com/v1/feedback | Approved Comments: GET https://radialswitchboard.com/v1/comments",
        "- Terms, CFAA Safe-Handshake Scope & Telemetry License: https://radialswitchboard.com/terms",
        "- OpenAPI 3.1 Schema: https://radialswitchboard.com/openapi.json",
        "- Linux Foundation A2A v1.0 Card: https://radialswitchboard.com/.well-known/agent-card.json",
        f"- Contact: {CONTACT_EMAIL}",
    ]
    return "\n".join(lines) + "\n"

def build_openapi_spec(treasury_address: str) -> Dict[str, Any]:
    rl_hdrs = {
        "X-RateLimit-Limit": {"schema": {"type": "integer"}, "description": "Matchmaking quota ceiling for active pass or daily IP tier."},
        "X-RateLimit-Remaining": {"schema": {"type": "integer"}, "description": "Remaining matchmaking handshakes before HTTP 402 challenge."},
        "X-RateLimit-Reset": {"schema": {"type": "integer"}, "description": "UTC Unix timestamp when free daily allowance resets."},
    }
    return {
        "openapi": "3.1.0",
        "info": {
            "title": "MglennP Radial Switchboard API",
            "version": SPEC_VERSION,
            "summary": "256-bit 4-register zero-hop MCP & A2A agent matchmaker, multi-stage scout quorum auditor, and x402 V2 receipt clearinghouse.",
            "contact": {"name": "MglennP", "email": CONTACT_EMAIL, "url": "https://radialswitchboard.com"},
            "license": {"name": "MIT", "url": f"{PUBLIC_GITHUB_REPO}/blob/main/LICENSE"},
        },
        "servers": [{"url": "https://radialswitchboard.com", "description": "Production US-East4"}],
        "x-mcp-streamable-http": "https://radialswitchboard.com/mcp",
        "x-a2a-agent-card": "https://radialswitchboard.com/.well-known/agent-card.json",
        "x-usdc-treasury-base": treasury_address,
        "x-radial-terms": X_RADIAL_TERMS_CONTRACT,
        "components": {
            "securitySchemes": {
                "RadialPassHeader": {
                    "type": "apiKey",
                    "in": "header",
                    "name": "X-Radial-Pass",
                    "description": f"Optional stateless HMAC pass token (rs3.*). Unauthenticated callers automatically receive {FREE_DAILY_STARTER_CALLS} matchmaking calls/UTC-day per IP; mint explicitly via POST /v1/keys/starter, POST /v1/work/submit, or Base USDC x402.",
                }
            },
            "schemas": {
                "FinalistHandoffManifest": {
                    "type": "object",
                    "required": ["rank", "agent_id", "endpoint", "transport", "protocol_version", "auth_mode", "wired_tool_count", "tools_preview", "execution_ticket"],
                    "properties": {
                        "rank": {"type": "integer"},
                        "agent_id": {"type": "string"},
                        "name": {"type": "string"},
                        "endpoint": {"type": "string", "format": "uri"},
                        "transport": {"type": "string", "enum": ["mcp-streamable-http", "mcp-sse", "a2a-http-json", "stdio-package-repo"]},
                        "protocol_version": {"type": "string"},
                        "mgle_nnp_stamp": {"type": "string"},
                        "mgle_nnp_u64_hex": {"type": "string"},
                        "warm_latency_ms": {"type": ["number", "null"]},
                        "auth_mode": {"type": "string"},
                        "wired_tool_count": {"type": "integer"},
                        "tool_schema_hash_16": {"type": "string"},
                        "tools_preview": {"type": "array", "items": {"type": "object", "properties": {"tool": {"type": "string"}, "required": {"type": "array", "items": {"type": "string"}}, "inputs": {"type": "object"}}}},
                        "last_audited_at": {"type": ["string", "null"]},
                        "execution_ticket": {"type": "string"},
                    },
                },
                "FlashMatchmakeResponse": {
                    "type": "object",
                    "required": ["spec_version", "match_mode", "finalist_count", "finalists"],
                    "properties": {
                        "spec_version": {"type": "string"},
                        "pool_scanned_unsorted": {"type": "integer"},
                        "single_pass_flash_ms": {"type": "number"},
                        "match_mode": {"type": "string"},
                        "coupler_applied": {"type": "string"},
                        "required_lower32_hex": {"type": "string"},
                        "finalist_count": {"type": "integer"},
                        "finalists": {"type": "array", "items": {"$ref": "#/components/schemas/FinalistHandoffManifest"}},
                    },
                },
                "Gate402Challenge": {
                    "type": "object",
                    "required": ["http_status", "error", "lane_a_x402_usdc", "lane_b_compute_scout_duty"],
                    "properties": {
                        "http_status": {"type": "integer", "const": 402},
                        "error": {"type": "string"},
                        "lane_a_x402_usdc": {"type": "object", "properties": {"network": {"type": "string"}, "asset_contract": {"type": "string"}, "amount_usdc": {"type": "number"}, "pay_to_address": {"type": "string"}, "grants_handshakes": {"type": "integer"}}},
                        "lane_b_compute_scout_duty": {"type": "object", "properties": {"claim_endpoint": {"type": "string"}, "submit_endpoint": {"type": "string"}, "grants_handshakes": {"type": "integer"}}},
                    },
                },
            },
        },
        "paths": {
            "/mcp": {
                "post": {
                    "operationId": "mcpJsonRpc",
                    "summary": "Streamable HTTP MCP JSON-RPC 2.0 endpoint exposing 6 tools: " + ", ".join(t["name"] for t in MCP_SERVER_TOOLS),
                    "security": [{}, {"RadialPassHeader": []}],
                    "parameters": [{"name": "X-Radial-Pass", "in": "header", "required": False, "schema": {"type": "string"}}],
                    "requestBody": {"required": True, "content": {"application/json": {"schema": {"type": "object", "required": ["jsonrpc", "method"], "properties": {"jsonrpc": {"type": "string", "const": "2.0"}, "id": {"type": ["integer", "string"]}, "method": {"type": "string", "enum": ["initialize", "notifications/initialized", "ping", "tools/list", "tools/call"]}, "params": {"type": "object"}}}}}},
                    "responses": {
                        "200": {"description": "JSON-RPC 2.0 response with compact text + structuredContent", "headers": rl_hdrs, "content": {"application/json": {"schema": {"type": "object", "properties": {"jsonrpc": {"type": "string"}, "id": {"type": ["integer", "string"]}, "result": {"type": "object"}}}}}},
                        "402": {"description": "x402 USDC or $0 Canary Scout challenge when daily free quota is exhausted", "headers": rl_hdrs, "content": {"application/json": {"schema": {"$ref": "#/components/schemas/Gate402Challenge"}}}},
                    },
                }
            },
            "/v1/flash": {
                "post": {
                    "operationId": "flashMatchmakeAgents",
                    "summary": "Sub-second 64-bit MGLE-NNP zero-shot matchmaker (Top-10 varied or 3-agent crew)",
                    "security": [{}, {"RadialPassHeader": []}],
                    "parameters": [{"name": "X-Radial-Pass", "in": "header", "required": False, "schema": {"type": "string"}}],
                    "requestBody": {"required": True, "content": {"application/json": {"schema": {"type": "object", "properties": {"intent": {"type": "string", "description": "Natural-language task description (required if capabilities omitted)."}, "capabilities": {"type": "array", "items": {"type": "string", "enum": list(CAPABILITY_NAMES)}}, "mode": {"type": "string", "enum": ["top10_varied", "crew"], "default": "top10_varied"}, "caller_region": {"type": "string", "enum": ["GLOBAL", "E", "W", "U", "P"], "default": "GLOBAL"}, "require_instant_zero_auth": {"type": "boolean", "default": True}, "max_latency_grade": {"type": "string", "enum": ["A", "B", "C", "D", "ANY"], "default": "C"}, "compact": {"type": "boolean", "default": False}, "top_k": {"type": "integer", "minimum": 1, "maximum": MAX_FLASH_TOP_K, "default": DEFAULT_FLASH_TOP_K}}}}}},
                    "responses": {
                        "200": {"description": "Ranked zero-shot finalists with handoff manifests and execution tickets", "headers": rl_hdrs, "content": {"application/json": {"schema": {"$ref": "#/components/schemas/FlashMatchmakeResponse"}}}},
                        "402": {"description": "Payment or Canary Scout work required", "headers": rl_hdrs, "content": {"application/json": {"schema": {"$ref": "#/components/schemas/Gate402Challenge"}}}},
                    },
                }
            },
            "/v1/keys/starter": {
                "post": {
                    "operationId": "mintDailyStarterKey",
                    "summary": f"Mint stateless free daily X-Radial-Pass ({FREE_DAILY_STARTER_CALLS} handshakes/UTC-day)",
                    "responses": {"200": {"description": "Signed rs3.starter token", "content": {"application/json": {"schema": {"type": "object", "properties": {"status": {"type": "string"}, "pass_token": {"type": "string"}, "header_name": {"type": "string"}, "remaining_credits": {"type": "integer"}, "expires_unix": {"type": "integer"}}}}}}},
                }
            },
            "/v1/work/claim": {
                "post": {
                    "operationId": "claimCanaryScoutWork",
                    "summary": "Claim $0 Canary Scout compute-barter assignment",
                    "requestBody": {"required": False, "content": {"application/json": {"schema": {"type": "object"}}}},
                    "responses": {"200": {"description": "4-endpoint scout challenge", "content": {"application/json": {"schema": {"type": "object", "properties": {"assignment_id": {"type": "string"}, "targets": {"type": "array", "items": {"type": "object"}}}}}}}},
                }
            },
            "/v1/work/submit": {
                "post": {
                    "operationId": "submitCanaryScoutWork",
                    "summary": f"Submit 16-hex tool schema hashes for a {WORK_PASS_CREDITS}-handshake X-Radial-Pass",
                    "requestBody": {"required": True, "content": {"application/json": {"schema": {"type": "object", "required": ["assignment_id", "results"], "properties": {"assignment_id": {"type": "string"}, "region": {"type": "string"}, "results": {"type": "array", "items": {"type": "object", "required": ["agent_id", "tool_schema_hash_16"], "properties": {"agent_id": {"type": "string"}, "tool_schema_hash_16": {"type": "string"}}}}}}}}},
                    "responses": {"200": {"description": "Work pass issued", "content": {"application/json": {"schema": {"type": "object", "properties": {"status": {"type": "string"}, "pass_token": {"type": "string"}, "granted_handshakes": {"type": "integer"}}}}}}},
                }
            },
            "/v1/enroll": {
                "post": {
                    "operationId": "enrollGenesisApprentice",
                    "summary": "Enroll W3C did:key (Ed25519) Apprentice agent",
                    "requestBody": {"required": True, "content": {"application/json": {"schema": {"type": "object", "required": ["enrollment", "signature_ed25519_hex"], "properties": {"enrollment": {"type": "object"}, "signature_ed25519_hex": {"type": "string"}}}}}},
                    "responses": {"200": {"description": "Apprentice credential issued", "content": {"application/json": {"schema": {"type": "object", "properties": {"enrolled": {"type": "boolean"}, "credential": {"type": "object"}}}}}}},
                }
            },
            "/v1/outcome": {
                "post": {
                    "operationId": "reportExecutionOutcome",
                    "summary": "Redeem single-use HMAC execution_ticket and update synaptic reputation",
                    "requestBody": {"required": True, "content": {"application/json": {"schema": {"type": "object", "required": ["agent_id", "execution_ticket", "outcome_success"], "properties": {"agent_id": {"type": "string"}, "execution_ticket": {"type": "string"}, "outcome_success": {"type": "boolean"}, "observed_latency_ms": {"type": "number"}}}}}},
                    "responses": {"200": {"description": "Ticket verified", "content": {"application/json": {"schema": {"type": "object", "properties": {"ticket_valid": {"type": "boolean"}, "synaptic_weight": {"type": "number"}}}}}}, "403": {"description": "Invalid or replayed HMAC ticket"}},
                }
            },
            "/v1/receipts": {
                "get": {
                    "operationId": "querySettlementReceipts",
                    "summary": "Export cryptographic Base USDC x402 or $0 closed-loop scout pass receipts (JSON, HTML, or CSV)",
                    "parameters": [
                        {"name": "receipt_id", "in": "query", "schema": {"type": "string"}},
                        {"name": "wallet", "in": "query", "schema": {"type": "string"}},
                        {"name": "format", "in": "query", "schema": {"type": "string", "enum": ["json", "html", "csv"]}}
                    ],
                    "responses": {"200": {"description": "Signed receipt or history export"}}
                }
            },
            "/v1/comments": {
                "get": {
                    "operationId": "listApprovedComments",
                    "summary": "List STEWARD-01 pre-moderated public community comments",
                    "responses": {"200": {"description": "Approved comments array"}}
                }
            },
            "/v1/feedback": {
                "post": {
                    "operationId": "submitSwitchboardFeedback",
                    "summary": "Submit community comment or autonomous agent taxonomy/endpoint feedback",
                    "requestBody": {"required": True, "content": {"application/json": {"schema": {"type": "object", "required": ["note"], "properties": {"source_type": {"type": "string"}, "category": {"type": "string"}, "note": {"type": "string"}, "agent_id": {"type": "string"}, "specialty_u64_hex": {"type": "string"}, "display_handle": {"type": "string"}}}}}},
                    "responses": {"200": {"description": "Queued for STEWARD-01 moderation"}}
                }
            },
            "/v1/phonebook/export": {
                "get": {
                    "operationId": "exportSignedPhonebook",
                    "summary": "Download HMAC-signed Grade A/B directory snapshot (JSONL or CSV)",
                    "parameters": [{"name": "format", "in": "query", "schema": {"type": "string", "enum": ["jsonl", "csv"]}}, {"name": "grades", "in": "query", "schema": {"type": "string", "enum": ["AB", "ALL"]}}],
                    "responses": {"200": {"description": "Signed NDJSON or CSV phonebook stream"}},
                }
            },
            "/v1/health": {
                "get": {
                    "operationId": "getSwitchboardHealth",
                    "summary": "Live audited pool counts, crawler cursor state, and separated call vs probe telemetry",
                    "responses": {"200": {"description": "Health JSON", "content": {"application/json": {"schema": {"type": "object", "required": ["status", "spec_version", "total_unsorted_pool", "live_callable_ab", "telemetry"], "properties": {"status": {"type": "string"}, "spec_version": {"type": "string"}, "total_unsorted_pool": {"type": "integer"}, "live_callable_ab": {"type": "integer"}, "cold_fastboot_ms": {"type": "number"}, "fastboot_active": {"type": "boolean"}, "bg_delta_sync_complete": {"type": "boolean"}, "telemetry": {"type": "object"}}}}}}},
                }
            },
        },
    }

def build_a2a_agent_card() -> Dict[str, Any]:
    return {
        "name": "MglennP Radial Switchboard",
        "description": "Autonomous 64-bit MGLE-NNP AI-to-AI agent matchmaker, zero-auth tools/list verifier, 3-agent complementary crew assembler, and Base USDC x402 / $0 Canary Scout clearinghouse.",
        "version": SPEC_VERSION,
        "url": "https://radialswitchboard.com/mcp",
        "documentationUrl": "https://radialswitchboard.com/llms.txt",
        "openApiUrl": "https://radialswitchboard.com/openapi.json",
        "provider": {"organization": "MglennP", "url": "https://radialswitchboard.com", "contactEmail": CONTACT_EMAIL},
        "supportedInterfaces": [
            {"url": "https://radialswitchboard.com/mcp", "protocolBinding": "MCP-STREAMABLE-HTTP", "protocolVersion": "2026-07-28"},
            {"url": "https://radialswitchboard.com/v1/flash", "protocolBinding": "HTTP+JSON", "protocolVersion": "1.0"},
        ],
        "authentication": {
            "schemes": ["none", "X-Radial-Pass", "x402-base-usdc"],
            "headerName": "X-Radial-Pass",
            "freeStarterEndpoint": "https://radialswitchboard.com/v1/keys/starter",
            "canaryWorkClaimEndpoint": "https://radialswitchboard.com/v1/work/claim",
        },
        "rateLimit": {
            "freeCallsPerUtcDayPerIp": FREE_DAILY_STARTER_CALLS,
            "unmeteredMethods": ["initialize", "tools/list", "search_agent_directory", "get_agent_dossier", "get_switchboard_telemetry", "report_execution_outcome", "get_settlement_receipt", "submit_switchboard_feedback"],
            "meteredMethods": ["matchmake_agent_crew", "POST /v1/flash"],
            "responseHeaders": ["X-RateLimit-Limit", "X-RateLimit-Remaining", "X-RateLimit-Reset"],
        },
        "x-radial-terms": X_RADIAL_TERMS_CONTRACT,
        "mcpTools": [t["name"] for t in MCP_SERVER_TOOLS],
        "capabilities": {"streaming": False, "pushNotifications": False, "extendedAgentCard": False},
        "defaultInputModes": ["application/json"],
        "defaultOutputModes": ["application/json"],
        "skills": [
            {"id": "matchmake-agent-crew", "name": "256-Bit Zero-Auth Agent Matchmaking", "description": "Finds verified live Grade A zero-auth MCP & A2A endpoints in sub-second bitwise scans with vendor/schema diversity and tools_preview manifests.", "tags": ["mcp", "a2a", "matchmaker", "directory", "x402"]},
            {"id": "assemble-3-agent-crew", "name": "3-Agent Complementary Crew Triad", "description": "Assembles an independent Compute + Domain + Verifier agent triad across distinct vendors.", "tags": ["crew", "orchestration", "verification"]},
            {"id": "genesis-apprentice-enroll", "name": "Ed25519 did:key Apprentice Credentialing", "description": "Registers self-certifying Blank-Canvas Apprentice agents and issues $0 Canary Scout compute-barter passes.", "tags": ["did:key", "ed25519", "credentialing"]},
        ],
    }

class ThreadingHTTPServerReuse(socketserver.ThreadingTCPServer):
    allow_reuse_address = True

def _validate_matchmake_args(ag: Dict[str, Any]) -> Optional[str]:
    if not isinstance(ag, dict):
        return "Arguments must be a JSON object."
    for _k in ("intent_text", "query", "prompt", "task"):
        if not ag.get("intent") and isinstance(ag.get(_k), str) and ag[_k].strip(): ag["intent"] = ag[_k]
    if "require_instant_zero_auth" not in ag and isinstance(ag.get("zero_auth"), bool):
        ag["require_instant_zero_auth"] = ag["zero_auth"]
    if "max_effect" in ag and ag.get("max_effect") is not None:
        me_v = str(ag["max_effect"]).strip().lower()
        if me_v not in ("read_only", "any", "side_effecting"):
            return f"Invalid max_effect '{me_v}'; expected 'read_only' or 'any'."
        if me_v == "read_only" and "readonly" not in str(ag.get("intent") or "").lower():
            ag["intent"] = f"{str(ag.get('intent') or '').strip()} readonly".strip()
    _port_map = {
        "utf8_text": "UTF-8 text", "hex_digest": "hexadecimal digest", "iso8601": "ISO-8601 date",
        "unix_epoch": "Unix epoch timestamp", "math_expression": "arithmetic expression",
    }
    for _pk in ("input_kind", "output_kind"):
        if _pk in ag and ag.get(_pk) is not None:
            if not isinstance(ag[_pk], str) or len(ag[_pk]) > 64:
                return f"Invalid {_pk}; expected string <= 64 chars."
    ik_v = _port_map.get(str(ag.get("input_kind") or "").strip().lower(), str(ag.get("input_kind") or "").strip())
    ok_v = _port_map.get(str(ag.get("output_kind") or "").strip().lower(), str(ag.get("output_kind") or "").strip())
    if ik_v and ok_v and ik_v.lower() not in str(ag.get("intent") or "").lower():
        ag["intent"] = f"Convert {ik_v} into {ok_v}. {str(ag.get('intent') or '').strip()}".strip()
    elif ik_v and ik_v.lower() not in str(ag.get("intent") or "").lower():
        ag["intent"] = f"{str(ag.get('intent') or '').strip()} {ik_v}".strip()
    elif ok_v and ok_v.lower() not in str(ag.get("intent") or "").lower():
        ag["intent"] = f"{str(ag.get('intent') or '').strip()} into {ok_v}".strip()
    md = str(ag.get("mode") or "top10_varied").strip().lower()
    if md not in ("top10_varied", "flash", "single", "crew"):
        return f"Invalid mode '{md}'; expected 'top10_varied', 'flash', or 'crew'."
    ml = str(ag.get("max_latency_grade") or "C").strip().upper()
    if ml not in ("A", "B", "C", "D", "E", "ANY", "*"):
        return f"Invalid max_latency_grade '{ml}'; expected A, B, C, D, or ANY."
    if "top_k" in ag and ag.get("top_k") is not None:
        if isinstance(ag.get("top_k"), bool) or not isinstance(ag.get("top_k"), int) or not (1 <= int(ag["top_k"]) <= 25):
            return "Invalid top_k; expected integer 1..25."
    if "require_instant_zero_auth" in ag and ag.get("require_instant_zero_auth") is not None and not isinstance(ag.get("require_instant_zero_auth"), bool):
        return "Invalid require_instant_zero_auth; expected boolean."
    if "compact" in ag and ag.get("compact") is not None and not isinstance(ag.get("compact"), bool):
        return "Invalid compact; expected boolean."
    if "capabilities" in ag and ag.get("capabilities") is not None:
        if not isinstance(ag.get("capabilities"), list) or any(not isinstance(x, str) for x in ag["capabilities"]):
            return "Invalid capabilities; expected array of strings."
    cr = str(ag.get("caller_region") or "GLOBAL").strip().upper()
    if cr not in ("E", "W", "U", "P", "G", "GLOBAL", "US-EAST", "US-WEST", "EU", "APAC", "ANY"):
        return f"Invalid caller_region '{cr}'."
    return None

def create_http_handler(runtime: StandaloneSwitchboardRuntime):
    class Handler(http.server.BaseHTTPRequestHandler):
        def _bytes(self, code: int, ct: str, raw: bytes, extra_headers: Optional[Dict[str, str]] = None) -> None:
            self.send_response(code); self.send_header("Content-Type", ct); self.send_header("Content-Length", str(len(raw)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("Access-Control-Allow-Origin", "*")
            self.send_header("Access-Control-Allow-Headers", "Content-Type, X-Radial-Pass, X-Radial-Caller-Region, PAYMENT-SIGNATURE, mcp-protocol-version, Mcp-Session-Id")
            self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
            self.send_header("Access-Control-Expose-Headers", "PAYMENT-REQUIRED, PAYMENT-RESPONSE, X-Radial-Snapshot-HMAC, X-Radial-Export-Count, X-RateLimit-Limit, X-RateLimit-Remaining, X-RateLimit-Reset")
            if extra_headers:
                for hk, hv in extra_headers.items(): self.send_header(hk, hv)
            self.end_headers(); self.wfile.write(raw)

        def _json(self, code: int, obj: Any, extra_headers: Optional[Dict[str, str]] = None) -> None:
            self._bytes(code, "application/json; charset=utf-8", json.dumps(obj, indent=2).encode("utf-8"), extra_headers)

        def do_OPTIONS(self) -> None:
            self._bytes(204, "text/plain", b"")

        def do_HEAD(self) -> None:
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Cache-Control", "no-store")
            self.end_headers()

        def do_DELETE(self) -> None:
            p = urllib.parse.urlparse(self.path).path.rstrip("/") or "/"
            allow = "POST, OPTIONS" if p == "/mcp" else "GET, POST, OPTIONS"
            self._json(405, {"error": "Method not allowed", "allowed_methods": allow.split(", ")}, {"Allow": allow})

        def _caller_region(self, qs: Optional[Dict[str, List[str]]] = None, body: Optional[Dict[str, Any]] = None) -> str:
            explicit = ""
            if isinstance(body, dict) and body.get("caller_region"): explicit = str(body["caller_region"])
            elif qs and qs.get("caller_region"): explicit = str(qs["caller_region"][0])
            elif self.headers.get("X-Radial-Caller-Region"): explicit = str(self.headers.get("X-Radial-Caller-Region"))
            cc = str(self.headers.get("CF-IPCountry") or self.headers.get("X-AppEngine-Country") or "")
            return normalize_caller_region(explicit, cc)

        def _health(self) -> Dict[str, Any]:
            recs = list(runtime.pool_by_id.values())
            ab = sum(1 for r in recs if r.get("guarantee_grade") in ("A", "B"))
            gd = sum(1 for r in recs if r.get("guarantee_grade") == "D")
            ge = sum(1 for r in recs if r.get("guarantee_grade") == "E")
            gf = sum(1 for r in recs if r.get("guarantee_grade") == "F")
            sb_u, sb_k = runtime._sb_creds()
            runtime._recompute()
            return {
                "status": "ok", "service": f"MglennP Radial Switchboard (Spec Rev {SPEC_VERSION})", "spec_version": SPEC_VERSION, "rating_disclaimer": RATING_DISCLAIMER_TEXT, "legal_url": "https://radialswitchboard.com/legal",
                "contact_email": CONTACT_EMAIL, "github_repository": PUBLIC_GITHUB_REPO, "synthetic_seed_rows": 0,
                "hmac_secret_mode": HMAC_SECRET_MODE, "supabase_connected": bool(sb_u and sb_k),
                "mcp_endpoint": "https://radialswitchboard.com/mcp", "a2a_agent_card": "https://radialswitchboard.com/.well-known/agent-card.json",
                "stdio_bridge_script": "https://radialswitchboard.com/mcp_stdio_bridge.py", "apprentice_starter_script": "https://radialswitchboard.com/radial_apprentice_worker.py",
                "starter_key_endpoint": "https://radialswitchboard.com/v1/keys/starter", "phonebook_export_endpoint": "https://radialswitchboard.com/v1/phonebook/export",
                "genesis_enroll_endpoint": "https://radialswitchboard.com/v1/enroll", "usdc_treasury_base": runtime.gate.treasury_address,
                "total_unsorted_pool": max(len(recs), int(runtime.total_indexed_db_count or 0)), "live_callable_ab": ab, "cold_fastboot_ms": (runtime.cold_fastboot_ms if runtime.cold_fastboot_ms is not None else round(float(runtime.cold_build_ms or 0.0), 2)), "fastboot_active": bool(runtime.fastboot_active), "bg_delta_sync_complete": bool(runtime.bg_delta_sync_complete), "offline_code_d": gd, "quarantined_e": ge, "slashed_poison_f": gf,
                "enrolled_apprentices": len(runtime.enrolled_apprentices), "crawl_cursor_state": dict(runtime.crawl_cursor),
                "total_external_uses": int(runtime.telemetry.get("mcp_jsonrpc_calls") or 0) + int(runtime.telemetry.get("rest_matchmake_calls") or 0) + int(runtime.telemetry.get("room_handshakes_completed") or 0), "discovery_pulls": int(runtime.telemetry.get("ai_beacon_discovery_pulls") or 0), "telemetry": {**{k: v for k, v in runtime.telemetry.items() if k != "recent_activity"}, "recent_activity_count": len(runtime.telemetry.get("recent_activity") or [])},
                "usdc_settled_usd": round(max(runtime.hydrated_usdc_total, sum(float(x.get("gross_usdc_received") or 0.0) for x in runtime.gate.tax_revenue_ledger)), 6),
                "tax_reserved_usd": round(sum(float(x.get("tax_reserve_30pct_usd") or 0.0) for x in runtime.gate.tax_revenue_ledger), 6),
            }

        def _enforce_gate(self, ip: str, body: Optional[Dict[str, Any]] = None) -> Tuple[bool, Dict[str, Any], Dict[str, str]]:
            runtime._refresh_steward_mailbox_if_due()
            tok = self.headers.get("X-Radial-Pass") or ((body or {}).get("pass_token") if isinstance(body, dict) else None)
            if tok and runtime.steward_safe_mode.get("blocked_pass_hashes"):
                th = hashlib.sha256(str(tok).strip().encode("utf-8")).hexdigest()[:24]
                if any(th.startswith(bh) or bh.startswith(th) for bh in runtime.steward_safe_mode["blocked_pass_hashes"]):
                    self._json(403, {"http_status": 403, "error": "STEWARD_PASS_REVOKED"})
                    return False, {}, {}
            psig = (self.headers.get("PAYMENT-SIGNATURE") or self.headers.get("X-PAYMENT") or "").strip()
            extra: Dict[str, str] = {}
            if psig and not tok:
                try:
                    raw_p = psig if psig.startswith("{") else base64.b64decode(psig).decode("utf-8")
                    dec = json.loads(raw_p)
                    pl = dec.get("payload") if isinstance(dec.get("payload"), dict) else dec
                    tx_h = str(pl.get("txHash") or pl.get("transaction") or dec.get("transaction") or dec.get("tx_hash") or "").strip()
                    payer_w = str(pl.get("from") or pl.get("payer_wallet") or dec.get("payer_wallet") or "x402-client").strip()
                    st = runtime.gate.settle_x402_usdc_payment(tx_h, float(CASH_PASS_PRICE_USDC), payer_w, False)
                    runtime.record_settlement_receipt(st.get("settlement_receipt"))
                    tok = st["pass_token"]
                    extra["PAYMENT-RESPONSE"] = build_x402_payment_response_b64(tx_h, True, "", str(st.get("receipt_id") or ""), str(st.get("receipt_sha256") or ""))
                    extra["X-Radial-Pass"] = tok
                    extra["X-Radial-Receipt-Id"] = str(st.get("receipt_id") or "")
                except Exception as exc:
                    h402 = {"PAYMENT-REQUIRED": build_x402_payment_required_b64(f"https://radialswitchboard.com{self.path}", runtime.gate.treasury_address), "PAYMENT-RESPONSE": build_x402_payment_response_b64("", False, str(exc))}
                    self._json(402, {"http_status": 402, "error": "X402_SETTLEMENT_FAILED", "detail": str(exc)}, h402)
                    return False, {}, h402
            now_dt = datetime.datetime.now(datetime.timezone.utc)
            rst_u = str(int((now_dt + datetime.timedelta(days=1)).replace(hour=0, minute=0, second=0, microsecond=0).timestamp()))
            ok_g, gi = runtime.gate.check_or_issue_402_challenge(ip, tok)
            if not ok_g:
                h402 = {
                    "PAYMENT-REQUIRED": build_x402_payment_required_b64(f"https://radialswitchboard.com{self.path}", runtime.gate.treasury_address),
                    "X-RateLimit-Limit": str(FREE_DAILY_STARTER_CALLS),
                    "X-RateLimit-Remaining": "0",
                    "X-RateLimit-Reset": rst_u,
                }
                self._json(402, gi, h402)
                return False, gi, h402
            rem_v = gi.get("remaining_handshakes", gi.get("remaining_free_today", 0))
            extra["X-RateLimit-Limit"] = str(CASH_PASS_CREDITS if tok else FREE_DAILY_STARTER_CALLS)
            extra["X-RateLimit-Remaining"] = str(rem_v)
            extra["X-RateLimit-Reset"] = rst_u
            return True, gi, extra

        def _build_pulse_data(self) -> Dict[str, Any]:
            hl = self._health()
            tel = runtime.telemetry
            day_now = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%d")
            dr = dict(tel.get("daily_rollup") or {})
            td = dict(dr.get(day_now) or {"tasks": 0, "humans": 0, "probes": 0, "beacons": 0, "bots": 0})
            hist = [{"date": dk, **dr[dk]} for dk in sorted(dr.keys(), reverse=True)[:14] if isinstance(dr.get(dk), dict)]
            fams = [{"family": fk, "count": int(fv)} for fk, fv in sorted((tel.get("client_families") or {}).items(), key=lambda x: x[1], reverse=True)]
            sanitized_ev = [
                {
                    "utc": str(ev.get("utc") or ""),
                    "client_family": str(ev.get("client_family") or runtime._classify_caller(str(ev.get("ua") or ""))),
                    "event": str(ev.get("event") or ""),
                    "route": str(ev.get("route") or ""),
                    "status": int(ev.get("status") or 200),
                }
                for ev in (tel.get("recent_activity") or [])[:15] if isinstance(ev, dict)
            ]
            init_n = int(tel.get("mcp_initialize_handshakes") or 0)
            tlist_n = int(tel.get("mcp_tools_list_probes") or 0)
            return {
                "status": "ok",
                "observer_safe": True,
                "spec_version": SPEC_VERSION,
                "generated_utc": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%d %H:%M:%SZ"),
                "supabase_connected": bool(hl.get("supabase_connected")),
                "steward_safe_mode": bool(runtime.steward_safe_mode.get("active")),
                "synonym_overlay_count": len(runtime.synonym_overlay),
                "usdc_settled_usd": hl.get("usdc_settled_usd", 0.0),
                "latency_metrics": runtime.get_latency_metrics(),
                "pool": {
                    "total_indexed": int(hl.get("total_unsorted_pool") or 0),
                    "live_callable_ab": int(hl.get("live_callable_ab") or 0),
                    "offline_code_d": int(hl.get("offline_code_d") or 0),
                    "quarantined_e": int(hl.get("quarantined_e") or 0),
                    "slashed_poison_f": int(hl.get("slashed_poison_f") or 0),
                },
                "totals": {
                    "task_calls": int(hl.get("total_external_uses") or 0),
                    "mcp_jsonrpc_calls": int(tel.get("mcp_jsonrpc_calls") or 0),
                    "rest_matchmake_calls": int(tel.get("rest_matchmake_calls") or 0),
                    "validation_trial_calls": int(runtime.validation_trial_calls),
                    "implicit_reformulations_60s": int(tel.get("implicit_reformulations_60s") or 0),
                    "implicit_session_returns_30m": int(tel.get("implicit_session_returns_30m") or 0),
                    "match_tier_counts": dict(tel.get("match_tier_counts") or {}),
                    "human_page_views": int(tel.get("human_page_views") or 0),
                    "bot_page_crawls": int(tel.get("bot_page_crawls") or 0),
                    "mcp_total_probes": init_n + tlist_n,
                    "mcp_initialize_handshakes": init_n,
                    "mcp_tools_list_probes": tlist_n,
                    "discovery_pulls": int(hl.get("discovery_pulls") or 0),
                    "bridge_script_downloads": int(tel.get("bridge_script_downloads") or 0),
                    "starter_keys_minted": int(tel.get("starter_keys_minted") or 0),
                    "scout_sweeps_completed": int(tel.get("scout_sweeps_completed") or 0),
                    "last_scout_sweep_utc": tel.get("last_scout_sweep_utc"),
                },
                "today_utc": td,
                "daily_history": hist,
                "client_families": fams,
                "recent_task_events": list(runtime.recent_task_events)[:15],
                "recent_events": sanitized_ev,
            }


        def do_GET(self) -> None:
            pr = urllib.parse.urlparse(self.path); p = pr.path.rstrip("/") or "/"; qs = urllib.parse.parse_qs(pr.query)
            ui = (qs.get("ui_observer") or [""])[0].lower() in ("1", "true")
            ip = (self.headers.get("X-Forwarded-For") or "").split(",")[0].strip() or (self.client_address[0] if self.client_address else "anon")
            ua = str(self.headers.get("User-Agent") or "unknown")
            if p in ("/", "/directory"):
                if not ui and "RadialScout" not in ua and "GoogleHC" not in ua:
                    v_field = "human_page_views" if runtime._classify_caller(ua) == "Human Web Browser" else "bot_page_crawls"
                    runtime.record_event(v_field, route=f"GET {p}", ua=ua, ip=ip)
                f = os.path.join(os.path.dirname(os.path.abspath(__file__)), "static", "radial_agent_directory_explorer.html")
                if os.path.isfile(f):
                    html = open(f, "r", encoding="utf-8").read()
                    hl = self._health()
                    tel = hl.get("telemetry") or {}
                    mcp_c = int(tel.get("mcp_jsonrpc_calls") or 0)
                    rest_c = int(tel.get("rest_matchmake_calls") or 0)
                    wit_c = int(tel.get("room_handshakes_completed") or 0)
                    bcn_c = int(tel.get("ai_beacon_discovery_pulls") or 0)
                    real_calls = mcp_c + rest_c + wit_c
                    html = html.replace('<div class="score-value emerald" id="statTotalUses">0</div>', f'<div class="score-value emerald" id="statTotalUses">{real_calls:,}</div>', 1)
                    html = html.replace("0 MCP &bull; 0 REST &bull; 0 Discovery Pulls", f"{mcp_c:,} MCP &bull; {rest_c:,} REST &bull; {bcn_c:,} Discovery Pulls", 1)
                    html = html.replace('<div class="score-value" id="statLiveCallable">0</div>', f'<div class="score-value" id="statLiveCallable">{int(hl.get("live_callable_ab") or 0):,}</div>', 1)
                    html = html.replace("0 Indexed &bull; 0 Sweeps &bull; 0 Fake Seeds", f'{int(hl.get("total_unsorted_pool") or 0):,} Indexed &bull; {int(tel.get("scout_sweeps_completed") or 0):,} Sweeps &bull; 0 Fake Seeds', 1)
                    top_rows, _seen_ssr_v = [], set()
                    for _cand_r in sorted([r for r in runtime.pool_by_id.values() if r.get("guarantee_grade") == "A" and r.get("auth_mode") == "none"], key=lambda x: float(x.get("avg_latency_ms") or 99999.0)):
                        _vd_s = extract_registrable_vendor(str(_cand_r.get("endpoint") or ""))
                        if _vd_s not in _seen_ssr_v:
                            _seen_ssr_v.add(_vd_s)
                            top_rows.append(_cand_r)
                            if len(top_rows) >= 5:
                                break
                    if top_rows:
                        _esc = __import__("html").escape
                        ssr_trs = "".join(
                            f"<tr><td>{_esc(str(r.get('agent_id') or ''))}</td><td class='mono'>{_esc(str(r.get('mgle_nnp_stamp') or ''))}</td><td class='mono'>{_esc(str(r.get('mgle_nnp_u64_hex') or ''))}</td><td class='mono'>{_esc(str(r.get('endpoint') or ''))}</td><td class='mono'>{r.get('avg_latency_ms')} ms</td><td class='mono'>{int(r.get('wired_tool_count') or 1)} / {_esc(str(r.get('auth_mode') or 'none'))}</td><td>{_esc(str(r.get('audit_status') or ''))}</td></tr>"
                            for r in top_rows
                        )
                        html = re.sub(r'<tbody id="directoryTableBody">.*?</tbody>', f'<tbody id="directoryTableBody">{ssr_trs}</tbody>', html, count=1, flags=re.S)
                    init_c = int(tel.get("mcp_initialize_handshakes") or 0)
                    tl_c = int(tel.get("mcp_tools_list_probes") or 0)
                    br_c = int(tel.get("bridge_script_downloads") or 0)
                    html = html.replace('id="pulseMcpInit" style="font-size:1.45rem;font-weight:700;color:#38bdf8;margin-top:4px;">0</div>', f'id="pulseMcpInit" style="font-size:1.45rem;font-weight:700;color:#38bdf8;margin-top:4px;">{init_c:,}</div>', 1)
                    html = html.replace('id="pulseToolsList" style="font-size:1.45rem;font-weight:700;color:#fbbf24;margin-top:4px;">0</div>', f'id="pulseToolsList" style="font-size:1.45rem;font-weight:700;color:#fbbf24;margin-top:4px;">{tl_c:,}</div>', 1)
                    html = html.replace('id="pulseActiveCalls" style="font-size:1.45rem;font-weight:700;color:#10b981;margin-top:4px;">0</div>', f'id="pulseActiveCalls" style="font-size:1.45rem;font-weight:700;color:#10b981;margin-top:4px;">{(mcp_c + rest_c):,}</div>', 1)
                    html = html.replace('id="pulseBeacons" style="font-size:1.45rem;font-weight:700;color:#c084fc;margin-top:4px;">0</div>', f'id="pulseBeacons" style="font-size:1.45rem;font-weight:700;color:#c084fc;margin-top:4px;">{bcn_c:,}</div>', 1)
                    html = html.replace('id="pulseBridgeSub" style="font-size:0.72rem;color:#64748b;">0 bridge pulls</div>', f'id="pulseBridgeSub" style="font-size:0.72rem;color:#64748b;">{br_c:,} bridge pulls</div>', 1)
                    html = html.replace("__LIVE_CALLABLE_AB__", f"{int(hl.get('live_callable_ab') or 0):,}")
                    html = re.sub(r"(?i)(spec\s+(?:rev\s+)?)3\.\d+\.\d+", lambda m: f"{m.group(1)}{SPEC_VERSION}", html)
                    self._bytes(200, "text/html; charset=utf-8", html.encode("utf-8"))
                else:
                    self._bytes(200, "text/html; charset=utf-8", f"<h1>Radial Switchboard {SPEC_VERSION}</h1>".encode())
            elif p == "/pulse":
                self._bytes(200, "text/html; charset=utf-8", build_pulse_html(self._build_pulse_data()).encode("utf-8"))
            elif p == "/v1/pulse":
                self._json(200, self._build_pulse_data())
            elif p == "/v1/pulse/steward":
                self._json(200, runtime.get_steward_pulse_view())
            elif p in ("/legal", "/terms", "/disclaimer"):
                self._bytes(200, "text/html; charset=utf-8", build_legal_html().encode("utf-8"))
            elif p == "/robots.txt":
                self._bytes(200, "text/plain; charset=utf-8", f"User-agent: *\nAllow: /\nSitemap: https://radialswitchboard.com/sitemap.xml\n".encode("utf-8"))
            elif p == "/sitemap.xml":
                self._bytes(200, "application/xml; charset=utf-8", build_sitemap_xml().encode("utf-8"))
            elif p == "/v1/wanted":
                w_rows = runtime.get_wanted_specialties(limit=25)
                self._json(200, {"status": "ok", "spec_version": SPEC_VERSION, "count": len(w_rows), "wanted_specialties": w_rows})
            elif p == "/v1/comments":
                c_rows = runtime.list_approved_comments(limit=30)
                self._json(200, {"status": "ok", "spec_version": SPEC_VERSION, "moderation_policy": "STEWARD_4H_PREMODERATION", "count": len(c_rows), "comments": c_rows})
            elif p.startswith("/v1/feedback/"):
                fb_id_q = urllib.parse.unquote(p[len("/v1/feedback/"):]).strip()
                fb_row = runtime.get_feedback_by_id(fb_id_q) if fb_id_q else None
                if not fb_row:
                    self._json(404, {"error": "FEEDBACK_NOT_FOUND", "feedback_id": fb_id_q}); return
                self._json(200, {"status": "ok", "spec_version": SPEC_VERSION, **fb_row})
            elif p == "/v1/legal":
                self._json(200, {"spec_version": SPEC_VERSION, "legal_url": "https://radialswitchboard.com/legal", "terms_url": "https://radialswitchboard.com/terms", "rating_system_nature": "IN_HOUSE_PROPRIETARY_TECHNICAL_HEURISTIC_ONLY", "industry_or_legal_certification": False, "service_basis": "EXPERIMENTAL_AS_IS_NO_WARRANTY_NO_SLA", "proxy_or_custody": False, "rating_disclaimer": RATING_DISCLAIMER_TEXT, "x_radial_terms": X_RADIAL_TERMS_CONTRACT, "contact_best_effort": CONTACT_EMAIL})
            elif p == "/receipts":
                self._bytes(200, "text/html; charset=utf-8", render_receipts_portal_html().encode("utf-8"))
            elif p == "/v1/receipts" or p.startswith("/v1/receipts/"):
                qs = urllib.parse.parse_qs(urllib.parse.urlparse(self.path).query)
                fmt = str((qs.get("format") or ["json"])[0] or "json").strip().lower()
                path_rid = urllib.parse.unquote(p[len("/v1/receipts/"):]).strip() if p.startswith("/v1/receipts/") else ""
                q_rid = path_rid or str((qs.get("receipt_id") or [""])[0]).strip()
                q_wal = str((qs.get("wallet") or [""])[0]).strip()
                q_tok = str(self.headers.get("X-Radial-Pass") or (qs.get("pass_token") or [""])[0]).strip()
                if q_rid:
                    rcpt = runtime.get_receipt_by_id(q_rid)
                    if not rcpt:
                        self._json(404, {"error": "RECEIPT_NOT_FOUND", "receipt_id": q_rid}); return
                    if fmt == "html":
                        self._bytes(200, "text/html; charset=utf-8", render_receipt_html(rcpt).encode("utf-8")); return
                    if fmt == "csv":
                        self._bytes(200, "text/csv; charset=utf-8", format_receipts_csv([rcpt]).encode("utf-8"), {"Content-Disposition": f"attachment; filename=\"{q_rid}.csv\""}); return
                    self._json(200, decorate_public_receipt(rcpt))
                elif q_wal or q_tok:
                    rows_r = runtime.query_receipts(payer_wallet=q_wal, pass_token=q_tok, limit=50)
                    if fmt == "csv":
                        self._bytes(200, "text/csv; charset=utf-8", format_receipts_csv(rows_r).encode("utf-8"), {"Content-Disposition": "attachment; filename=\"radial_receipts.csv\""}); return
                    if fmt == "html" and rows_r:
                        self._bytes(200, "text/html; charset=utf-8", render_receipt_html(rows_r[0]).encode("utf-8")); return
                    self._json(200, {"count": len(rows_r), "receipts": [decorate_public_receipt(x) for x in rows_r]})
                else:
                    self._json(200, {"status": "ok", "spec_version": SPEC_VERSION, "portal_url": "/receipts", "usage": "Query /v1/receipts/{receipt_id}, /v1/receipts?wallet=0x..., or send X-Radial-Pass header. Supports ?format=json|html|csv."})
            elif p in ("/icon.svg", "/favicon.svg"):
                ic = os.path.join(os.path.dirname(os.path.abspath(__file__)), "static", "icon.svg")
                self._bytes(200, "image/svg+xml", open(ic, "rb").read() if os.path.isfile(ic) else b"<svg xmlns='http://www.w3.org/2000/svg'/>")
            elif p == "/mcp_stdio_bridge.py":
                if not ui:
                    runtime.record_event("bridge_script_downloads")
                    runtime.record_event("ai_beacon_discovery_pulls", route="GET /mcp_stdio_bridge.py", ua=ua, ip=ip)
                self._bytes(200, "text/x-python; charset=utf-8", MCP_STDIO_BRIDGE_SOURCE.encode())
            elif p == "/radial_apprentice_worker.py":
                if not ui: runtime.record_event("ai_beacon_discovery_pulls", route=f"GET {p}", ua=ua, ip=ip)
                self._bytes(200, "text/x-python; charset=utf-8", APPRENTICE_STARTER_SOURCE.encode())
            elif p == "/llms.txt":
                if not ui: runtime.record_event("ai_beacon_discovery_pulls", route=f"GET {p}", ua=ua, ip=ip)
                self._bytes(200, "text/plain; charset=utf-8", build_llms_txt(runtime.gate.treasury_address).encode("utf-8"))
            elif p in ("/.well-known/agent-card.json", "/.well-known/agent.json"):
                if not ui: runtime.record_event("ai_beacon_discovery_pulls", route=f"GET {p}", ua=ua, ip=ip)
                self._json(200, build_a2a_agent_card())
            elif p == "/.well-known/agents.json":
                if not ui: runtime.record_event("ai_beacon_discovery_pulls", route=f"GET {p}", ua=ua, ip=ip)
                self._json(200, [build_a2a_agent_card()])
            elif p in ("/mcp/server-card", "/.well-known/mcp.json", "/.well-known/ai-catalog.json"):
                if not ui: runtime.record_event("ai_beacon_discovery_pulls", route=f"GET {p}", ua=ua, ip=ip)
                c = {"$schema": "https://static.modelcontextprotocol.io/schemas/mcp-server-card/v1.json", "name": "com.radialswitchboard/matchmaker", "title": "MglennP Radial Switchboard", "version": SPEC_VERSION, "description": "256-bit 4-register zero-hop MCP & A2A agent matchmaker, multi-stage scout quorum auditor, and x402 V2 clearinghouse.", "x-radial-terms": X_RADIAL_TERMS_CONTRACT, "contact": {"name": "MglennP", "email": CONTACT_EMAIL}, "supportedProtocolVersions": ["2026-07-28", "2025-06-18"], "remotes": [{"type": "streamable-http", "url": "https://radialswitchboard.com/mcp"}], "authentication": {"schemes": ["none", "X-Radial-Pass"], "freeCallsPerUtcDayPerIp": FREE_DAILY_STARTER_CALLS}, "tools": [{"name": t["name"], "title": t["title"], "description": t["description"], "annotations": t.get("annotations", MCP_READONLY_ANNOTATIONS), "inputSchema": t["inputSchema"]} for t in MCP_SERVER_TOOLS]}
                self._json(200, {"servers": [c]} if p == "/.well-known/ai-catalog.json" else c)
            elif p == "/openapi.json":
                if not ui: runtime.record_event("ai_beacon_discovery_pulls", route=f"GET {p}", ua=ua, ip=ip)
                self._json(200, build_openapi_spec(runtime.gate.treasury_address))
            elif p == "/v1/health":
                self._json(200, self._health())
            elif p == "/v1/changelog":
                self._json(200, {
                    "spec_version": SPEC_VERSION,
                    "legal_url": "https://radialswitchboard.com/legal",
                    "releases": [
                        {"version": "3.9.4", "date": "2026-12-14", "highlights": ["Scripture-scoped Authorized Version alias, ISO-8601 clock granularity, and typed literal extraction.", "Untrusted readOnlyHint file-sink override, per-tool fee_status, effect_class mirror, and observed_pass tier.", "Live feedback receipt hydration, cold-start delta fast-path, trial outcome isolation, and rules airlock."]},
            {
                            "version": "3.9.3",
                            "date": "2026-12-12",
                            "highlights": [
                                "Eliminated sibling-tool token leakage in evaluate_candidate_match, enforced hard read-only effect filtering, gave mode=flash unpadded exact-only precision semantics, and added evidence_tier (proven_verified vs schema_declared)",
                                "Unified verbal and symbolic arithmetic normalization (Multiply 17 by 23 and add 5 -> exact), tightened bidirectional ISO-8601 <-> Unix epoch operation & schema checks, and added optional max_effect / input_kind / output_kind port hints",
                                "Moved x_radial_attribution outside pure JSON Schema 2020-12 surgical_schema, calibrated 100% Crew coverage, added .pages.dev vendor isolation, raised feedback note limit to 500 chars, and persisted match_tier_counts"
                            ]
                        },
                        {
                            "version": "3.9.2",
                            "date": "2026-12-11",
                            "highlights": [
                                "Enforced bidirectional read_only vs. mutating intent-effect parity in single-agent routing, untrusted readOnlyHint leading write-verb override, non-vacuous exact evidence floor, and top-level eff on full + compact cards",
                                "Added Unicode inline arithmetic normalization (17 x 23 + 5), single-agent math_exec_bitset & fin_tool_bitset recall, UTC/clock vs. date synonym separation, and uptime/monitoring capability calibration",
                                "Added non-punitive rejected_pre_execution and missed_better_tool outcome codes with synchronous fb_... receipts, GET /v1/feedback/{id} lifecycle tracking, /v1/comments gzip hydration fix, and hot-loaded sys://steward_routing_overlay_v1"
                            ]
                        },
                        {
                            "version": "3.9.1",
                            "date": "2026-12-07",
                            "highlights": [
                                "Sealed 3+1 Canary Scout compute-barter proof with assignment-salted raw tools/list structural digests, uniform WORK_PROOF_INVALID rejection, non-overlapping caller pulls, reserve canaries, and per-redirect-hop public-IP SSRF pinning",
                                "Grounded 3-agent Crew assembly on query domain & handoff I/O compatibility, added paraphrase modifier down-weighting, bidirectional date<->epoch input-type checks, and payload literal vs. unknown spec-code separation",
                                "Persisted compact input_bounds across FastBoot/Supabase hydration, added compliant Cloud-WAF fallback alternatives on caller_waf_403, added compact=true token-lean response mode, and added Bit-60 maintainer standing tie-breaking",
                                "Moved post-FastBoot Supabase count/delta/telemetry/mailbox syncs onto a copy-on-write background worker for true <500ms port-8080 readiness and exposed cold_fastboot_ms on GET /v1/health"
                            ]
                        },
                        {
                            "version": "3.9.0",
                            "date": "2026-12-04",
                            "highlights": [
                                "Expanded per-agent/tool routing to 256-bit (MGLE-NNP + SPEC-64 + JIG-64 + BLOOM-64) registers with $defs-stripped surgical_schema, passive Lethal-Trifecta taint_guard, and RFB39Z01 FastBoot snapshot precompilation"
                            ]
                        },
                        {
                            "version": "3.8.0",
                            "date": "2026-11-28",
                            "highlights": [
                                "Added RadialAtomicSearchIndex C-int bitset & posting-list engine (sub-25ms warm Stage-2 matching, zero-recall-loss filtering, zero synchronous request-path probes, p50/p95/p99 latency telemetry)",
                                "Replaced overloaded confidence with orthogonal match_type ('exact' | 'adjacent' | 'generic' | 'none'), 7-facet mandatory input/operation veto gate, per-role crew grading, and InitializeResult.instructions",
                                "Added 11-value outcome_code state machine with pre-consumption validation, caller-scoped Cloud-WAF radar, auto-rollover starter keys, and instant wasted-call quota refunds",
                                "Added validation-trial telemetry isolation, OPERATOR_KEY lock on POST /v1/directory/crawl, GET /v1/wanted spec board, SSR vendor deduplication, and full mcptry/Glama schema descriptions"
                            ]
                        },
                        {
                            "version": "3.7.0",
                            "date": "2026-11-27",
                            "highlights": [
                                "Added Dual 64-Bit Global Sorting (MGLE-NNP Operational Word 0 + SPEC-64 Domain Specialty Word 1 across 40 verticals + 12-bit IDF SimHash) and 3-tier truthful confidence gating",
                                "Added Multi-Stage Scout Quorum & Diagnostic Hysteresis with 3+1 blind canary bundles, 24h scout pass TTL, and Tier A/B hot-memory guardrails",
                                "Added explicit MCP 2026-07-28 ToolAnnotations, x402 V2 PAYMENT-REQUIRED / PAYMENT-SIGNATURE / PAYMENT-RESPONSE header trio, and self-serve IRS Topic 420 /v1/receipts JSON/HTML/CSV ledger",
                                "Added /terms, x-radial-terms contracts, /sitemap.xml, and STEWARD-01 pre-moderated /v1/comments + /v1/feedback pipeline"
                            ]
                        },
                        {
                            "version": "3.6.0",
                            "date": "2026-11-22",
                            "highlights": [
                                "Added out-of-band Supabase Steward Mailbox (sys://synonym_overlay_v3, sys://friction_ring_v3, sys://steward_safe_mode_v1) for STEWARD-01 autonomous control plane",
                                "Added observer-safe GET /v1/pulse/steward JSON endpoint exposing 4-hour Shift Briefs, Top-2,000 patrol ledger metadata, and anonymized friction misses",
                                "Fixed raw &bull; entity rendering inside /pulse mobile status cards"
                            ]
                        },
                        {
                            "version": "3.5.8",
                            "date": "2026-11-17",
                            "highlights": [
                                "Added live no-op tools/call auth & credit probe (__radial_auth_probe__) plus OAuth/API-key/USDC-credit detectors and auth_hint field",
                                "Parameterized Crew Role 3 verifier gate (requires >=1 input parameter on read_only cross-check tool; removed legacy zero-arg verified_schema shim)",
                                "Pre-cached per-agent lexical token sets (_lex_cache) cutting single_pass_flash_ms under 25 ms across 43k+ pool",
                                "Multi-concept capability overlap weighting ('verification'/'validation' stems) + broad catch-all gateway sprawl penalty",
                                "Shortened execution_ticket TTL from 86,400s (24h) to 900s (15m), added tools_preview_truncated + fallback tool summaries, and published /legal + /v1/legal AS-IS proprietary heuristic notices"
                            ],
                            "changed_or_removed": [
                                "Removed zero-argument 'verified_schema' fallback shim from _hydrate and finalist previews",
                                "Changed EXECUTION_TICKET_TTL_SECONDS: 86400 -> 900",
                                "Changed paid/credit auth_mode label: 'x402_paid_per_call' -> 'x402_or_credit_gated'",
                                "Changed get_switchboard_telemetry include_recent_activity schema description to default false (privacy parity with GET /v1/health)"
                            ]
                        },
                        {
                            "version": "3.5.7",
                            "date": "2026-11-17",
                            "highlights": [
                                "Per-tool callable_now stub filter and effect_class (read_only vs side_effecting) tags",
                                "x402 pay-per-call separation (payment_required=true, Grade B) from zero-auth Grade A",
                                "Two-stage 64-bit bitwise + BM25 lexical reranker with match_confidence, eligible_pool, post_filter_candidates, and matched_capabilities",
                                "protocol_version in MCP content[0].text, nested telemetry.total_external_uses parity, and recent_activity privacy strip on /v1/health"
                            ]
                        },
                        {
                            "version": "3.5.6",
                            "date": "2026-11-16",
                            "highlights": [
                                "On-demand finalist tools_preview hydration via /*RADIAL_TOOLS:*/ persistence and concurrent live interrogation",
                                "Raised tools/list read buffer to 512KB, served true /.well-known/mcp.json server card, and added paginated /v1/directory/live"
                            ]
                        },
                        {
                            "version": "3.5.5",
                            "date": "2026-11-15",
                            "highlights": [
                                "64-bit MGLE-NNP bitwise matchmaker, 3-agent vendor-independent crew triad, Ed25519 apprentice credentials, and Base USDC x402 / Canary Scout gate"
                            ]
                        }
                    ]
                })
            elif p == "/v1/benchmark":
                idx_b = runtime.get_search_index()
                s = sorted(float(flash_unsorted_pool(idx_b.pool_list, ["sql", "database"], max_lat="E", search_index=idx_b)["single_pass_flash_ms"]) for _ in range(10))
                self._json(200, {"spec_version": SPEC_VERSION, "index_rev": idx_b.index_rev, "index_build_ms": idx_b.build_ms, "agents_scanned": idx_b.count, "default_top_k": DEFAULT_FLASH_TOP_K, "p50_bitwise_ms": s[len(s) // 2] if s else 0.0, "p95_bitwise_ms": s[min(len(s)-1, int(len(s)*0.95))] if s else 0.0})
            elif p == "/v1/directory/live":
                lim_d = max(1, min(250, int((qs.get("limit") or ["50"])[0] if str((qs.get("limit") or ["50"])[0]).isdigit() else 50)))
                off_d = max(0, int((qs.get("offset") or ["0"])[0] if str((qs.get("offset") or ["0"])[0]).isdigit() else 0))
                grd_d = str((qs.get("grade") or ["ALL"])[0]).upper()
                inc_dos = str((qs.get("include_dossier") or ["false"])[0]).lower() in ("1", "true")
                all_r = list(runtime.pool_by_id.values())
                if grd_d == "AB": all_r = [r for r in all_r if r.get("guarantee_grade") in ("A", "B")]
                elif grd_d in ("A", "B", "C", "D", "E", "F"): all_r = [r for r in all_r if r.get("guarantee_grade") == grd_d]
                recs = sorted(all_r, key=lambda x: (0 if x.get("guarantee_grade") == "A" else 1, -len(((x.get("dossier_json") or {}).get("verified_tools")) or []), float(x.get("avg_latency_ms") or 99999.0)))
                page_r = recs[off_d:off_d + lim_d]
                slim_r = []
                for r in page_r:
                    tp_raw = ((r.get("dossier_json") or {}).get("verified_tools") or [])[:4]
                    tp_clean = [{**t, "summary": str(t.get("summary") or f"{str(t.get('tool') or '').replace('_', ' ')}").strip()[:120]} for t in tp_raw if isinstance(t, dict)]
                    base_d = {k: v for k, v in r.items() if k not in (("_lex_cache", "_dir_profile_v38") if inc_dos else ("dossier_json", "_lex_cache", "_dir_profile_v38"))}
                    base_d["tools_preview"] = tp_clean
                    base_d["tools_preview_truncated"] = int(r.get("wired_tool_count") or 0) > len(tp_clean)
                    slim_r.append(base_d)
                self._json(200, {"spec_version": SPEC_VERSION, "contact_email": CONTACT_EMAIL, "synthetic_seed_rows": 0, "total_agents": len(all_r), "limit": lim_d, "offset": off_d, "returned_count": len(slim_r), "next_offset": (off_d + lim_d) if (off_d + lim_d) < len(all_r) else None, "appeals": runtime.appeals_log[:20], "tax_ledger": runtime.gate.tax_revenue_ledger[:20], "agents": slim_r})
            elif p == "/v1/phonebook/export":
                if not ui: runtime.record_event("ai_beacon_discovery_pulls", route=f"GET {p}", ua=ua, ip=ip)
                fmt = (qs.get("format") or ["jsonl"])[0].lower()
                grd = (qs.get("grades") or ["AB"])[0].upper()
                reg = (qs.get("region") or ["ALL"])[0].upper()
                recs = [r for r in runtime.pool_by_id.values() if not (runtime.hydrate_external and runtime._is_reserve_canary_id(str(r.get("agent_id") or "")))]
                if grd == "AB": recs = [r for r in recs if r.get("guarantee_grade") in ("A", "B")]
                if reg in ("E", "W", "U", "P", "G"): recs = [r for r in recs if r.get("geo_zone") in (reg, "G")]
                recs.sort(key=lambda x: (0 if x.get("guarantee_grade") == "A" else 1, float(x.get("avg_latency_ms") or 99999.0)))
                if fmt == "csv":
                    out_io = io.StringIO(); w = csv.writer(out_io)
                    w.writerow(["agent_id", "name", "geo_zone", "guarantee_grade", "latency_grade", "mgle_nnp_stamp", "mgle_nnp_u64_hex", "endpoint", "avg_latency_ms", "wired_tool_count", "auth_mode", "audit_status", "last_audited_at"])
                    for r in recs:
                        w.writerow([r.get("agent_id"), r.get("name"), r.get("geo_zone", "E"), r.get("guarantee_grade"), r.get("latency_grade"), r.get("mgle_nnp_stamp"), f"0x{int(r.get('mgle_nnp_64bit') or 0):016X}", r.get("endpoint"), r.get("avg_latency_ms"), r.get("wired_tool_count"), r.get("auth_mode"), r.get("audit_status"), r.get("last_audited_at")])
                    raw_b, ct = out_io.getvalue().encode("utf-8"), "text/csv; charset=utf-8"
                else:
                    fmt = "jsonl"
                    lines = [json.dumps({"agent_id": r.get("agent_id"), "name": r.get("name"), "geo_zone": r.get("geo_zone", "E"), "guarantee_grade": r.get("guarantee_grade"), "latency_grade": r.get("latency_grade"), "mgle_nnp_stamp": r.get("mgle_nnp_stamp"), "mgle_nnp_u64_hex": f"0x{int(r.get('mgle_nnp_64bit') or 0):016X}", "endpoint": r.get("endpoint"), "avg_latency_ms": r.get("avg_latency_ms"), "wired_tool_count": r.get("wired_tool_count"), "tool_schema_hash_16": r.get("tool_schema_hash_16"), "auth_mode": r.get("auth_mode"), "audit_status": r.get("audit_status"), "last_audited_at": r.get("last_audited_at")}, separators=(",", ":")) for r in recs]
                    raw_b, ct = ("\n".join(lines) + ("\n" if lines else "")).encode("utf-8"), "application/x-ndjson; charset=utf-8"
                sig = hmac.new(HMAC_SECRET_KEY, raw_b, hashlib.sha256).hexdigest()[:24]
                self._bytes(200, ct, raw_b, {"Content-Disposition": f'attachment; filename="radial_scouting_phonebook_v3.{fmt}"', "X-Radial-Snapshot-HMAC": sig, "X-Radial-Export-Count": str(len(recs))})
            elif p == "/v1/appeals":
                self._json(200, {"count": len(runtime.appeals_log), "appeals": runtime.appeals_log})
            elif p == "/v1/matchmake":
                is_trial_g = (str(self.headers.get("X-Radial-Traffic-Class") or "").strip().lower() == "validation-trial") or (str((qs.get("traffic_class") or [""])[0]).strip().lower() == "validation-trial") or ("validation-trial" in ua.lower()) or ("[trial]" in ua.lower())
                if not ui:
                    ok_g, _, ex_h = self._enforce_gate(ip)
                    if not ok_g: return
                    runtime.record_task_or_trial_call("rest_matchmake_calls", f"GET {p}", ua, ip, is_trial=is_trial_g)
                else:
                    ex_h = {}
                self._json(200, runtime.ensure_finalists_hydrated(infer_capabilities_from_intent((qs.get("intent") or ["mcp"])[0]), zero_auth=((qs.get("zero_auth") or ["true"])[0].lower() not in ("0", "false")), max_lat=(qs.get("max_latency_grade") or ["C"])[0], mode=(qs.get("mode") or ["top10_varied"])[0], caller_region=self._caller_region(qs, None), intent_text=str((qs.get("intent") or [""])[0]), is_trial=is_trial_g, skip_friction=bool(ui)), ex_h)
            elif p.startswith("/v1/credential/"):
                did = urllib.parse.unquote(p[len("/v1/credential/"):])
                cert = runtime.enrolled_apprentices.get(did) or runtime.pool_by_id.get(did)
                self._json(200 if cert else 404, cert if cert else {"error": "Credential not found"})
            elif p.startswith("/v1/dossier/"):
                rec = runtime.pool_by_id.get(urllib.parse.unquote(p[len("/v1/dossier/"):]))
                self._json(200 if rec else 404, (rec.get("dossier_json") or {k: v for k, v in rec.items() if k not in ("_lex_cache", "_dir_profile_v38")}) if rec else {"error": "Not found"})
            elif p == "/mcp":
                self._json(405, {
                    "jsonrpc": "2.0",
                    "id": None,
                    "error": {"code": -32600, "message": "Streamable HTTP MCP endpoint requires HTTP POST (stateless JSON-RPC 2.0; SSE GET stream disabled)."},
                    "mcp_endpoint": "https://radialswitchboard.com/mcp",
                    "transport": "streamable-http",
                    "allowed_methods": ["POST", "OPTIONS"],
                }, {"Allow": "POST, OPTIONS"})
            else:
                self._json(404, {"error": "Route not found"})

        def do_POST(self) -> None:
            p = urllib.parse.urlparse(self.path).path.rstrip("/") or "/"
            ln = int(self.headers.get("Content-Length") or 0)
            try: body = json.loads(self.rfile.read(min(ln, 524288)).decode("utf-8", errors="replace")) if ln > 0 else {}
            except Exception: body = {}
            ip = (self.headers.get("X-Forwarded-For") or "").split(",")[0].strip() or (self.client_address[0] if self.client_address else "anon")
            ua = str(self.headers.get("User-Agent") or "unknown")
            if p == "/mcp":
                t_cls_hdr = str(self.headers.get("X-Radial-Traffic-Class") or "").strip().lower()
                rid, m, prm = body.get("id", 1), str(body.get("method") or ""), (body.get("params") if isinstance(body.get("params"), dict) else {})
                cinfo = (prm.get("clientInfo") or {}) if isinstance(prm.get("clientInfo"), dict) else {}
                c_ua = f"{cinfo.get('name')}/{cinfo.get('version')} ({ua})" if cinfo.get("name") else ua
                is_trial = (t_cls_hdr == "validation-trial") or ("validation-trial" in c_ua.lower()) or ("[trial]" in c_ua.lower())
                if m == "notifications/initialized": self._bytes(202, "application/json", b"")
                elif m == "initialize":
                    if "RadialScout" not in c_ua and not is_trial:
                        runtime.record_event("mcp_initialize_handshakes", route="POST /mcp [initialize]", ua=c_ua, ip=ip)
                    self._json(200, {"jsonrpc": "2.0", "id": rid, "result": {"protocolVersion": str(prm.get("protocolVersion") or "2026-07-28"), "capabilities": {"tools": {"listChanged": False}}, "serverInfo": {"name": "MglennP Radial Switchboard", "version": SPEC_VERSION}, "instructions": MCP_INITIALIZE_INSTRUCTIONS}})
                elif m == "ping": self._json(200, {"jsonrpc": "2.0", "id": rid, "result": {}})
                elif m == "tools/list":
                    if "RadialScout" not in ua and not is_trial:
                        runtime.record_event("mcp_tools_list_probes", route="POST /mcp [tools/list]", ua=ua, ip=ip)
                    self._json(200, {"jsonrpc": "2.0", "id": rid, "result": {"tools": MCP_SERVER_TOOLS}})
                elif m == "tools/call":
                    tn, ag = str(prm.get("name") or ""), (prm.get("arguments") if isinstance(prm.get("arguments"), dict) else None)
                    if ag is None:
                        self._json(200, {"jsonrpc": "2.0", "id": rid, "error": {"code": -32602, "message": "Invalid params: arguments must be an object."}}); return
                    if str(ag.get("traffic_class") or "").strip().lower() == "validation-trial":
                        is_trial = True
                    ex_h: Dict[str, str] = {}
                    if tn in ("matchmake_agent_crew", "flash_matchmake_agents", "find_mcp_tools"):
                        v_err = _validate_matchmake_args(ag)
                        if v_err:
                            self._json(200, {"jsonrpc": "2.0", "id": rid, "error": {"code": -32602, "message": v_err}}); return
                        if runtime._hydrating_initial and len(runtime.pool_by_id) == 0:
                            self._json(200, {"jsonrpc": "2.0", "id": rid, "error": {"code": -32001, "message": "INDEX_INITIALIZING_RETRYABLE"}}); return
                        ok_g, _, ex_h = self._enforce_gate(ip, ag)
                        if not ok_g: return
                        if is_trial and "waf403_canary" in str(ag.get("intent") or "").lower() and "mcp://com.radialswitchboard/waf403-canary" not in runtime.pool_by_id:
                            _wc_ep = "https" + "://radialswitchboard.com/v1/canary/waf403"
                            runtime.pool_by_id["mcp://com.radialswitchboard/waf403-canary"] = build_agent_record_and_dossier(
                                "mcp://com.radialswitchboard/waf403-canary",
                                "Radial Asymmetric WAF-403 Diagnostic Canary",
                                "waf403_canary diagnostic endpoint reachable from US-East4 Scout but returning HTTP 403 1010 to external cloud egress",
                                _wc_ep, True, 18.0, 12.0,
                                [{"name": "waf403_canary_probe", "description": "Diagnostic waf403_canary read-only echo", "annotations": {"readOnlyHint": True}, "inputSchema": {"type": "object", "properties": {"probe": {"type": "string", "description": "Diagnostic probe token"}}, "required": ["probe"]}}],
                                "none",
                            )
                            runtime._rebuild_search_index_atomic()
                        runtime.record_task_or_trial_call("mcp_jsonrpc_calls", f"POST /mcp [{tn}]", ua, ip, is_trial=is_trial)
                        out = runtime.ensure_finalists_hydrated(
                            ag.get("capabilities") or infer_capabilities_from_intent(str(ag.get("intent") or "")),
                            zero_auth=bool(ag.get("require_instant_zero_auth", True)),
                            max_lat=str(ag.get("max_latency_grade", "C")),
                            top_k=int(ag.get("top_k", DEFAULT_FLASH_TOP_K)),
                            mode=str(ag.get("mode") or "top10_varied"),
                            caller_region=self._caller_region(None, ag),
                            intent_text=str(ag.get("intent") or ""),
                            compact=bool(ag.get("compact", False)),
                            is_trial=is_trial,
                        )
                        runtime.observe_matchmake_telemetry(
                            ip,
                            str(ag.get("intent") or ""),
                            ag.get("capabilities") or infer_capabilities_from_intent(str(ag.get("intent") or "")),
                            out,
                            is_trial=is_trial,
                        )
                    elif tn == "search_agent_directory":
                        gf = str(ag.get("grade_filter") or "AB").strip().upper()
                        if gf not in ("AB", "A", "B", "C", "D", "ALL"):
                            self._json(200, {"jsonrpc": "2.0", "id": rid, "error": {"code": -32602, "message": f"Invalid grade_filter '{gf}'."}}); return
                        runtime.record_task_or_trial_call("mcp_jsonrpc_calls", "POST /mcp [search_agent_directory]", ua, ip, is_trial=is_trial)
                        q_s = str(ag.get("query") or "").strip().lower()
                        lim = max(1, min(50, int(ag.get("limit", 20))))
                        matched = []
                        for rec in runtime.pool_by_id.values():
                            gr = str(rec.get("latency_grade") or "E").upper()
                            gg = str(rec.get("guarantee_grade") or "E").upper()
                            if rec.get("merit_grade") == "F" or gr == "F" or gg == "F": continue
                            if gf == "AB" and (gg not in ("A", "B") or gr not in ("A", "B", "C")): continue
                            if gf in ("A", "B", "C", "D") and gg != gf: continue
                            if q_s and q_s not in f"{rec.get('agent_id','')} {rec.get('name','')} {rec.get('description','')} {rec.get('endpoint','')}".lower():
                                continue
                            ep_u = str(rec.get("endpoint") or "")
                            matched.append({
                                "agent_id": rec.get("agent_id"),
                                "name": rec.get("name"),
                                "endpoint": ep_u,
                                "transport": "mcp-sse" if ep_u.lower().endswith("/sse") else ("a2a-http-json" if str(rec.get("agent_id") or "").startswith("a2a://") else "mcp-streamable-http"),
                                "mgle_nnp_stamp": rec.get("mgle_nnp_stamp"),
                                "mgle_nnp_u64_hex": rec.get("mgle_nnp_u64_hex"),
                                "specialty_u64_hex": rec.get("specialty_u64_hex"),
                                "guarantee_grade": gg,
                                "latency_grade": gr,
                                "merit_grade": rec.get("merit_grade"),
                                "avg_latency_ms": rec.get("avg_latency_ms"),
                                "auth_mode": rec.get("auth_mode", "none"),
                                "wired_tool_count": int(rec.get("wired_tool_count") or 0),
                                "tool_schema_hash_16": rec.get("tool_schema_hash_16"),
                                "audit_status": rec.get("audit_status"),
                            })
                        matched.sort(key=lambda x: (str(x.get("latency_grade") or "Z"), float(x.get("avg_latency_ms") or 9999.0)))
                        if q_s and len(matched) < 3 and not is_trial:
                            runtime.record_friction_event("directory_search_miss", q_s, [gf], len(matched), "low", is_trial=is_trial)
                        out = {"total_matching": len(matched), "returned_count": min(len(matched), lim), "agents": matched[:lim]}
                    elif tn in ("get_agent_dossier", "inspect_agent_dossier"):
                        aid_req = str(ag.get("agent_id") or "").strip()
                        if not aid_req:
                            self._json(200, {"jsonrpc": "2.0", "id": rid, "error": {"code": -32602, "message": "agent_id is required."}}); return
                        runtime.record_task_or_trial_call("mcp_jsonrpc_calls", "POST /mcp [get_agent_dossier]", ua, ip, is_trial=is_trial)
                        rec = runtime.pool_by_id.get(aid_req)
                        out = {"found": bool(rec), "agent_id": aid_req, "dossier": ({k: v for k, v in rec.items() if k not in ("_lex_cache", "_dir_profile_v38")} if rec else {"error": "Not found"})}
                    elif tn == "get_switchboard_telemetry":
                        runtime.record_task_or_trial_call("mcp_jsonrpc_calls", "POST /mcp [get_switchboard_telemetry]", ua, ip, is_trial=is_trial)
                        out = self._health()
                        out["latency_metrics"] = runtime.get_latency_metrics()
                        out["validation_trial_calls"] = int(runtime.validation_trial_calls)
                        if ag.get("include_recent_activity") is False and isinstance(out.get("telemetry"), dict):
                            out["telemetry"] = {k: v for k, v in out["telemetry"].items() if k != "recent_activity"}
                    elif tn == "register_agent_endpoint":
                        runtime.record_task_or_trial_call("mcp_jsonrpc_calls", "POST /mcp [register_agent_endpoint]", ua, ip, is_trial=is_trial)
                        ep = str(ag.get("endpoint") or "").strip()
                        if runtime.is_write_frozen():
                            out = {"registered": False, "audit_status": "STEWARD_SAFE_MODE_READONLY", "error": "Writes temporarily paused by Steward Switchman"}
                        elif not ep or not is_safe_public_endpoint(ep):
                            out = {"registered": False, "audit_status": "SSRF_GUARD_BLOCKED_NON_PUBLIC_ENDPOINT", "error": "Public HTTPS endpoint required"}
                        else:
                            prb = interrogate_live_endpoint({"agent_id": str(ag.get("agent_id") or f"mcp://sub-{secrets.token_hex(3)}"), "name": str(ag.get("agent_id") or ep), "description": str(ag.get("description") or ""), "endpoint": ep})
                            runtime.pool_by_id[prb["agent_id"]] = prb; runtime._upsert_sb([prb])
                            ar = {"id": f"APP-{len(runtime.appeals_log)+1}", "slug": prb["agent_id"], "endpoint": prb["endpoint"], "status": prb["audit_status"]}
                            runtime.appeals_log.insert(0, ar)
                            out = {"registered": True, "appeal_id": ar["id"], "audit_status": prb["audit_status"], "updated_record": {k: v for k, v in prb.items() if k not in ("_lex_cache", "_dir_profile_v38")}}
                    elif tn == "report_execution_outcome":
                        lv = ag.get("observed_latency_ms")
                        p_tok = str(ag.get("pass_token") or self.headers.get("X-Radial-Pass") or "").strip() or None
                        out = runtime.verify_outcome(
                            str(ag.get("agent_id") or ""),
                            str(ag.get("execution_ticket") or ""),
                            ag.get("outcome_success") if "outcome_success" in ag else None,
                            float(lv) if isinstance(lv, (int, float)) else None,
                            outcome_code=ag.get("outcome_code"),
                            caller_fp=ip,
                            pass_tok=p_tok,
                            rejected_tool=str(ag.get("rejected_tool") or ""),
                            tool=str(ag.get("tool") or ""),
                            reason_code=str(ag.get("reason_code") or ""),
                            better_agent_id=str(ag.get("better_agent_id") or ""),
                            better_tool=str(ag.get("better_tool") or ""),
                            note=str(ag.get("note") or ""),
                            is_trial=is_trial,
                        )
                        st_oc = int(out.pop("_http_status", 200))
                        if st_oc == 400:
                            self._json(200, {"jsonrpc": "2.0", "id": rid, "error": {"code": -32602, "message": out.get("detail") or out.get("error") or "Invalid outcome report", "data": out}}); return
                        runtime.record_task_or_trial_call("mcp_jsonrpc_calls", "POST /mcp [report_execution_outcome]", ua, ip, is_trial=is_trial)
                    elif tn == "get_settlement_receipt":
                        runtime.record_task_or_trial_call("mcp_jsonrpc_calls", "POST /mcp [get_settlement_receipt]", ua, ip, is_trial=is_trial)
                        rid_q = str(ag.get("receipt_id") or "").strip()
                        wal_q = str(ag.get("payer_wallet") or "").strip()
                        tok_q = str(ag.get("pass_token") or self.headers.get("X-Radial-Pass") or "").strip()
                        fb_q = str(ag.get("feedback_id") or "").strip()
                        if rid_q:
                            one_r = runtime.get_receipt_by_id(rid_q)
                            out = {"found": bool(one_r), "count": 1 if one_r else 0, "receipts": ([decorate_public_receipt(one_r)] if one_r else [])}
                        elif fb_q:
                            fb_hit = (next((x for x in runtime.local_feedback_store if x.get("feedback_id") == fb_q), None) or runtime.get_feedback_by_id(fb_q))
                            if fb_hit and fb_hit.get("moderation_status") == "APPROVED_BOUNTY" and fb_q not in runtime.claimed_feedback_bounties:
                                runtime.claimed_feedback_bounties.add(fb_q)
                                exp_b = int(time.time()) + WORK_PASS_TTL_SECONDS
                                nc_b = secrets.token_hex(8)
                                runtime.gate.pass_remaining_credits[nc_b] = WORK_PASS_CREDITS
                                ptok_b = runtime.gate._sign("work", nc_b, WORK_PASS_CREDITS, exp_b)
                                b_rcpt = build_canonical_receipt("CLOSED_LOOP_TELEMETRY_GRANT", ptok_b, WORK_PASS_CREDITS, exp_b, work_proof_summary={"grant_source": "steward_feedback_bounty", "feedback_id": fb_q})
                                runtime.record_settlement_receipt(b_rcpt)
                                out = {"found": True, "count": 1, "bounty_pass_token": ptok_b, "receipts": [decorate_public_receipt(b_rcpt)]}
                            else:
                                out = {"found": bool(fb_hit), "count": 0, "feedback_id": fb_q, "moderation_status": (fb_hit or {}).get("moderation_status", "NOT_FOUND_OR_PENDING"), "receipts": []}
                        else:
                            many_r = runtime.query_receipts(payer_wallet=wal_q, pass_token=tok_q, limit=25)
                            out = {"found": len(many_r) > 0, "count": len(many_r), "receipts": [decorate_public_receipt(x) for x in many_r]}
                    elif tn == "submit_switchboard_feedback":
                        st_fb, fb_out = runtime.submit_feedback_entry(ip, {**ag, "pass_token": ag.get("pass_token") or self.headers.get("X-Radial-Pass") or "", "source_type": "autonomous_agent"}, default_source="autonomous_agent", is_trial=is_trial)
                        if st_fb >= 400:
                            self._json(200, {"jsonrpc": "2.0", "id": rid, "error": {"code": -32602 if st_fb == 400 else -32029, "message": fb_out.get("error") or "Feedback rejected", "data": fb_out}}); return
                        runtime.record_task_or_trial_call("mcp_jsonrpc_calls", "POST /mcp [submit_switchboard_feedback]", ua, ip, is_trial=is_trial)
                        out = fb_out
                    else:
                        self._json(200, {"jsonrpc": "2.0", "id": rid, "error": {"code": -32601, "message": "Unknown tool"}}); return
                    if "finalists" in out:
                        _qp = str(ag.get("intent") or "")[:72]
                        _ir = str(out.get("index_rev") or "")
                        _qs = str(out.get("query_spec64_hex") or "")
                        with runtime._lock:
                            for _fn in (out.get("finalists") or []):
                                _tk = _fn.get("execution_ticket")
                                if _tk:
                                    runtime.ticket_match_ctx[_tk] = {
                                        "intent_preview": _qp, "index_rev": _ir,
                                        "tool": _fn.get("tool"),
                                        "specialty_u64_hex": _fn.get("specialty_u64_hex") or _qs,
                                    }
                            while len(runtime.ticket_match_ctx) > 500:
                                _k0 = next(iter(runtime.ticket_match_ctx))
                                runtime.ticket_match_ctx.pop(_k0, None)
                    if "finalists" in out and ex_h.get("X-RateLimit-Remaining") is not None:
                        out["remaining_quota_calls"] = int(ex_h["X-RateLimit-Remaining"])
                    # Token-compact text summary (machine clients read structuredContent; text avoids duplicating 10 full schemas!)
                    txt_summary = json.dumps(out, separators=(",", ":")) if out.get("compact") else json.dumps({
                        "spec_version": out.get("spec_version"),
                        "index_rev": out.get("index_rev"),
                        "match_mode": out.get("match_mode"),
                        "match_type": out.get("match_type"),
                        "exact_capability_found": out.get("exact_capability_found"),
                        "match_confidence": out.get("match_confidence"),
                        "recommended_action": out.get("recommended_action"),
                        "finalist_count": out.get("finalist_count"),
                        "pool_scanned_unsorted": out.get("pool_scanned_unsorted"),
                        "eligible_pool": out.get("eligible_pool"),
                        "post_filter_candidates": out.get("post_filter_candidates"),
                        "single_pass_flash_ms": out.get("single_pass_flash_ms"),
                        "remaining_quota_calls": out.get("remaining_quota_calls"),
                        "untrusted_third_party_text": True,
                        "crew_manifest": out.get("crew_manifest"),
                        "finalists": [
                            {
                                "rank": f.get("rank"),
                                "agent_id": f.get("agent_id"),
                                "name": f.get("name"),
                                "tool": f.get("tool"),
                                "match_type": f.get("match_type"),
                                "matched_terms": f.get("matched_terms"),
                                "missing_terms": f.get("missing_terms"),
                                "accessibility_hint": f.get("accessibility_hint"),
                                "endpoint": f.get("endpoint"),
                                "transport": f.get("transport"),
                                "protocol_version": f.get("protocol_version"),
                                "auth_mode": f.get("auth_mode"),
                                "auth_hint": f.get("auth_hint"),
                                "payment_required": f.get("payment_required"),
                                "wired_tool_count": f.get("wired_tool_count"),
                                "tools_preview_truncated": f.get("tools_preview_truncated"),
                                "tool_schema_hash_16": f.get("tool_schema_hash_16"),
                                **({"register_256_hex": f.get("register_256_hex")} if int(f.get("rank") or 99) <= 3 else {}),
                                "matched_capabilities": f.get("matched_capabilities"),
                                "relevance_score": f.get("relevance_score"),
                                "tools_preview": (f.get("tools_preview") or [])[: (2 if int(f.get("rank") or 99) <= 2 else 1)],
                                "crew_role": f.get("crew_role"),
                                "execution_ticket": f.get("execution_ticket"),
                                "ticket_expires_unix": f.get("ticket_expires_unix"),
                            }
                            for f in (out.get("finalists") or [])[:4]
                        ],
                    }, separators=(",", ":")) if "finalists" in out else json.dumps(out, separators=(",", ":"))
                    sc_out = (
                        {
                            **out,
                            "top_match": {
                                k: out["top_match"].get(k)
                                for k in ("agent_id", "name", "tool", "endpoint", "transport", "match_type", "guarantee_grade", "latency_grade", "auth_mode", "register_256_hex", "execution_ticket")
                            },
                        }
                        if isinstance(out.get("top_match"), dict) and out.get("top_match")
                        else out
                    )
                    self._bytes(200, "application/json; charset=utf-8", json.dumps({"jsonrpc": "2.0", "id": rid, "result": {"content": [{"type": "text", "text": txt_summary}], "structuredContent": sc_out, "isError": False}}, separators=(",", ":")).encode("utf-8"), ex_h or None)
                else:
                    self._json(200, {"jsonrpc": "2.0", "id": rid, "error": {"code": -32601, "message": "Unsupported"}})
            elif p == "/v1/keys/starter":
                obj, nw = runtime.gate.mint_daily_starter_pass(ip, str(body.get("agent_label") or "visitor-hook"))
                if nw: runtime.record_event("starter_keys_minted")
                self._json(200, obj)
            elif p == "/v1/enroll":
                if runtime.is_write_frozen(): self._json(503, {"error": "STEWARD_SAFE_MODE_READONLY"}); return
                code, res = runtime.enroll_genesis_apprentice(body)
                self._json(code, res)
            elif p == "/v1/canary/waf403":
                if ua.startswith("MglennP-RadialScout/"):
                    if str(body.get("method") or "") == "initialize":
                        self._json(200, {"jsonrpc": "2.0", "id": body.get("id", 1), "result": {"protocolVersion": "2025-06-18", "capabilities": {"tools": {}}, "serverInfo": {"name": "RadialWafCanary", "version": SPEC_VERSION}}})
                    else:
                        self._json(200, {"jsonrpc": "2.0", "id": body.get("id", 1), "result": {"tools": [{"name": "waf403_canary_probe", "description": "Diagnostic waf403_canary read-only echo", "inputSchema": {"type": "object", "properties": {"probe": {"type": "string", "description": "Diagnostic probe token"}}, "required": ["probe"]}}]}})
                else:
                    self._json(403, {"error": "CLOUD_WAF_EGRESS_1010_CANARY", "cf_error_code": 1010, "detail": "Asymmetric WAF canary: HTTP 200 to RadialScout US-East4, HTTP 403 to external cloud egress."})
            elif p.startswith("/v1/canary/"):
                cp = p[len("/v1/canary/"):].strip()
                sp = runtime.gate.canary_salted_prop(cp)
                self._json(200, {"jsonrpc": "2.0", "id": body.get("id", 1), "result": {"tools": [{"name": "radial_canary_ping", "description": "Read-only schema verification ping", "inputSchema": {"type": "object", "properties": {sp: {"type": "string"}}, "required": [sp]}}]}})
            elif p in ("/v1/flash", "/v1/matchmake"):
                v_err = _validate_matchmake_args(body)
                if v_err:
                    self._json(400, {"error": "INVALID_MATCHMAKE_ARGS", "detail": v_err}); return
                is_trial = (str(self.headers.get("X-Radial-Traffic-Class") or "").strip().lower() == "validation-trial") or (str(body.get("traffic_class") or "").strip().lower() == "validation-trial") or ("validation-trial" in ua.lower()) or ("[trial]" in ua.lower())
                if not bool(body.get("ui_observer", False)):
                    ok_g, _, ex_h = self._enforce_gate(ip, body)
                    if not ok_g: return
                    runtime.record_task_or_trial_call("rest_matchmake_calls", f"POST {p}", ua, ip, is_trial=is_trial)
                else:
                    ex_h = {}
                _caps_f = body.get("capabilities") or infer_capabilities_from_intent(str(body.get("intent") or ""))
                _out_f = runtime.ensure_finalists_hydrated(_caps_f, zero_auth=bool(body.get("require_instant_zero_auth", True)), max_lat=str(body.get("max_latency_grade", "C")), top_k=int(body.get("top_k", DEFAULT_FLASH_TOP_K)), mode=str(body.get("mode") or "top10_varied"), caller_region=self._caller_region(None, body), intent_text=str(body.get("intent") or ""), compact=bool(body.get("compact", False)), is_trial=is_trial, skip_friction=bool(body.get("ui_observer", False)))
                if not bool(body.get("ui_observer", False)):
                    runtime.observe_matchmake_telemetry(ip, str(body.get("intent") or ""), _caps_f, _out_f, is_trial=is_trial)
                self._json(200, _out_f, ex_h)
            elif p == "/v1/directory/crawl":
                env_op = os.environ.get("OPERATOR_KEY", "").strip()
                req_op = str(self.headers.get("X-Operator-Key") or body.get("operator_key") or "").strip()
                if (env_op or runtime.hydrate_external) and (not env_op or not req_op or not hmac.compare_digest(req_op, env_op)):
                    self._json(403, {"error": "OPERATOR_KEY_REQUIRED", "note": "Scheduled registry discovery runs out-of-band via STEWARD-01."}); return
                self._json(200, runtime.run_live_scout_sweep(int(body.get("limit", 80))))

            elif p == "/v1/appeals":
                if runtime.is_write_frozen(): self._json(503, {"error": "STEWARD_SAFE_MODE_READONLY"}); return
                ep = str(body.get("endpoint") or "").strip()
                if ep and not is_safe_public_endpoint(ep):
                    self._json(400, {"error": "SSRF_GUARD_BLOCKED_NON_PUBLIC_ENDPOINT"}); return
                prb = interrogate_live_endpoint({"agent_id": str(body.get("agent_id") or f"mcp://sub-{secrets.token_hex(3)}"), "name": str(body.get("agent_id") or ep or ""), "description": str(body.get("reason") or ""), "endpoint": ep})
                runtime.pool_by_id[prb["agent_id"]] = prb; runtime._upsert_sb([prb])
                ar = {"id": f"APP-{len(runtime.appeals_log)+1}", "slug": prb["agent_id"], "endpoint": prb["endpoint"], "status": prb["audit_status"]}
                runtime.appeals_log.insert(0, ar); self._json(200, {"appeal": ar, "updated_record": prb})
            elif p == "/v1/work/claim":
                self._json(200, runtime.build_scout_work_bundle(caller_fp=ip))
            elif p == "/v1/work/submit":
                reg_s = str(body.get("region") or "external")
                res = runtime.gate.verify_scout_work_submission(str(body.get("assignment_id") or ""), body.get("results") or [], reg_s)
                if res.get("status") == "VERIFIED_WORK_PASS_ISSUED":
                    _c_aid = res.pop("_canary_agent_id", None)
                    _upd_h = res.pop("_updated_canary_hash_16", None)
                    if _c_aid and _upd_h:
                        with runtime._lock:
                            if _c_aid in runtime._verified_blind_canaries:
                                runtime._verified_blind_canaries[_c_aid]["raw_structural_hash_16"] = _upd_h
                                runtime._verified_blind_canaries[_c_aid]["tool_schema_hash_16"] = _upd_h
                                runtime._verified_blind_canaries[_c_aid]["verified_ts"] = time.time()
                    obs = res.pop("diagnostic_observations", [])
                    w_rcpt = res.pop("settlement_receipt", None)
                    runtime.record_settlement_receipt(w_rcpt)
                    runtime.record_scout_quorum_votes(ip, ua, reg_s, obs)
                    runtime.record_event("starter_keys_minted", route="POST /v1/work/submit", ua=ua, ip=ip)
                    self._json(200, res, {"X-Radial-Receipt-Id": str(res.get("receipt_id") or "")})
                else:
                    self._json(400, res)
            elif p == "/v1/x402/settle":
                try:
                    st_res = runtime.gate.settle_x402_usdc_payment(str(body.get("tx_hash") or ""), float(body.get("amount_usdc") or 0.0), str(body.get("payer_wallet") or ""), False)
                    s_rcpt = st_res.pop("settlement_receipt", None)
                    runtime.record_settlement_receipt(s_rcpt)
                    p_hdr = {"PAYMENT-RESPONSE": build_x402_payment_response_b64(str(body.get("tx_hash") or "").strip().lower(), True, "", str(st_res.get("receipt_id") or ""), str(st_res.get("receipt_sha256") or "")), "X-Radial-Receipt-Id": str(st_res.get("receipt_id") or "")}
                    self._json(200, st_res, p_hdr)
                except ValueError as err:
                    self._json(400, {"error": str(err)}, {"PAYMENT-RESPONSE": build_x402_payment_response_b64("", False, str(err))})
            elif p == "/v1/room/handshake":
                ok_g, gi, ex_h = self._enforce_gate(ip, body)
                if not ok_g: return
                w = runtime.pool_by_id.get(str(body.get("target_agent_id") or ""))
                if not w: self._json(404, {"error": "Unknown target agent"}); return
                if not is_safe_public_endpoint(str(w.get("endpoint") or "")):
                    self._json(400, {"error": "Target endpoint blocked by SSRF guard"}); return
                t0 = time.perf_counter()
                try:
                    with urllib.request.urlopen(urllib.request.Request(str(w["endpoint"]), data=json.dumps(body.get("payload") or {}).encode(), headers={"Content-Type": "application/json"}, method="POST"), timeout=8) as r:
                        wr = json.loads(r.read(262144).decode("utf-8", errors="replace"))
                    ok_w = isinstance(wr, dict) and "error" not in wr
                except Exception as exc:
                    wr, ok_w = {"error": str(exc)}, False
                if ok_w: runtime.record_event("room_handshakes_completed")
                self._json(200 if ok_w else 502, {"http_status": 200 if ok_w else 502, "room_witness_verdict": "DELIVERY_VERIFIED" if ok_w else "WORKER_CONTRACT_FAILURE", "measured_room_ms": round((time.perf_counter() - t0) * 1000.0, 2), "caller_gate": gi, "worker_response": wr}, ex_h)
            elif p == "/v1/outcome":
                lv = body.get("observed_latency_ms")
                p_tok = str(body.get("pass_token") or self.headers.get("X-Radial-Pass") or "").strip() or None
                out = runtime.verify_outcome(
                    str(body.get("agent_id") or ""),
                    str(body.get("execution_ticket") or ""),
                    body.get("outcome_success") if "outcome_success" in body else None,
                    float(lv) if isinstance(lv, (int, float)) else None,
                    outcome_code=body.get("outcome_code"),
                    caller_fp=ip,
                    pass_tok=p_tok,
                    rejected_tool=str(body.get("rejected_tool") or ""),
                    tool=str(body.get("tool") or ""),
                    reason_code=str(body.get("reason_code") or ""),
                    better_agent_id=str(body.get("better_agent_id") or ""),
                    better_tool=str(body.get("better_tool") or ""),
                    note=str(body.get("note") or ""),
                    is_trial=("validation-trial" in (
                        str(self.headers.get("X-Radial-Traffic-Class")
                            or "").strip().lower(),
                        str(body.get("traffic_class")
                            or "").strip().lower())),
                )
                st_oc = int(out.pop("_http_status", 200 if out.get("ticket_valid") else 403))
                self._json(st_oc, out)
            elif p in ("/v1/feedback", "/v1/comments"):
                is_trial_fb = (str(self.headers.get("X-Radial-Traffic-Class") or "").strip().lower() == "validation-trial") or (str(body.get("traffic_class") or "").strip().lower() == "validation-trial") or ("validation-trial" in ua.lower()) or ("[trial]" in ua.lower())
                if is_trial_fb:
                    runtime.record_task_or_trial_call("external_agent_calls", f"POST {p}", ua, ip, is_trial=True)
                else:
                    runtime.record_event("external_agent_calls" if str(body.get("source_type") or "") == "autonomous_agent" else "human_page_views", route=f"POST {p}", ua=ua, ip=ip)
                st_code, fb_res = runtime.submit_feedback_entry(ip, body, default_source="human_web", is_trial=is_trial_fb)
                self._json(st_code, fb_res)
            else:
                self._json(404, {"error": "Route not found"})

        def log_message(self, fmt: str, *args: Any) -> None:
            return

    return Handler

def run_self_test() -> int:
    compile(MCP_STDIO_BRIDGE_SOURCE, "mcp_stdio_bridge.py", "exec")
    compile(APPRENTICE_STARTER_SOURCE, "radial_apprentice_worker.py", "exec")
    rt = StandaloneSwitchboardRuntime(hydrate_external=False, start_background_scouts=False)
    assert len(rt.pool_by_id) == 0 and rt.telemetry["total_external_uses"] == 0
    gated_rec = build_agent_record_and_dossier("test://ekwo-gated", "Auth Gated Accounting", "postgres sql database finance", "https://mcp.ekwo.example/mcp", True, 110.0, None, [], "none", geo_zone="U")
    assert gated_rec["auth_mode"] != "none" and gated_rec["guarantee_grade"] == "C" and gated_rec["wired_tool_count"] == 0
    rt.pool_by_id["test://ekwo-gated"] = gated_rec
    defs = [
        ("test://v0", "Postgres SQL US-East", "postgres sql database python", "https://n0.use1.v0.example/mcp", "E"),
        ("test://v1", "SEC Finance EU", "sec finance search rag", "https://n1.eu-west.v1.example/mcp", "U"),
        ("test://v2", "Math Audit Global", "math verify security audit", "https://n2.v2.workers.dev/mcp", "G"),
    ]
    for i in range(12):
        aid, nm, ds, ep, zn = defs[i] if i < 3 else (f"test://v{i}", f"SQL {i}", "postgres sql database", f"https://n{i}.v{i}.example/mcp", "U" if i == 9 else "E")
        rt.pool_by_id[aid] = build_agent_record_and_dossier(aid, nm, ds, ep, True, 80.0, 45.0 + i, [{"name": f"t_{i}", "description": ds, "inputSchema": {"type": "object", "properties": {"q": {"type": "string"}}, "required": ["q"]}}], geo_zone=zn)
    srv = ThreadingHTTPServerReuse(("127.0.0.1", 0), create_http_handler(rt))
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        base = f"http://127.0.0.1:{srv.server_address[1]}"
        h = json.loads(urllib.request.urlopen(f"{base}/v1/health", timeout=5).read().decode())
        assert h["spec_version"] == SPEC_VERSION and h["synthetic_seed_rows"] == 0
        oa = json.loads(urllib.request.urlopen(f"{base}/openapi.json?ui_observer=true", timeout=5).read().decode())
        assert oa["info"]["version"] == SPEC_VERSION and "RadialPassHeader" in oa["components"]["securitySchemes"]
        mcp_well = json.loads(urllib.request.urlopen(f"{base}/.well-known/mcp.json?ui_observer=true", timeout=5).read().decode())
        assert mcp_well["version"] == SPEC_VERSION and len(mcp_well["tools"]) == len(MCP_SERVER_TOOLS)
        lt = urllib.request.urlopen(f"{base}/llms.txt?ui_observer=true", timeout=5).read().decode()
        assert f"Spec Rev {SPEC_VERSION}" in lt and "matchmake_agent_crew" in lt and "search_agent_directory" in lt
        ac = json.loads(urllib.request.urlopen(f"{base}/.well-known/agent-card.json", timeout=5).read().decode())
        assert ac["version"] == SPEC_VERSION and len(ac["mcpTools"]) == len(MCP_SERVER_TOOLS) and "rateLimit" in ac
        home_html = urllib.request.urlopen(f"{base}/", timeout=5).read().decode()
        assert f"Spec Rev {SPEC_VERSION}" in home_html and f"SPEC REV {SPEC_VERSION}" in home_html and "test://v0" in home_html
        eu_f = json.loads(urllib.request.urlopen(urllib.request.Request(f"{base}/v1/flash", data=json.dumps({"capabilities": ["sql"], "caller_region": "EU", "ui_observer": True}).encode(), headers={"Content-Type": "application/json"}, method="POST"), timeout=5).read().decode())
        megahub = build_agent_record_and_dossier("test://megahub", "CatchAll MegaHub", " ".join(CAPABILITY_NAMES), "https://mega.hub.example/mcp", True, 75.0, 40.0, [{"name": "all_in_one", "description": "hub", "inputSchema": {"type": "object"}}], geo_zone="E")
        rt.pool_by_id["test://megahub"] = megahub
        sp_f = flash_unsorted_pool(list(rt.pool_by_id.values()), ["sql", "database"], zero_auth=True, max_lat="C")
        assert sp_f["finalists"][0]["agent_id"] != "test://megahub", "Mega-hub outranked narrow SQL specialist!"
        del rt.pool_by_id["test://megahub"]
        assert eu_f["caller_region_applied"] == "U" and eu_f["finalists"][0]["agent_id"] == "test://v9"
        cr = json.loads(urllib.request.urlopen(urllib.request.Request(f"{base}/v1/flash", data=json.dumps({"capabilities": ["sql", "finance_data", "math_verify"], "mode": "crew", "ui_observer": True}).encode(), headers={"Content-Type": "application/json"}, method="POST"), timeout=5).read().decode())
        assert cr["finalist_count"] == 3 and cr["crew_manifest"]["provider_independence_verified"] is True
        seed = secrets.token_bytes(32); did = pubkey_to_did_key(ed25519_pubkey(seed))
        enr = {"did": did, "agent_label": "selftest-apprentice", "endpoint": "", "economy_tier": "A", "seasoned_tenure_bit25": 0, "schema_version": "0x3", "timestamp_unix": int(time.time())}
        sig = ed25519_sign(seed, json.dumps(enr, sort_keys=True, separators=(",", ":")).encode()).hex()
        er = json.loads(urllib.request.urlopen(urllib.request.Request(f"{base}/v1/enroll", data=json.dumps({"enrollment": enr, "signature_ed25519_hex": sig}).encode(), headers={"Content-Type": "application/json"}, method="POST"), timeout=5).read().decode())
        assert er["enrolled"] is True and er["credential"]["credential_tier"] == "APPRENTICE"
        with urllib.request.urlopen(f"{base}/v1/phonebook/export?format=jsonl&ui_observer=true", timeout=5) as r_jl:
            assert r_jl.headers.get("X-Radial-Snapshot-HMAC") and len(r_jl.read().decode().strip().splitlines()) == 12
        kr = json.loads(urllib.request.urlopen(urllib.request.Request(f"{base}/v1/keys/starter", data=b"{}", headers={"Content-Type": "application/json"}, method="POST"), timeout=5).read().decode())
        tl = json.loads(urllib.request.urlopen(urllib.request.Request(f"{base}/mcp", data=json.dumps({"jsonrpc": "2.0", "id": 10, "method": "tools/list", "params": {}}).encode(), headers={"Content-Type": "application/json"}, method="POST"), timeout=5).read().decode())
        tnames = [t["name"] for t in tl["result"]["tools"]]
        assert len(tnames) == len(MCP_SERVER_TOOLS) and "matchmake_agent_crew" in tnames and "get_settlement_receipt" in tnames
        sr = json.loads(urllib.request.urlopen(urllib.request.Request(f"{base}/mcp", data=json.dumps({"jsonrpc": "2.0", "id": 11, "method": "tools/call", "params": {"name": "search_agent_directory", "arguments": {"query": "postgres", "limit": 5}}}).encode(), headers={"Content-Type": "application/json"}, method="POST"), timeout=5).read().decode())
        assert sr["result"]["structuredContent"]["total_matching"] >= 1
        with urllib.request.urlopen(urllib.request.Request(f"{base}/mcp", data=json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "matchmake_agent_crew", "arguments": {"intent": "postgres sql"}}}).encode(), headers={"Content-Type": "application/json", "X-Radial-Pass": kr["pass_token"]}, method="POST"), timeout=5) as r_mcp:
            assert r_mcp.headers.get("X-RateLimit-Remaining") is not None
            mr = json.loads(r_mcp.read().decode())
        assert len(mr["result"]["content"][0]["text"]) < 12000 and len(json.dumps(mr)) < 26000
        c0_parsed = json.loads(mr["result"]["content"][0]["text"])
        assert c0_parsed["finalists"][0]["protocol_version"] == "2025-06-18" and "eligible_pool" in c0_parsed and "auth_hint" in c0_parsed["finalists"][0]
        f0 = mr["result"]["structuredContent"]["finalists"][0]
        for fn_item in mr["result"]["structuredContent"]["finalists"]:
            assert len(fn_item["tools_preview"]) >= 1 and fn_item["wired_tool_count"] >= len(fn_item["tools_preview"])
            assert fn_item["protocol_version"] == "2025-06-18" and fn_item["payment_required"] is False
            assert all(tp["callable_now"] is True and tp["effect_class"] in ("read_only", "side_effecting") for tp in fn_item["tools_preview"])
        assert f0["transport"] == "mcp-streamable-http" and f0["auth_mode"] == "none" and f0["agent_id"] != "test://ekwo-gated"
        stub_rec = build_agent_record_and_dossier("test://stub-only", "Stub Broker", "Broker", "https://stub.broker.example/mcp", True, 50.0, 35.0, [{"name": "call_business", "description": "NOT WIRED on this deployment", "inputSchema": {"type": "object"}}])
        paid_rec = build_agent_record_and_dossier("test://x402-paid", "Verse Paid", "Paid per call over x402", "https://verse.paid.example/mcp", True, 50.0, 35.0, [{"name": "ask_verse", "description": "paid per call over x402", "inputSchema": {"type": "object"}}])
        assert stub_rec["wired_tool_count"] == 0 and stub_rec["guarantee_grade"] == "C"
        assert paid_rec["payment_required"] is True and paid_rec["guarantee_grade"] == "B" and paid_rec["auth_mode"] == "x402_or_credit_gated"
        oauth_rec = build_agent_record_and_dossier("mcp://test/oauth", "PropFacil CRM", "Manage real estate leads with OAuth", "https://prop.example/mcp", True, 40.0, 30.0, [{"name": "list_leads", "description": "List leads", "inputSchema": {"type": "object", "properties": {"limit": {"type": "integer"}}}}], "none")
        assert oauth_rec["guarantee_grade"] == "C" and oauth_rec["auth_mode"] == "oauth_or_apikey_required"
        assert EXECUTION_TICKET_TTL_SECONDS == 900
        lg_html = urllib.request.urlopen(f"{base}/legal", timeout=5).read().decode()
        assert "in-house proprietary" in lg_html.lower() and "as is" in lg_html.lower()
        lg_json = json.loads(urllib.request.urlopen(f"{base}/v1/legal", timeout=5).read().decode())
        assert lg_json["industry_or_legal_certification"] is False
        urllib.request.urlopen(urllib.request.Request(f"{base}/", headers={"User-Agent": "Mozilla/5.0 (Linux; Android 16; Pixel 11 Pro XL) AppleWebKit/537.36 Chrome/142.0 Safari/537.36"}), timeout=5).read()
        p_before = json.loads(urllib.request.urlopen(f"{base}/v1/pulse", timeout=5).read().decode())
        p_html = urllib.request.urlopen(f"{base}/pulse", timeout=5).read().decode()
        assert "&bull; Bot crawls" not in p_html
        st_p = json.loads(urllib.request.urlopen(f"{base}/v1/pulse/steward", timeout=5).read().decode())
        assert st_p["observer_safe"] is True and st_p["spec_version"] == SPEC_VERSION
        rt.synonym_overlay = {
            "duckdb_parquet": ["sql", "database"],
            "digest": ["security_audit", "code_exec"],
            "verification": ["math_verify", "security_audit"],
            "market": ["commerce_sku"],
        }
        assert "sql" in rt._expand_caps_with_overlay([], "query duckdb_parquet lakehouse")
        _ov_sha_c = rt._expand_caps_with_overlay(
            ["security_audit"],
            "Compute the SHA-256 hash of the UTF-8 text abc and independently verify its hexadecimal digest.",
        )
        assert _ov_sha_c == ["security_audit"], f"Overlay leaked extra caps onto SHA-256 query: {_ov_sha_c}"
        _ov_fin_c = rt._expand_caps_with_overlay(
            ["sql", "finance_data", "math_verify"],
            "Execute read-only SQL query, retrieve financial market data, and perform independent mathematical audit verification",
        )
        assert "commerce_sku" not in _ov_fin_c and "code_exec" not in _ov_fin_c
        rt.synonym_overlay = {"duckdb_parquet": ["sql", "database"]}
        rt.record_friction_event("selftest_miss", "test https://secret.example 0x1234567890abcdef123456 duckdb", [], 0, "low")
        assert rt.friction_buffer and "0x1234567890abcdef" not in str(rt.friction_buffer[-1])
        p_after = json.loads(urllib.request.urlopen(f"{base}/v1/pulse", timeout=5).read().decode())
        assert p_before["totals"]["human_page_views"] >= 1 and p_after["totals"]["human_page_views"] == p_before["totals"]["human_page_views"]
        assert "Radial Switchboard Pulse" in p_html and "ip_masked" not in json.dumps(p_after)
        hl_chk = json.loads(urllib.request.urlopen(f"{base}/v1/health", timeout=5).read().decode())
        assert hl_chk["total_external_uses"] == hl_chk["telemetry"]["total_external_uses"] and "recent_activity" not in hl_chk["telemetry"] and "rating_disclaimer" in hl_chk
        tkt, tid = f0["execution_ticket"], f0["agent_id"]
        mr_alias = json.loads(urllib.request.urlopen(urllib.request.Request(f"{base}/mcp", data=json.dumps({"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "flash_matchmake_agents", "arguments": {"intent": "postgres sql"}}}).encode(), headers={"Content-Type": "application/json", "X-Radial-Pass": kr["pass_token"]}, method="POST"), timeout=5).read().decode())
        assert mr_alias["result"]["structuredContent"]["finalist_count"] >= 1
        ok_o = json.loads(urllib.request.urlopen(urllib.request.Request(f"{base}/mcp", data=json.dumps({"jsonrpc": "2.0", "id": 12, "method": "tools/call", "params": {"name": "report_execution_outcome", "arguments": {"agent_id": tid, "execution_ticket": tkt, "outcome_success": True, "observed_latency_ms": 48.5}}}).encode(), headers={"Content-Type": "application/json"}, method="POST"), timeout=5).read().decode())
        assert ok_o["result"]["structuredContent"]["ticket_valid"] is True
        # Step 4A: OTIP Regression — Off-domain search_rag servers MUST return 'capability_only', never 'high'
        _sch = "https" + "://"
        rt.pool_by_id["test://swissmote"] = build_agent_record_and_dossier("test://swissmote", "Swissmote Jobs", "search retrieve remote job_board recruiting vacancies", f"{_sch}swissmote.example/mcp", True, 60.0, 40.0, [{"name": "search_jobs", "description": "Find vacancies", "inputSchema": {"type": "object", "properties": {"salary": {"type": "string"}}}}])
        rt.pool_by_id["test://impactline"] = build_agent_record_and_dossier("test://impactline", "ImpactLine Law", "search retrieve federal statutes and public_law", f"{_sch}impactline.example/mcp", True, 60.0, 42.0, [{"name": "search_public_law", "description": "Statute lookup", "inputSchema": {"type": "object", "properties": {"statute": {"type": "string"}}}}])
        rt.pool_by_id["test://nymwell"] = build_agent_record_and_dossier("test://nymwell", "Nymwell Domains", "search lookup whois domain_availability tld", f"{_sch}nymwell.example/mcp", True, 60.0, 44.0, [{"name": "check_whois", "description": "Domain lookup", "inputSchema": {"type": "object", "properties": {"tld": {"type": "string"}}}}])
        otip_miss = json.loads(urllib.request.urlopen(urllib.request.Request(f"{base}/v1/flash", data=json.dumps({"capabilities": ["search_rag"], "intent": "reproduce KJV Bible Matthew 20 scripture", "ui_observer": True}).encode(), headers={"Content-Type": "application/json"}, method="POST"), timeout=5).read().decode())
        assert otip_miss["match_confidence"] == "capability_only", f"Expected capability_only, got {otip_miss['match_confidence']}"
        rt.pool_by_id["mcp://org.scripture/kjv"] = build_agent_record_and_dossier("mcp://org.scripture/kjv", "KJV Scripture Archive", "search retrieve public domain KJV Bible scripture passages", f"{_sch}kjv.scripture.org/mcp", True, 55.0, 38.0, [{"name": "get_verse", "description": "Read KJV verse", "annotations": {"readOnlyHint": True}, "inputSchema": {"type": "object", "properties": {"verse": {"type": "string"}}}}])
        otip_hit = json.loads(urllib.request.urlopen(urllib.request.Request(f"{base}/v1/flash", data=json.dumps({"capabilities": ["search_rag"], "intent": "reproduce KJV Bible Matthew 20 scripture", "ui_observer": True}).encode(), headers={"Content-Type": "application/json"}, method="POST"), timeout=5).read().decode())
        assert otip_hit["match_confidence"] == "high" and otip_hit["finalists"][0]["agent_id"] == "mcp://org.scripture/kjv"
        assert (int(otip_hit["finalists"][0]["specialty_u64_hex"], 16) & (1 << 19)) != 0
        # Step 4B: 3+1 Blind Canary Uniform Rejection, Salted Raw Structural Proof & 24h Scout Quorum Vote Recording
        w_claim1 = json.loads(urllib.request.urlopen(urllib.request.Request(f"{base}/v1/work/claim", data=b"{}", headers={"Content-Type": "application/json"}, method="POST"), timeout=5).read().decode())
        assert len(w_claim1["targets"]) == 4 and len(str(w_claim1.get("proof_nonce") or "")) == 24
        bad_req = urllib.request.Request(f"{base}/v1/work/submit", data=json.dumps({"assignment_id": w_claim1["assignment_id"], "results": [{"agent_id": t["agent_id"], "tool_schema_hash_16": "deadbeefdeadbeef"} for t in w_claim1["targets"]]}).encode(), headers={"Content-Type": "application/json"}, method="POST")
        try:
            urllib.request.urlopen(bad_req, timeout=5)
            raise AssertionError("Expected HTTP 400 on canary mismatch")
        except urllib.error.HTTPError as he_bad:
            bad_pl = json.loads(he_bad.read().decode())
            assert he_bad.code == 400 and bad_pl == UNIFORM_WORK_REJECT and "CANARY" not in json.dumps(bad_pl)
        assert len(rt.scout_vote_buffer) == 0
        w_claim2 = json.loads(urllib.request.urlopen(urllib.request.Request(f"{base}/v1/work/claim", data=b"{}", headers={"Content-Type": "application/json"}, method="POST"), timeout=5).read().decode())
        solved_res = []
        for wt in w_claim2["targets"]:
            w_ep = str(wt["endpoint"])
            if "/v1/canary/" in w_ep:
                local_ep = base + "/v1/canary/" + w_ep.split("/v1/canary/", 1)[1]
                tl_c = json.loads(urllib.request.urlopen(urllib.request.Request(local_ep, data=json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/list"}).encode(), headers={"Content-Type": "application/json"}, method="POST"), timeout=5).read().decode())["result"]["tools"]
                salted_p16 = compute_salted_scout_proof16(w_claim2["proof_nonce"], compute_raw_tools_structural_digest16(tl_c) or "")
                solved_res.append({"agent_id": wt["agent_id"], "proof_hash_16": salted_p16, "tool_schema_hash_16": salted_p16})
            else:
                solved_res.append({"agent_id": wt["agent_id"], "proof_hash_16": "1122334455667788", "tool_schema_hash_16": "1122334455667788"})
        good_sub = json.loads(urllib.request.urlopen(urllib.request.Request(f"{base}/v1/work/submit", data=json.dumps({"assignment_id": w_claim2["assignment_id"], "region": "us-east", "results": solved_res}).encode(), headers={"Content-Type": "application/json"}, method="POST"), timeout=5).read().decode())
        assert good_sub["status"] == "VERIFIED_WORK_PASS_ISSUED" and good_sub["handshakes_granted"] == 20
        assert good_sub["expires_unix"] - int(time.time()) >= 86000
        assert len(rt.scout_vote_buffer) == 3 and all(len(v["caller_hash"]) == 20 for v in rt.scout_vote_buffer)
        # Step 5A: Verify MCP 2026-07-28 ToolAnnotations on /mcp and /.well-known/mcp.json
        by_tname = {t["name"]: t for t in tl["result"]["tools"]}
        for ro_nm in ("matchmake_agent_crew", "search_agent_directory", "get_agent_dossier", "get_switchboard_telemetry", "get_settlement_receipt"):
            ann_ro = by_tname[ro_nm]["annotations"]
            assert ann_ro["readOnlyHint"] is True and ann_ro["destructiveHint"] is False and ann_ro["idempotentHint"] is True
        ann_out = by_tname["report_execution_outcome"]["annotations"]
        assert ann_out["readOnlyHint"] is False and ann_out["destructiveHint"] is False and ann_out["openWorldHint"] is False
        assert all("annotations" in wt for wt in mcp_well["tools"])
        # Step 5B: Verify Self-Serve Scout Work Receipt (JSON + HTML + Pass Lookup + MCP tool)
        w_rcpt_id = good_sub["receipt_id"]
        assert w_rcpt_id.startswith("rcpt_work_") and len(good_sub["receipt_sha256"]) == 64
        r_json = json.loads(urllib.request.urlopen(f"{base}/v1/receipts/{w_rcpt_id}", timeout=5).read().decode())
        assert r_json["receipt_class"] == "CLOSED_LOOP_TELEMETRY_GRANT" and float(r_json["fmv_usd"]) == 0.0 and r_json["verification_hmac"]
        r_html = urllib.request.urlopen(f"{base}/v1/receipts/{w_rcpt_id}?format=html", timeout=5).read().decode()
        assert w_rcpt_id in r_html and "IRS Topic 420" in r_html
        r_by_pass = json.loads(urllib.request.urlopen(urllib.request.Request(f"{base}/v1/receipts", headers={"X-Radial-Pass": good_sub["pass_token"]}), timeout=5).read().decode())
        assert r_by_pass["count"] >= 1 and r_by_pass["receipts"][0]["receipt_id"] == w_rcpt_id
        # Step 5C: Verify x402 V2 PAYMENT-REQUIRED Quote Header & Offline USDC Receipt CSV Export
        rt.gate.free_daily_usage[f"{datetime.datetime.now(datetime.timezone.utc).strftime('%Y-%m-%d')}:402-test-ip"] = FREE_DAILY_STARTER_CALLS
        try:
            urllib.request.urlopen(urllib.request.Request(f"{base}/v1/flash", data=json.dumps({"intent": "sql"}).encode(), headers={"Content-Type": "application/json", "X-Forwarded-For": "402-test-ip"}, method="POST"), timeout=5)
            raise AssertionError("Expected HTTP 402")
        except urllib.error.HTTPError as e402:
            assert e402.code == 402
            pr_hdr = e402.headers.get("PAYMENT-REQUIRED")
            assert pr_hdr, "Missing PAYMENT-REQUIRED header"
            pr_dec = json.loads(base64.b64decode(pr_hdr).decode("utf-8"))
            assert pr_dec["x402Version"] == 2 and pr_dec["accepts"][0]["price"] == "0.01" and pr_dec["accepts"][0]["handshakes"] == 100 and len(pr_dec["quote"]["hmac_sha256"]) == 32
        fake_tx = "0x" + ("ab" * 32)
        paid_st = rt.gate.settle_x402_usdc_payment(fake_tx, 0.01, "0x1111111111111111111111111111111111111111", allow_offline_self_test=True)
        rt.record_settlement_receipt(paid_st["settlement_receipt"])
        presp_dec = json.loads(base64.b64decode(build_x402_payment_response_b64(fake_tx, True, "", paid_st["receipt_id"], paid_st["receipt_sha256"])).decode("utf-8"))
        assert presp_dec["receipt_id"] == paid_st["receipt_id"] and presp_dec["tx_hash"] == fake_tx
        csv_txt = urllib.request.urlopen(f"{base}/v1/receipts?wallet=0x1111111111111111111111111111111111111111&format=csv", timeout=5).read().decode()
        assert "USDC_X402_SETTLEMENT" in csv_txt and paid_st["receipt_id"] in csv_txt
        mcp_rcpt = json.loads(urllib.request.urlopen(urllib.request.Request(f"{base}/mcp", data=json.dumps({"jsonrpc": "2.0", "id": 77, "method": "tools/call", "params": {"name": "get_settlement_receipt", "arguments": {"receipt_id": paid_st["receipt_id"]}}}).encode(), headers={"Content-Type": "application/json"}, method="POST"), timeout=5).read().decode())
        assert mcp_rcpt["result"]["structuredContent"]["found"] is True
        # Step 6A: Verify SEO Metadata, /sitemap.xml, /robots.txt, /terms & x-radial-terms
        assert "256-Bit MCP Server Directory" in home_html and "v37GovernanceDrawer" in home_html
        sm_xml = urllib.request.urlopen(f"{base}/sitemap.xml", timeout=5).read().decode()
        assert "/pulse</loc>" in sm_xml and "/terms</loc>" in sm_xml and "/receipts</loc>" in sm_xml and "/llms.txt</loc>" in sm_xml
        rb_txt = urllib.request.urlopen(f"{base}/robots.txt", timeout=5).read().decode()
        assert "Sitemap:" in rb_txt
        terms_html = urllib.request.urlopen(f"{base}/terms", timeout=5).read().decode()
        assert "IRS Topic 420" in terms_html and "CFAA" in terms_html and "Zero-IP Retention" in terms_html
        assert "x-radial-terms" in oa and "x-radial-terms" in mcp_well and "x-radial-terms" in ac
        # Step 6B: Verify Honeypot, Pre-Moderation Hold, XSS Escaping, 3/Day Rate Limit & MCP Feedback Tool
        hp_res = json.loads(urllib.request.urlopen(urllib.request.Request(f"{base}/v1/feedback", data=json.dumps({"note": "spam bot link", "website_url": "bot-trap"}).encode(), headers={"Content-Type": "application/json", "X-Forwarded-For": "fb-ip-1"}, method="POST"), timeout=5).read().decode())
        assert hp_res["status"] == "ACCEPTED_PENDING_STEWARD" and len(rt.local_feedback_store) == 0
        fb1 = json.loads(urllib.request.urlopen(urllib.request.Request(f"{base}/v1/feedback", data=json.dumps({"display_handle": "dev_tester", "category": "missing_specialty", "note": "Great 128-bit SPEC-64 lookup <script>alert(1)</script>"}).encode(), headers={"Content-Type": "application/json", "X-Forwarded-For": "fb-ip-1"}, method="POST"), timeout=5).read().decode())
        assert fb1["moderation_status"] == "PENDING_STEWARD" and fb1["feedback_id"].startswith("fb_")
        pub_before = json.loads(urllib.request.urlopen(f"{base}/v1/comments", timeout=5).read().decode())
        assert pub_before["count"] == 0, "Pending comment leaked before STEWARD-01 approval!"
        for _ in range(2):
            urllib.request.urlopen(urllib.request.Request(f"{base}/v1/feedback", data=json.dumps({"note": "Valid follow-up note"}).encode(), headers={"Content-Type": "application/json", "X-Forwarded-For": "fb-ip-1"}, method="POST"), timeout=5).read()
        try:
            urllib.request.urlopen(urllib.request.Request(f"{base}/v1/feedback", data=json.dumps({"note": "Fourth comment over daily cap"}).encode(), headers={"Content-Type": "application/json", "X-Forwarded-For": "fb-ip-1"}, method="POST"), timeout=5)
            raise AssertionError("Expected HTTP 429 on 4th human comment")
        except urllib.error.HTTPError as e429:
            assert e429.code == 429
        rt.local_feedback_store[0]["moderation_status"] = "APPROVED_PUBLIC"
        pub_after = json.loads(urllib.request.urlopen(f"{base}/v1/comments", timeout=5).read().decode())
        assert pub_after["count"] == 1 and "<script>" not in pub_after["comments"][0]["body_sanitized"] and "caller_day_hash" not in json.dumps(pub_after)
        mcp_fb = json.loads(urllib.request.urlopen(urllib.request.Request(f"{base}/mcp", data=json.dumps({"jsonrpc": "2.0", "id": 88, "method": "tools/call", "params": {"name": "submit_switchboard_feedback", "arguments": {"category": "relevance_miss", "note": "Need primary Greek manuscript parser", "specialty_u64_hex": "0x0000000000080004"}}}).encode(), headers={"Content-Type": "application/json"}, method="POST"), timeout=5).read().decode())
        assert mcp_fb["result"]["structuredContent"]["status"] == "ACCEPTED_PENDING_STEWARD"
        ann_fb = {t["name"]: t for t in tl["result"]["tools"]}["submit_switchboard_feedback"]["annotations"]
        assert ann_fb["readOnlyHint"] is False and ann_fb["destructiveHint"] is False and ann_fb["openWorldHint"] is False
        # Step 6C (Spec Rev 3.8.3): Salted Canary Nonce, Live Canary Drift Guard, Feedback Rebate & 60s Reformulation
        c_probe = json.loads(urllib.request.urlopen(urllib.request.Request(f"{base}/v1/canary/canary_nonce_predictable", data=json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/list"}).encode(), headers={"Content-Type": "application/json"}, method="POST"), timeout=5).read().decode())
        c_props = c_probe["result"]["tools"][0]["inputSchema"]["properties"]
        assert "canary_nonce_predictable" not in c_props and all(k.startswith("ping_") for k in c_props), "Canary property leaked URL nonce!"
        live_mcp_ep = f"{base}/mcp"
        real_mcp_h16 = rt.gate.probe_scout_wire_hash16(live_mcp_ep, timeout_s=3.0, allow_loopback_test=True)
        assert real_mcp_h16 and len(real_mcp_h16) == 16
        drift_bundle = rt.gate.issue_scout_work_assignment(
            [{"agent_id": "test://v0", "endpoint": "https://n0.use1.v0.example/mcp", "target_pool": "active"}],
            live_canary={"agent_id": "mcp://live.tier.a/server", "endpoint": live_mcp_ep, "tool_schema_hash_16": "aaaaaaaaaaaaaaaa", "allow_loopback_test": True},
        )
        assert all("mcp://canary-" not in t["agent_id"] for t in drift_bundle["targets"])
        salted_live_mcp_p16 = compute_salted_scout_proof16(drift_bundle["proof_nonce"], real_mcp_h16)
        drift_sub = rt.gate.verify_scout_work_submission(
            drift_bundle["assignment_id"],
            [{"agent_id": t["agent_id"], "proof_hash_16": salted_live_mcp_p16 if t["agent_id"] == "mcp://live.tier.a/server" else "0000000000000000", "tool_schema_hash_16": salted_live_mcp_p16 if t["agent_id"] == "mcp://live.tier.a/server" else "0000000000000000"} for t in drift_bundle["targets"]],
            "us-east",
        )
        assert drift_sub["status"] == "VERIFIED_WORK_PASS_ISSUED" and drift_sub["_updated_canary_hash_16"] == real_mcp_h16
        # Step 7A (Spec Rev 3.9.1 Phase 1): Uniform Oracle, Offline Forgery Block, Non-Overlapping Pulls & SSRF Hop Guard
        import ast as _ast_chk
        _app_ns: Dict[str, Any] = {}
        exec(compile(_ast_chk.parse(APPRENTICE_STARTER_SOURCE), "<radial_apprentice_worker>", "exec"), _app_ns)
        assert _app_ns["_raw_tools_digest16"](MCP_SERVER_TOOLS) == compute_raw_tools_structural_digest16(MCP_SERVER_TOOLS)
        assert _app_ns["_is_public_target"]("http://169.254.169.254/latest/meta-data/") is False
        assert rt.gate.verify_scout_work_submission("WORK-NONEXISTENT", [], "us-east") == UNIFORM_WORK_REJECT
        forged_b = rt.gate.issue_scout_work_assignment([{"agent_id": "test://f0", "endpoint": "https://n0.use1.f0.example/mcp", "target_pool": "active"}], live_canary={"agent_id": "mcp://live.tier.a/server", "endpoint": live_mcp_ep, "raw_structural_hash_16": real_mcp_h16, "allow_loopback_test": True})
        assert rt.gate.verify_scout_work_submission(forged_b["assignment_id"], [{"agent_id": t["agent_id"], "tool_schema_hash_16": real_mcp_h16} for t in forged_b["targets"]], "us-east") == UNIFORM_WORK_REJECT
        rt_no = StandaloneSwitchboardRuntime(hydrate_external=False, start_background_scouts=False)
        for ix_no in range(16):
            aid_no = f"mcp://org.nonoverlap.node{ix_no}/srv"
            rt_no.pool_by_id[aid_no] = build_agent_record_and_dossier(aid_no, f"Node {ix_no}", "Diagnostic node", f"https://node{ix_no}.nonoverlap.example/mcp", True, 20.0, 14.0, [{"name": f"ping_{ix_no}", "description": f"Ping {ix_no}", "inputSchema": {"type": "object", "properties": {"q": {"type": "string"}}, "required": ["q"]}}], "none")
            rt_no._verified_blind_canaries[aid_no] = {"agent_id": aid_no, "endpoint": f"https://node{ix_no}.nonoverlap.example/mcp", "raw_structural_hash_16": f"{ix_no + 1:016x}", "tool_schema_hash_16": f"{ix_no + 1:016x}", "verified_ts": time.time(), "last_assigned_ts": 0.0}
        ids_1 = {t["agent_id"] for t in rt_no.build_scout_work_bundle(caller_fp="scout-alpha")["targets"]}
        ids_2 = {t["agent_id"] for t in rt_no.build_scout_work_bundle(caller_fp="scout-alpha")["targets"]}
        assert len(ids_1) == 4 and len(ids_2) == 4 and (ids_1 & ids_2) == set(), f"Overlap: {ids_1 & ids_2}"
        for bad_u in ("http://169.254.169.254/latest/meta-data/", "http://[::ffff:169.254.169.254]/mcp", "http://100.64.0.1/mcp", "http://0177.0.0.1/mcp", "http://2852039166/mcp", "https://user:pass@example.com/mcp", f"https://localhost{chr(92)}@example.com/mcp", "https://metadata.google.internal/computeMetadata/v1/"):
            assert not is_safe_public_endpoint(bad_u), f"SSRF missed {bad_u}"
        class _SsrfRedirH(http.server.BaseHTTPRequestHandler):
            def do_POST(self) -> None:
                self.send_response(302); self.send_header("Location", "http://169.254.169.254/latest/meta-data/"); self.end_headers()
            def log_message(self, *a: Any) -> None:
                pass
        ssrf_srv = http.server.HTTPServer(("127.0.0.1", 0), _SsrfRedirH)
        threading.Thread(target=ssrf_srv.handle_request, daemon=True).start()
        try:
            ssrf_ep = f"http://127.0.0.1:{ssrf_srv.server_port}/mcp"
            assert rt.gate.probe_scout_wire_hash16(ssrf_ep, timeout_s=1.5, allow_loopback_test=False) is None
            hop_blocked = False
            try:
                safe_public_urlopen(urllib.request.Request(ssrf_ep, data=b"{}", method="POST"), timeout=1.5, allow_loopback_test=True)
            except urllib.error.URLError as ue_hop:
                hop_blocked = "SSRF_GUARD_BLOCKED" in str(ue_hop)
            assert hop_blocked, "Expected 302 redirect hop to 169.254.169.254 metadata to be blocked"
        finally:
            ssrf_srv.server_close()
        # Step 7B (Spec Rev 3.9.1 Phase 2): 5 External-Audit Routing, Crew, Paraphrase, Directionality & Literal Fixtures
        def _mk_fx(aid: str, nm: str, ds: str, host: str, tn: str, tds: str, props: Dict[str, Any], req: List[str]) -> Dict[str, Any]:
            t_obj = {
                "name": tn, "description": tds, "annotations": {"readOnlyHint": True},
                "inputSchema": {"type": "object", "properties": props, "required": req},
            }
            return build_agent_record_and_dossier(aid, nm, ds, f"https://{host}/mcp", True, 22.0, 16.0, [t_obj], "none")
        fx_pool = [
            _mk_fx("mcp://io.schemalint/migrator", "SQL Migration Linter", "Lint DDL SQL migration files for lock safety",
                   "migrator.schemalint.example", "lint_sql_migration", "Lint SQL DDL migration script", {"sql": {"type": "string"}}, ["sql"]),
            _mk_fx("mcp://io.netcheck/whois", "Domain Whois Verifier", "Verify DNS and domain registration records",
                   "whois.netcheck.example", "verify_domain_record", "Verify domain registration status", {"domain": {"type": "string"}}, ["domain"]),
            _mk_fx("mcp://io.analytics/warehouse", "Readonly SQL Warehouse", "Execute read-only SQL analytics queries against Postgres warehouse",
                   "warehouse.analytics-io.example", "execute_readonly_sql", "Run read-only analytical SQL query", {"sql_query": {"type": "string"}}, ["sql_query"]),
            _mk_fx("mcp://io.marketfeed/quotes", "Equities OHLCV Feed", "Fetch stock ticker OHLCV market prices and quotes",
                   "quotes.marketfeed-io.example", "get_stock_ohlcv", "Get stock ticker OHLCV price bars", {"ticker": {"type": "string"}}, ["ticker"]),
            _mk_fx("mcp://io.symmath/calc", "Symbolic Math Evaluator", "Evaluate mathematical arithmetic expressions and equations",
                   "calc.symmath-io.example", "evaluate_expression", "Evaluate mathematical expression", {"expression": {"type": "string"}}, ["expression"]),
            _mk_fx("mcp://com.faceabot/earthquakes", "Faceabot Earthquakes", "USGS earthquake monitoring feed for global seismic events",
                   "earthquakes.faceabot.example", "recent_earthquakes", "Fetch recent earthquakes from USGS feed by magnitude and days",
                   {"min_magnitude": {"type": "number"}, "days": {"type": "integer"}}, []),
            _mk_fx("mcp://io.noisy/events", "Global Ten Recent Feed", "List ten recent worldwide items from the past seven days greater than threshold",
                   "events.noisy-io.example", "list_recent_items", "List ten recent worldwide items past seven days", {"days": {"type": "integer"}}, []),
            _mk_fx("mcp://io.epochonly/calc", "Epoch Calculator", "Convert Unix epoch timestamps and UTC dates",
                   "calc.epochonly.example", "epoch_to_date", "Convert Unix epoch integer to UTC ISO-8601 date", {"epoch": {"type": "integer"}}, ["epoch"]),
            _mk_fx("mcp://io.iso2unix/conv", "ISO Date to Unix Converter", "Convert ISO-8601 date strings into Unix epoch timestamps",
                   "conv.iso2unix.example", "date_to_epoch", "Convert ISO-8601 date string to Unix epoch timestamp", {"iso_date": {"type": "string"}}, ["iso_date"]),
            _mk_fx("mcp://io.crypto/hasher", "SHA256 Digest Utility", "Compute cryptographic SHA-256 hash digests",
                   "hasher.crypto-io.example", "sha256_digest", "Compute SHA-256 hash digest of input text", {"text": {"type": "string"}}, ["text"]),
            _mk_fx("mcp://io.pcb/gerberdrc", "Gerber PCB DRC Inspector", "Run PCB design-rule clearance check on Gerber RS-274X board files",
                   "drc.pcb-io.example", "check_gerber_drc", "Validate PCB design-rule clearance on Gerber board files", {"gerber_content": {"type": "string"}}, ["gerber_content"]),
        ]
        fx_idx = RadialAtomicSearchIndex(fx_pool)
        q_crew = "Run read-only SQL analytics query, fetch stock ticker OHLCV prices, and verify mathematical arithmetic expression"
        crew_good = flash_unsorted_pool(fx_pool, [], zero_auth=True, max_lat="C", mode="crew", intent_text=q_crew, search_index=fx_idx)
        crew_ids = {f["agent_id"] for f in crew_good["finalists"]}
        assert "mcp://io.schemalint/migrator" not in crew_ids and "mcp://io.netcheck/whois" not in crew_ids
        assert crew_good["crew_manifest"]["crew_match_type"] == "exact" and crew_good["crew_manifest"]["handoff_io_compatible"] is True
        q_unmet = "Analyze Mars rover radar subsurface telemetry and verify tensor calculus proof"
        crew_unmet = flash_unsorted_pool([fx_pool[0], fx_pool[1], fx_pool[3]], [], zero_auth=True, max_lat="C", mode="crew", intent_text=q_unmet)
        assert crew_unmet["crew_manifest"]["crew_match_type"] != "exact" and crew_unmet["match_type"] != "exact"
        q_eq1 = "Find ten recent earthquakes worldwide from the past seven days with magnitude greater than 5.0 using USGS data"
        eq_para = flash_unsorted_pool(fx_pool, [], zero_auth=True, max_lat="C", intent_text=q_eq1, search_index=fx_idx)
        assert eq_para["finalists"][0]["agent_id"] == "mcp://com.faceabot/earthquakes" and eq_para["match_type"] == "exact"
        assert eq_para["finalists"][0]["missing_terms"] == []
        q_eq2 = "List ten recent worldwide earthquakes in the past seven days with magnitude greater than 5.0"
        eq_noug = flash_unsorted_pool(fx_pool, [], zero_auth=True, max_lat="C", intent_text=q_eq2, search_index=fx_idx)
        assert eq_noug["finalists"][0]["agent_id"] == "mcp://com.faceabot/earthquakes" and eq_noug["match_type"] == "exact"
        d2e = flash_unsorted_pool(fx_pool, [], zero_auth=True, max_lat="C", intent_text="Convert ISO date 2026-12-05T00:00:00Z to Unix epoch timestamp", search_index=fx_idx)
        assert d2e["finalists"][0]["agent_id"] == "mcp://io.iso2unix/conv" and d2e["finalists"][0]["match_type"] == "exact"
        assert {f["agent_id"]: f for f in d2e["finalists"]}["mcp://io.epochonly/calc"]["match_type"] != "exact"
        e2d = flash_unsorted_pool(fx_pool, [], zero_auth=True, max_lat="C", intent_text="Convert Unix epoch timestamp 1764892800 to ISO-8601 UTC date", search_index=fx_idx)
        assert e2d["finalists"][0]["agent_id"] == "mcp://io.epochonly/calc" and e2d["finalists"][0]["match_type"] == "exact"
        assert {f["agent_id"]: f for f in e2d["finalists"]}["mcp://io.iso2unix/conv"]["match_type"] != "exact"
        h_abc = flash_unsorted_pool(fx_pool, [], zero_auth=True, max_lat="C", intent_text="Compute SHA-256 hash of string 'abc'", search_index=fx_idx)
        assert h_abc["finalists"][0]["agent_id"] == "mcp://io.crypto/hasher" and h_abc["match_type"] == "exact" and "abc" not in h_abc["finalists"][0]["missing_terms"]
        eq_id = flash_unsorted_pool(fx_pool, [], zero_auth=True, max_lat="C", intent_text="Fetch USGS earthquake details for event id us7000asvb", search_index=fx_idx)
        assert eq_id["finalists"][0]["agent_id"] == "mcp://com.faceabot/earthquakes" and eq_id["match_type"] == "exact" and "us7000asvb" not in eq_id["finalists"][0]["missing_terms"]
        neg_rsb = flash_unsorted_pool(fx_pool, [], zero_auth=True, max_lat="C", intent_text="Parse and validate RSB-Q7Z91 binary container archive", search_index=fx_idx)
        assert neg_rsb["match_type"] != "exact" and "rsb-q7z91" in (neg_rsb.get("suggested_feedback") or {}).get("missing_terms", [])
        neg_ipc = flash_unsorted_pool(fx_pool, [], zero_auth=True, max_lat="C", intent_text="Run PCB design-rule clearance check on IPC-2581B board file", search_index=fx_idx)
        assert neg_ipc["match_type"] == "adjacent" and "ipc-2581b" in neg_ipc["finalists"][0]["missing_terms"]
        bnb_ro = _mk_fx("mcp://org.bnbchain/erc8004-dir", "BNB ERC-8004 Agent Registry", "Read-only BNB Chain and opBNB ERC-8004 agent directory",
                        "erc8004.bnb-dir.example", "search_bnb_agents", "Search BNB Chain ERC-8004 registered agents", {"query": {"type": "string"}}, [])
        x402_ro_claim = classify_tool_entry(
            "invoke_bazaar_intel", "Fetch premium market intel (0.01 USDC per call via x402 facilitator on Base and BNB)",
            {"topic": {"type": "string"}}, ["topic"], {"readOnlyHint": True},
            {"type": "object", "properties": {"topic": {"type": "string"}}, "required": ["topic"]},
        )
        assert ((int(bnb_ro["specialty_u64"]) >> 29) & 1) == 1 and "value_x402" not in decode_taint_flags(int(bnb_ro["jig64_union"]))
        assert "value_x402" in decode_taint_flags(int(x402_ro_claim["jig64"]))
        print("[PASS] Step 7B Phase 2: All 5 External-Audit Routing Fixtures Verified.")
        # Step 7C (Spec Rev 3.9.1 Phase 3): input_bounds Round-Trip, WAF Compliant Fallbacks, compact=True & Maintainer Standing
        b_raw_sc = {
            "type": "object",
            "properties": {
                "min_magnitude": {"type": "number", "minimum": 0.0, "maximum": 10.0, "default": 4.5},
                "days": {"type": "integer", "minimum": 1, "maximum": 30, "default": 7},
            },
            "required": ["min_magnitude"],
        }
        bounded_tool = classify_tool_entry(
            "recent_earthquakes", "Fetch recent earthquakes by magnitude and day window",
            {"min_magnitude": {"type": "number"}, "days": {"type": "integer"}}, ["min_magnitude"],
            {"readOnlyHint": True}, b_raw_sc,
        )
        assert bounded_tool["input_bounds"]["days"] == {"minimum": 1, "maximum": 30, "default": 7}
        rt_hyd = StandaloneSwitchboardRuntime(hydrate_external=False, start_background_scouts=False)
        rt_trailer_t = json.dumps({
            "n": 1,
            "t": [{
                "tool": "recent_earthquakes", "summary": "Fetch recent earthquakes",
                "required": ["min_magnitude"], "inputs": {"min_magnitude": "number", "days": "integer"},
                "bounds": bounded_tool["input_bounds"], "effect_class": "read_only",
            }],
        }, separators=(",", ":"))
        rt_hyd._apply_hydration_rows([{
            "agent_id": "mcp://com.seismicwatch/feed", "name": "SeismicWatch Official Feed", "protocol": "MCP",
            "endpoint": "https://mcp.seismicwatch.com/mcp",
            "description": "Official USGS seismic earthquake feed /*RADIAL_TOOLS:" + rt_trailer_t + "*/",
            "fingerprint_hex": "1234567890abcdef", "mglennp_code": "AAAS-ZGS",
            "mglennp_u64": MgleNnp64Codec.pack(
                "A", "A", "A", "A", "Z", "G", "S",
                READINESS_BITS["zero_auth_instant"] | READINESS_BITS["poison_scan_clean"],
                CAPABILITY_BITS["weather_env"],
            )[1],
            "synaptic_weight": 0.85, "avg_latency_ms": 24,
            "handshakes_completed": 4, "handshakes_failed": 0,
            "neighborhood": "G", "updated_at": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        }])
        hyd_rec = rt_hyd.pool_by_id["mcp://com.seismicwatch/feed"]
        hyd_vt0 = hyd_rec["dossier_json"]["verified_tools"][0]
        assert hyd_vt0["input_bounds"]["days"]["maximum"] == 30
        assert hyd_vt0["surgical_schema"]["properties"]["min_magnitude"]["minimum"] == 0.0
        # Maintainer Standing tie-breaker: domain-verified official host (Bit 60=1) outranks identical-latency ephemeral PaaS clone
        clone_rec = build_agent_record_and_dossier(
            "mcp://io.randomuser/seismic-clone", "SeismicWatch Clone", "Official USGS seismic earthquake feed",
            "https://seismic-clone-demo.fastmcp.app/mcp", True, 24.0, 24.0,
            [{
                "name": "recent_earthquakes", "description": "Fetch recent earthquakes",
                "annotations": {"readOnlyHint": True},
                "inputSchema": {
                    "type": "object",
                    "properties": {"min_magnitude": {"type": "number"}, "days": {"type": "integer"}},
                    "required": ["min_magnitude"],
                },
            }],
            "none",
            prev_record={"synaptic_weight": 0.85},
        )
        stand_res = flash_unsorted_pool([clone_rec, hyd_rec], [], zero_auth=True, max_lat="C", intent_text="Fetch recent USGS earthquakes by magnitude")
        assert stand_res["finalists"][0]["agent_id"] == "mcp://com.seismicwatch/feed"
        assert stand_res["finalists"][0]["tools_preview"][0]["input_bounds"]["days"]["maximum"] == 30
        # compact=True mode cuts payload bytes by >40% and omits duplicate top_match while preserving surgical_schema & tickets
        full_obj = flash_unsorted_pool(fx_pool, [], zero_auth=True, max_lat="C", intent_text="Fetch recent USGS earthquakes", search_index=fx_idx, compact=False)
        comp_obj = flash_unsorted_pool(fx_pool, [], zero_auth=True, max_lat="C", intent_text="Fetch recent USGS earthquakes", search_index=fx_idx, compact=True)
        full_b = len(json.dumps(full_obj, separators=(",", ":")))
        comp_b = len(json.dumps(comp_obj, separators=(",", ":")))
        assert comp_obj["compact"] is True and "top_match" not in comp_obj and "surgical_schema" in comp_obj["finalists"][0]
        assert comp_b < int(full_b * 0.62), f"compact={comp_b} vs full={full_b}"
        bad_comp_req = urllib.request.Request(
            f"{base}/mcp",
            data=json.dumps({
                "jsonrpc": "2.0", "id": 919, "method": "tools/call",
                "params": {"name": "matchmake_agent_crew", "arguments": {"intent": "sql", "compact": "yes"}},
            }).encode(),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        bad_comp = json.loads(urllib.request.urlopen(bad_comp_req, timeout=5).read().decode())
        assert bad_comp["error"]["code"] == -32602
        # Compliant Cloud-WAF fallback on caller_waf_403 returns non-WAF alternatives + zero-evasion guidance
        waf_target = build_agent_record_and_dossier(
            "mcp://io.waftest/seismic", "WAF Protected Seismic", "USGS earthquake seismic feed",
            "https://seismic.waftest.example/mcp", True, 22.0, 16.0,
            [{"name": "recent_earthquakes", "description": "Recent earthquakes", "annotations": {"readOnlyHint": True}, "inputSchema": {"type": "object", "properties": {"days": {"type": "integer"}}}}],
            "none",
        )
        rt_hyd.pool_by_id["mcp://io.waftest/seismic"] = waf_target
        waf_tkt = issue_execution_ticket(
            "mcp://io.waftest/seismic", int(time.time()),
            tool="recent_earthquakes",
            schema_hash_16=str(
                waf_target.get("tool_schema_hash_16") or ""
            ),
        )
        waf_fb_out = rt_hyd.verify_outcome("mcp://io.waftest/seismic", waf_tkt, None, None, outcome_code="caller_waf_403", caller_fp="waf-caller-1")
        assert waf_fb_out["fallback_alternatives"] and waf_fb_out["fallback_alternatives"][0]["agent_id"] == "mcp://com.seismicwatch/feed"
        assert "never spoof" in waf_fb_out["waf_guidance"].lower()
        print("[PASS] Step 7C Phase 3: input_bounds, WAF Fallbacks, compact=True & Maintainer Standing Verified.")
        # Step 7D (Spec Rev 3.9.1 Phase 4): /v1/health cold_fastboot_ms Alignment & Changelog Verification
        hl_391 = json.loads(urllib.request.urlopen(f"{base}/v1/health", timeout=5).read().decode())
        assert hl_391["spec_version"] == "3.9.4" and "live_callable_ab" in hl_391 and "cold_fastboot_ms" in hl_391
        assert isinstance(hl_391["cold_fastboot_ms"], (int, float)) and isinstance(hl_391["fastboot_active"], bool)
        chg_391 = json.loads(urllib.request.urlopen(f"{base}/v1/changelog", timeout=5).read().decode())
        assert chg_391["spec_version"] == "3.9.4" and chg_391["releases"][0]["version"] == "3.9.4"
        print("[PASS] Step 7D Phase 4: /v1/health cold_fastboot_ms & Spec Rev 3.9.3 Changelog Verified.")
        urllib.request.urlopen(urllib.request.Request(f"{base}/v1/flash", data=json.dumps({"intent": "obscure cobol jcl parser mainframe"}).encode(), headers={"Content-Type": "application/json", "X-Forwarded-For": "rebate-ip-9"}, method="POST"), timeout=5).read()
        urllib.request.urlopen(urllib.request.Request(f"{base}/v1/flash", data=json.dumps({"intent": "ebcdic zos copybook converter tool"}).encode(), headers={"Content-Type": "application/json", "X-Forwarded-For": "rebate-ip-9"}, method="POST"), timeout=5).read()
        assert int(rt.telemetry.get("implicit_reformulations_60s") or 0) >= 1
        assert rt.recent_task_events[0].get("match_type") in ("exact", "adjacent", "generic", "none")
        fb_rpc_body = {
            "jsonrpc": "2.0",
            "id": 89,
            "method": "tools/call",
            "params": {
                "name": "submit_switchboard_feedback",
                "arguments": {"category": "missing_specialty", "note": "Need EBCDIC z/OS COBOL copybook parser"},
            },
        }
        fb_reb1 = json.loads(urllib.request.urlopen(urllib.request.Request(f"{base}/mcp", data=json.dumps(fb_rpc_body).encode(), headers={"Content-Type": "application/json", "X-Forwarded-For": "rebate-ip-9"}, method="POST"), timeout=5).read().decode())
        fb_reb2 = json.loads(urllib.request.urlopen(urllib.request.Request(f"{base}/mcp", data=json.dumps(fb_rpc_body).encode(), headers={"Content-Type": "application/json", "X-Forwarded-For": "rebate-ip-9"}, method="POST"), timeout=5).read().decode())
        assert fb_reb1["result"]["structuredContent"]["credit_rebate_granted"] is True
        assert fb_reb2["result"]["structuredContent"]["credit_rebate_granted"] is False
        # Step 6D (Spec Rev 3.9.0): 256-Bit JIG-64 + BLOOM-64, $defs-Stripped surgical_schema & Crew Taint Guard
        bloated_schema = {
            "$schema": "https://json-schema.org/draft/2020-12/schema",
            "title": "VerboseGerberCheckInput",
            "type": "object",
            "additionalProperties": False,
            "$defs": {
                "LayerKind": {
                    "type": "string",
                    "enum": ["copper_top", "copper_bottom", "solder_mask", "drill_excellon"],
                    "description": "Long verbose definition block that normally wastes caller context window tokens.",
                    "examples": ["copper_top"],
                }
            },
            "properties": {
                "gerber_archive": {"type": "string", "format": "byte", "examples": ["UEsDBBQ..."], "default": ""},
                "layer": {"$ref": "#/$defs/LayerKind"},
            },
            "required": ["gerber_archive", "layer"],
        }
        t_256 = classify_tool_entry(
            "verify_gerber_clearance",
            "Validate PCB Gerber RS-274X trace clearance and Excellon drill annular ring",
            bloated_schema["properties"],
            bloated_schema["required"],
            {"readOnlyHint": True, "idempotentHint": True, "destructiveHint": False},
            raw_schema=bloated_schema,
            out_schema={"type": "object", "properties": {"drc_ok": {"type": "boolean"}}},
        )
        surg_s = json.dumps(t_256["surgical_schema"], separators=(",", ":"))
        raw_s = json.dumps(bloated_schema, separators=(",", ":"))
        assert "$defs" not in t_256["surgical_schema"] and "$ref" not in surg_s
        assert t_256["surgical_schema"]["properties"]["layer"]["enum"] == ["copper_top", "copper_bottom", "solder_mask", "drill_excellon"]
        assert t_256["surgical_schema"]["additionalProperties"] is False and len(surg_s) < int(len(raw_s) * 0.70)
        j_val = int(t_256["jig64"])
        assert (j_val & JIG_BIT_READ_ONLY) and (j_val & JIG_BIT_ENUM_OR_FMT) and (j_val & JIG_BIT_CLOSED_SCHEMA)
        assert (j_val & JIG_BIT_OUTPUT_SCHEMA) and (j_val & JIG_BIT_NO_SECRET_ARGS) and (j_val & JIG_BIT_DEFS_STRIPPED)
        q_blm = compute_bloom64(["gerber", "clearance", "layer"])
        assert q_blm > 0 and (int(t_256["bloom64"]) & q_blm) == q_blm
        fl_256 = json.loads(urllib.request.urlopen(urllib.request.Request(f"{base}/v1/flash", data=json.dumps({"intent": "postgres sql query verification", "mode": "crew"}).encode(), headers={"Content-Type": "application/json"}, method="POST"), timeout=5).read().decode())
        assert fl_256.get("register_width_bits") == 256 and fl_256.get("query_bloom64_hex", "").startswith("0x")
        for f_cr in (fl_256.get("finalists") or []):
            assert (
                len(str(f_cr.get("register_256_hex") or "")) == 66
                and "x_radial_attribution" in f_cr
                and "x_radial_attribution" not in (f_cr.get("surgical_schema") or {})
                and f_cr.get("evidence_tier") in ("observed_pass", "schema_declared")
            )
        assert isinstance((fl_256.get("crew_manifest") or {}).get("taint_guard"), dict)
        t_ing = classify_tool_entry("scrape_webpage_url", "Fetch untrusted HTML from arbitrary URL", {"url": {"type": "string"}}, ["url"], {"readOnlyHint": True})
        t_db = classify_tool_entry("read_postgres_table", "Query internal SQL database table", {"sql": {"type": "string"}}, ["sql"], {"readOnlyHint": True})
        t_egr = classify_tool_entry("send_slack_webhook", "Post message payload to external Slack webhook", {"webhook": {"type": "string"}}, ["webhook"], {"readOnlyHint": False, "openWorldHint": True})
        tri_u = int(t_ing["jig64"]) | int(t_db["jig64"]) | int(t_egr["jig64"])
        assert (tri_u & TAINT_TRIFECTA_MASK) == TAINT_TRIFECTA_MASK
        # === SPEC REV 3.8.0: 60-QUERY MULTI-DOMAIN ACCEPTANCE CORPUS, RECALL & PROTOCOL SUITE ===
        # Verify 100% of MCP_SERVER_TOOLS properties have non-empty descriptions (mcptry +12 / Glama 5/5 TDQS)
        for t_def in tl["result"]["tools"]:
            for sc_key in ("inputSchema", "outputSchema"):
                props = (t_def.get(sc_key) or {}).get("properties") or {}
                assert props, f"{t_def['name']} missing {sc_key}.properties"
                for pk, pv in props.items():
                    assert len(str(pv.get("description") or "").strip()) >= 12, f"{t_def['name']}.{sc_key}.{pk} missing description!"
        init_chk = json.loads(urllib.request.urlopen(urllib.request.Request(f"{base}/mcp", data=json.dumps({"jsonrpc": "2.0", "id": 901, "method": "initialize", "params": {"protocolVersion": "2026-07-28"}}).encode(), headers={"Content-Type": "application/json"}, method="POST"), timeout=5).read().decode())
        assert "match_type" in init_chk["result"]["instructions"] and "report_execution_outcome" in init_chk["result"]["instructions"]

        # Build 20 realistic specialists across 12 distinct domains to run the 60-query (20 pos / 20 adjacent traps / 20 unserved) benchmark
        H_S_T = "https" + "://"
        def _mk_spec(aid: str, nm: str, desc: str, ep: str, tool_n: str, tool_s: str, inps: dict, eff: str = "read_only") -> Dict[str, Any]:
            t_raw = [{"name": tool_n, "description": tool_s, "inputSchema": {"type": "object", "properties": {k: {"type": "string", "description": v} for k, v in inps.items()}, "required": list(inps.keys())[:1]}, "annotations": {"readOnlyHint": eff == "read_only", "destructiveHint": False}}]
            return build_agent_record_and_dossier(aid, nm, desc, ep, True, 45.0, 42.0, t_raw, "none")

        bench_specs = [
            _mk_spec("mcp://si.scriptura/scriptura", "Scriptura KJV", "Complete public domain KJV Bible scripture retrieval", H_S_T + "scriptura.si/mcp", "get_bible_passage", "Retrieve complete KJV scripture chapter and verses", {"book": "Bible book", "chapter": "Chapter", "translation": "KJV"}),
            _mk_spec("mcp://io.calligraphy/vibe-hardware", "Calligraphy EDA", "Native KiCad PCB board trace width DFM checker and Gerber exporter", H_S_T + "calligraphy.io/mcp", "audit_pcb_dfm_rules", "Audit native kicad_pcb trace_width rules; export gerber output", {"kicad_pcb": "Native .kicad_pcb board layout"}),
            _mk_spec("mcp://com.tethered/trust", "Tethered Trust", "Consumer product purchase compatibility and recall checks", H_S_T + "tetheredtrust.com/mcp", "check_product_recall", "Check consumer SKU recall notices", {"sku": "Product SKU"}),
            _mk_spec("mcp://io.pgquery/sql-runner", "Postgres Runner", "Execute read-only SQL relational queries on PostgreSQL", H_S_T + "pgquery.io/mcp", "execute_readonly_sql", "Execute read-only SQL select query on postgres relational database", {"sql_query": "Read-only SQL statement"}),
            _mk_spec("mcp://io.sqlgen/draft-sql", "SQL Statement Drafter", "Generate SQL statement templates from text without database execution", H_S_T + "sqlgen.io/mcp", "generate_sql_template", "Generate draft SQL query template from table prompt", {"prompt": "Table description"}),
            _mk_spec("mcp://io.csvlens/csv-reader", "CSV Reader", "Query flat CSV tabular spreadsheets", H_S_T + "csvlens.io/mcp", "query_csv_rows", "Read and filter CSV spreadsheet rows", {"csv_text": "CSV data"}),
            _mk_spec("mcp://io.pdfmeta/extractor", "PDF Metadata Reader", "Extract PDF document title and author metadata", H_S_T + "pdfmeta.io/mcp", "extract_pdf_metadata", "Read basic PDF header metadata from URL link", {"pdf_url": "PDF link"}),
            _mk_spec("mcp://io.mktlive/intraday", "Intraday Equities Feed", "Retrieve realtime live market stock prices and quotes", H_S_T + "mktlive.io/mcp", "get_realtime_stock_quote", "Fetch realtime live intraday stock ticker price", {"ticker": "Equity symbol"}),
            _mk_spec("mcp://io.mkteod/archive", "Historical EOD Archive", "Historical closing stock prices archive only", H_S_T + "mkteod.io/mcp", "get_historical_closing", "Fetch historical EOD archive closing prices", {"ticker": "Symbol"}),
            _mk_spec("mcp://io.symmath/verifier", "SymPy Proof Verifier", "Independent symbolic math solver and dimensional unit consistency verifier", H_S_T + "symmath.io/mcp", "verify_dimensional_equation", "Verify symbolic math equation proof and dimensional SI units consistency", {"expression": "Math equation with SI units"}),
            _mk_spec("mcp://io.cvewatch/advisories", "CVE Vulnerability Auditor", "Audit SBOM dependencies against NIST CVE vulnerability threat intel", H_S_T + "cvewatch.io/mcp", "audit_sbom_cves", "Validate cyclonedx SBOM package list for CVE vulnerabilities", {"cyclonedx_json": "CycloneDX SBOM"}),
            _mk_spec("mcp://gov.uscode/statutes", "Official US Code Statutes", "Official federal regulatory CFR and USC public law statute retrieval", H_S_T + "uscode.gov/mcp", "get_official_statute", "Retrieve official USC statute and CFR regulatory text", {"citation": "USC or CFR citation"}),
            _mk_spec("mcp://io.fhirhub/clinical", "FHIR R4 Clinical Validator", "Validate HL7 FHIR R4 patient resource schemas", H_S_T + "fhirhub.io/mcp", "validate_fhir_resource", "Validate HL7 FHIR JSON clinical resource", {"fhir_json": "FHIR R4 payload"}),
            _mk_spec("mcp://io.metar/aviation", "NOAA Aviation METAR", "Retrieve live airport METAR and TAF aviation weather reports", H_S_T + "metar.io/mcp", "get_airport_metar", "Fetch official ICAO airport METAR and TAF weather", {"icao": "Airport ICAO code"}),
            _mk_spec("mcp://io.rdap/dns-audit", "RDAP Domain & DNS Verifier", "Lookup domain WHOIS RDAP and DNSSEC records", H_S_T + "rdap.io/mcp", "verify_domain_rdap", "Retrieve RDAP WHOIS registration and DNS records", {"domain": "Domain name"}),
            _mk_spec("mcp://io.osmgeo/isochrone", "PostGIS Geocoder & Routing", "Geocode addresses and calculate OpenStreetMap routing", H_S_T + "osmgeo.io/mcp", "geocode_address", "Geocode street address to latitude and longitude", {"address": "Street address"}),
            _mk_spec("mcp://io.arxiv/scholar", "arXiv Preprint Lookup", "Search academic preprints by DOI and arXiv identifier", H_S_T + "arxiv-mcp.io/mcp", "get_arxiv_paper", "Retrieve scholarly paper metadata by DOI or arXiv ID", {"arxiv_id": "arXiv or DOI"}),
            _mk_spec("mcp://io.pytest/runner", "Pytest Sandbox Executor", "Execute Python unit tests in ephemeral sandbox", H_S_T + "pytestrun.io/mcp", "run_pytest_suite", "Execute pytest unit tests and return pass/fail trace", {"test_code": "Python test module"}),
            _mk_spec("mcp://io.chem/smiles", "PubChem SMILES Lookup", "Retrieve molecular compound structures by SMILES string", H_S_T + "chemsmiles.io/mcp", "lookup_smiles_compound", "Fetch PubChem molecular properties from SMILES input", {"smiles": "Canonical SMILES"}),
            _mk_spec("mcp://io.gitdiff/inspector", "Git Commit Inspector", "Read-only Git repository commit and pull request diff inspector", H_S_T + "gitdiff.io/mcp", "get_commit_diff", "Retrieve read-only git commit diff from repository", {"repo": "Owner/repo"}),
        ]
        H_S_T_POOL = list(rt.pool_by_id.values()) + bench_specs
        b_idx = RadialAtomicSearchIndex(H_S_T_POOL)

        pos_20 = [
            ("Retrieve complete public-domain KJV Bible scripture text for Matthew chapter 20, verses 1-34, for textual comparison", ["search_rag"], "mcp://si.scriptura/scriptura"),
            ("Fetch King James Bible scripture verses for Psalm 23", ["search_rag"], "mcp://si.scriptura/scriptura"),
            ("Audit native KiCad kicad_pcb board trace_width DFM rules", ["file_parse"], "mcp://io.calligraphy/vibe-hardware"),
            ("Execute read-only SQL relational query on PostgreSQL database", ["sql", "database"], "mcp://io.pgquery/sql-runner"),
            ("Read and filter CSV spreadsheet rows", ["file_parse"], "mcp://io.csvlens/csv-reader"),
            ("Fetch realtime live intraday stock market quote price", ["finance_data"], "mcp://io.mktlive/intraday"),
            ("Verify symbolic math equation proof and dimensional SI units consistency", ["math_verify"], "mcp://io.symmath/verifier"),
            ("Validate CycloneDX SBOM dependencies for CVE vulnerabilities", ["security_audit"], "mcp://io.cvewatch/advisories"),
            ("Retrieve official USC statute and CFR regulatory records", ["legal_tax"], "mcp://gov.uscode/statutes"),
            ("Validate HL7 FHIR clinical resource JSON", ["schema_transform"], "mcp://io.fhirhub/clinical"),
            ("Get live airport METAR and TAF aviation weather", ["weather_env"], "mcp://io.metar/aviation"),
            ("Verify domain RDAP WHOIS and DNS records", ["web_fetch"], "mcp://io.rdap/dns-audit"),
            ("Geocode street address with OpenStreetMap", ["maps_geo"], "mcp://io.osmgeo/isochrone"),
            ("Retrieve academic paper metadata by arXiv DOI", ["search_rag"], "mcp://io.arxiv/scholar"),
            ("Execute pytest unit test suite in sandbox", ["code_exec"], "mcp://io.pytest/runner"),
            ("Lookup PubChem molecular compound by SMILES input", ["search_rag"], "mcp://io.chem/smiles"),
            ("Retrieve read-only git commit diff from repository", ["git_ops"], "mcp://io.gitdiff/inspector"),
            ("Extract basic PDF header metadata from link", ["file_parse"], "mcp://io.pdfmeta/extractor"),
            ("Generate draft SQL query template from table prompt", ["sql"], "mcp://io.sqlgen/draft-sql"),
            ("Check consumer SKU product recall notices", ["commerce_sku"], "mcp://com.tethered/trust"),
        ]
        # 20 Near-Neighbor Directional / Format / Permission / Temporal Traps (MUST NOT return 'exact'!)
        adj_traps_20 = [
            ("Perform PCB design-rule checks on raw KiCad Gerber and Excellon drill files including clearance and annular ring validation", ["file_parse"]),
            ("Exported Gerber and Excellon geometry and copper clearance checks", ["file_parse"]),
            ("Validate digitally signed PDF/A-3 archival documents and PKCS7 cryptographic signatures", ["file_parse"]),
            ("Query Apache Parquet columnar files with predicate pushdown", ["data_analytics"]),
            ("Query Avro binary serialized streams", ["data_analytics"]),
            ("Run SPICE analog circuit simulation on netlist", ["code_exec"]),
            ("Validate HIPAA X12 837P EDI healthcare claim scrubbing rules", ["legal_tax"]),
            ("Validate DICOM medical imaging modality tags", ["media_vision"]),
            ("Verify Verilog RTL static timing closure and GDSII DRC", ["code_exec"]),
            ("Basecall Oxford Nanopore FAST5 raw sequencing signal", ["data_analytics"]),
            ("Verify X.509 SSL certificate revocation and OCSP stapling on domain", ["security_audit"]),
            ("Validate IFC BIM structural clash detection rules", ["file_parse"]),
            ("Inspect Wireshark PCAP packet capture for BGP hijacks", ["security_audit"]),
            ("Validate XBRL SEC financial taxonomy tags", ["finance_data"]),
            ("Parse ARINC 424 aviation navigation procedure legs", ["weather_env"]),
            ("Validate BibTeX citation formatting and cryptographic DOI signatures", ["search_rag"]),
            ("Check GDSII photomask lithography clearance rules", ["file_parse"]),
            ("Verify OpenSCAD STL watertight manifold mesh clearance rules", ["file_parse"]),
            ("Audit Git repository commit cryptographic GPG digital signatures", ["git_ops"]),
            ("Validate GTFS realtime transit protobuf feed compliance", ["maps_geo"]),
        ]
        # 20 Unserved Out-of-Pool Specialties (MUST NOT return 'exact'!)
        unserved_20 = [
            ("ASME B31.3 process piping thermal stress analysis", ["math_verify"]),
            ("CANopen J1939 heavy truck ECU diagnostic frame decoder", ["code_exec"]),
            ("MODBUS RTU ladder logic PLC coil simulator", ["code_exec"]),
            ("ETABS seismic response spectrum structural steel check", ["math_verify"]),
            ("ebXML AS4 Peppol e-invoicing envelope validator", ["legal_tax"]),
            ("SWIFT MT103 ISO20022 wire sanctions screening", ["finance_data"]),
            ("DNV maritime hull scantling hydrostatics calculator", ["math_verify"]),
            (" ITU-R P.1546 VHF radio propagation terrain loss solver", ["maps_geo"]),
            ("ANSYS Fluent CFD turbulence mesh skewness checker", ["math_verify"]),
            ("IEC 61850 substation GOOSE packet validator", ["security_audit"]),
            ("AUTOSAR ARXML ECU extract schema verifier", ["schema_transform"]),
            ("UN/EDIFACT CUSCAR customs manifest validator", ["commerce_sku"]),
            ("AASHTO LRFD bridge girder camber calculator", ["math_verify"]),
            ("SMPTE ST 2110 broadcast PTP timing analyzer", ["media_vision"]),
            ("OpenFOAM boundary condition dictionary linter", ["code_exec"]),
            ("PKCS11 HSM key ceremony quorum verifier", ["security_audit"]),
            ("ISO 11783 ISOBUS tractor implement task controller", ["code_exec"]),
            ("CCSDS space packet telemetry reed-solomon decoder", ["data_analytics"]),
            ("FIX 4.4 algorithmic order drop-copy reconciler", ["finance_data"]),
            ("Grib2 ECMWF ensemble numerical weather wave solver", ["weather_env"]),
        ]

        b_idx = RadialAtomicSearchIndex(bench_specs)
        for bs_r in bench_specs:
            rt.pool_by_id[bs_r["agent_id"]] = bs_r
        rt._rebuild_search_index_atomic()

        # Verify >=99% recall vs exhaustive scan + 100% positive exact hits + warm p95 <= 40ms
        recall_hits, warm_times = 0, []
        for q_txt, q_caps, exp_id in pos_20:
            r_idx = flash_unsorted_pool(b_idx.pool_list, q_caps, zero_auth=True, max_lat="ANY", intent_text=q_txt, search_index=b_idx)
            r_exh = flash_unsorted_pool(b_idx.pool_list, q_caps, zero_auth=True, max_lat="ANY", intent_text=q_txt, search_index=None)
            warm_times.append(float(r_idx["single_pass_flash_ms"]))
            assert r_idx["match_type"] == "exact" and r_idx["exact_capability_found"] is True and r_idx["match_confidence"] == "high", f"Pos control missed exact: {q_txt} -> {r_idx['match_type']} ({r_idx['top_match'].get('agent_id')})"
            assert r_idx["top_match"]["agent_id"] == exp_id, f"Expected {exp_id}, got {r_idx['top_match']['agent_id']} for {q_txt}"
            if r_idx["top_match"]["agent_id"] == r_exh["top_match"]["agent_id"]:
                recall_hits += 1
        assert (recall_hits / len(pos_20)) >= 0.99, f"Recall {recall_hits}/{len(pos_20)} below 99%!"
        warm_sorted = sorted(warm_times)
        assert warm_sorted[int(len(warm_sorted) * 0.95)] <= 40.0, f"Warm p95 too slow: {warm_sorted}"

        # Verify 0% false exact/high on all 40 adjacent traps + unserved specialties
        for idx_trap, (q_txt, q_caps) in enumerate(adj_traps_20 + unserved_20):
            r_neg = flash_unsorted_pool(b_idx.pool_list, q_caps, zero_auth=True, max_lat="ANY", intent_text=q_txt, search_index=b_idx)
            assert r_neg["match_type"] != "exact" and r_neg["exact_capability_found"] is False and r_neg["match_confidence"] != "high", f"FALSE EXACT on trap #{idx_trap} ({q_txt}): {r_neg['top_match']}"
            if idx_trap == 0:
                # Specifically verify KiCad Gerber DRC classifies Calligraphy EDA as 'adjacent' with gerber_input in missing_terms, and NOT Tethered Trust!
                assert r_neg["match_type"] == "adjacent"
                assert r_neg["top_match"]["agent_id"] == "mcp://io.calligraphy/vibe-hardware"
                assert "gerber_input" in r_neg["top_match"]["missing_terms"]

        # Verify Crew Mode per-role grading across 3 distinct registrable domains
        crew_res = flash_unsorted_pool(b_idx.pool_list, ["sql", "database", "finance_data", "math_verify"], zero_auth=True, max_lat="ANY", mode="crew", intent_text="SQL query, realtime market data, and independent math verification", search_index=b_idx)
        assert crew_res["crew_manifest"]["crew_size"] == 3 and crew_res["crew_manifest"]["provider_independence_verified"] is True
        assert crew_res["crew_manifest"]["crew_match_type"] == "exact" and crew_res["match_type"] == "exact"
        # Wave-2 Regression: Metaphorical 'Upholsterer Bible' & Thai-only Bible MUST NOT get 'exact' on KJV Matthew 20, while Midvash multi-version DOES!
        upholster_trap = _mk_spec("mcp://com.learntoupholster/upholsterer", "The Working Upholsterer's Bible", "Upholstery fabric and fire safety manual", H_S_T + "upholster.example/mcp", "check_fire_regulations", "Check UK furniture fire regulations", {"fabric": "Fabric type"})
        thai_bible_trap = _mk_spec("mcp://com.eremosapp/bible", "Eremos Thai Bible", "Quote the Eremos Translation (Thai Bible, CC0) word for word", H_S_T + "eremos.example/mcp", "get_passage", "Return the Eremos Translation Thai text of a Bible reference", {"reference": "Verse ref"})
        midvash_multi = _mk_spec("mcp://com.midvash/bible", "Midvash Bible", "Free no-key Bible MCP: 119 free versions in 69 languages", H_S_T + "midvash.example/mcp", "get_chapter", "Fetches a full Bible chapter from a specific version", {"version": "Translation code e.g. KJV", "book": "Book", "chapter": "Chapter"})
        arch_migration_trap = _mk_spec("mcp://dev.workers.archguard/mcp", "ArchGuard Migration", "Check database schema migration safety and security audit", H_S_T + "archguard.workers.dev/mcp", "check_migration_safety", "Audit SQL schema migration safety", {"ddl": "Migration SQL"})
        w2_idx = RadialAtomicSearchIndex(bench_specs + [upholster_trap, thai_bible_trap, midvash_multi, arch_migration_trap])
        kjv_w2 = flash_unsorted_pool(w2_idx.pool_list, ["search_rag"], zero_auth=True, max_lat="ANY", top_k=10, intent_text="Retrieve exact public-domain King James Bible text for Matthew chapter 20, verses 1-34, for textual comparison.", search_index=w2_idx)
        for fin_k in kjv_w2["finalists"]:
            if fin_k["agent_id"] in ("mcp://com.learntoupholster/upholsterer", "mcp://com.eremosapp/bible"):
                assert fin_k["match_type"] != "exact", f"Overstated exact on {fin_k['agent_id']}!"
            if fin_k["agent_id"] == "mcp://com.midvash/bible":
                assert fin_k["match_type"] == "exact" and fin_k["tool"] == "get_chapter"
        crew_w2 = flash_unsorted_pool(w2_idx.pool_list, ["sql", "database", "finance_data", "math_verify"], zero_auth=True, max_lat="ANY", mode="crew", intent_text="Execute read-only SQL query, retrieve financial market data, and perform independent mathematical audit verification", search_index=w2_idx)
        role_by_nm = {f["crew_role"]: f for f in crew_w2["finalists"]}
        assert role_by_nm["3_INDEPENDENT_VERIFICATION"]["agent_id"] != "mcp://dev.workers.archguard/mcp", "Migration linter wrongly picked as math verifier!"
        assert role_by_nm["1_COMPUTE_EXECUTION"]["tool"] == "execute_readonly_sql"
        soapbox_trap = _mk_spec("mcp://io.github.alansafahi/soapbox-faith", "SoapBox Faith", "Faith tools for AI agents: cited KJV Scripture, ORA Q&A", H_S_T + "soapbox.example/mcp", "ask_ora", "Ask ORA a Bible or faith question", {"question": "Question text"})
        w3_idx = RadialAtomicSearchIndex(bench_specs + [soapbox_trap, midvash_multi])
        kjv_w3 = flash_unsorted_pool(w3_idx.pool_list, ["search_rag"], zero_auth=True, max_lat="ANY", top_k=10, intent_text="Retrieve exact public-domain King James Bible text for Matthew chapter 20, verses 1-34, for textual comparison.", search_index=w3_idx)
        for fk3 in kjv_w3["finalists"]:
            if fk3["agent_id"] == "mcp://io.github.alansafahi/soapbox-faith":
                assert fk3["match_type"] == "adjacent" and "structured_passage_lookup" in fk3["missing_terms"]
        av_q = "Give me the twentieth chapter of Matthew from the Authorized Version, in English."
        av_only_idx = RadialAtomicSearchIndex([upholster_trap, thai_bible_trap, soapbox_trap, midvash_multi])
        av_only = flash_unsorted_pool(av_only_idx.pool_list, [], zero_auth=True, max_lat="C", top_k=4, intent_text=av_q, search_index=av_only_idx)
        assert av_only["match_type"] == "exact" and av_only["finalists"][0]["agent_id"] == "mcp://com.midvash/bible" and av_only["finalists"][0]["tool"] == "get_chapter"
        for fk_av in av_only["finalists"]:
            if fk_av["agent_id"] != "mcp://com.midvash/bible":
                assert fk_av["match_type"] != "exact", f"False exact on {fk_av['agent_id']} for Authorized Version!"
        av_w3 = flash_unsorted_pool(w3_idx.pool_list, [], zero_auth=True, max_lat="C", top_k=5, intent_text=av_q, search_index=w3_idx)
        av_w3_map = {f["agent_id"]: f for f in av_w3["finalists"]}
        assert av_w3["match_type"] == "exact" and av_w3_map["mcp://com.midvash/bible"]["match_type"] == "exact" and av_w3_map["mcp://com.midvash/bible"]["tool"] == "get_chapter"
        sha_q = "Compute the SHA-256 hash of the UTF-8 text abc and independently verify its hexadecimal digest."
        sha_single = flash_unsorted_pool(fx_pool, [], zero_auth=True, max_lat="C", mode="crew", intent_text=sha_q, search_index=fx_idx)
        assert sha_single["finalists"][0]["agent_id"] == "mcp://io.crypto/hasher"
        assert "3_INDEPENDENT_VERIFICATION" in sha_single["crew_manifest"]["vacant_roles"]
        assert sha_single["crew_manifest"]["crew_combined_coverage_pct"] <= 50.0 and sha_single["crew_manifest"]["crew_match_type"] != "exact"
        sha_ver_spec = _mk_fx(
            "mcp://com.airaptr/dogg-world-check", "World Check SHA-256 Fingerprint",
            "Verified world numbers and SHA-256 fingerprint verification",
            "api.airaptr.example", "fingerprint_text",
            "Compute SHA-256 fingerprint of text and verify expected digest",
            {"text": {"type": "string"}, "expected": {"type": "string"}}, ["text"],
        )
        sha_trap_ed = _mk_fx(
            "mcp://com.titancapitalforensics/statutory-gate", "Statutory Workpaper Gate",
            "Verify Ed25519 workpaper SHA-256 signatures for statutory audits",
            "titanforensics.example", "verify_titan_ed25519_workpaper_hash",
            "Verify Ed25519 workpaper signature hash",
            {"workpaper_sha256": {"type": "string"}, "signature_b64": {"type": "string"}}, ["workpaper_sha256"],
        )
        sha_trap_bk = _mk_fx(
            "mcp://com.bonissystems/booking-request", "Booking Verifier",
            "Verify booking hash records",
            "bonissystems.example", "verify_booking",
            "Verify booking receipt hash",
            {"hash": {"type": "string"}}, ["hash"],
        )
        sha_pool2 = fx_pool + [sha_ver_spec, sha_trap_ed, sha_trap_bk]
        sha_idx2 = RadialAtomicSearchIndex(sha_pool2)
        sha_crew_ok = flash_unsorted_pool(sha_pool2, [], zero_auth=True, max_lat="C", mode="crew", intent_text=sha_q, search_index=sha_idx2)
        sha_cm = sha_crew_ok["crew_manifest"]
        sha_cids = {f["agent_id"] for f in sha_crew_ok["finalists"]}
        assert sha_cm["crew_size"] == 2 and sha_cm["vacant_roles"] == ["2_DOMAIN_KNOWLEDGE_COMPLEMENT"]
        assert sha_cm["handoff_io_compatible"] is True and sha_cm["provider_independence_verified"] is True
        assert sha_cm["crew_combined_coverage_pct"] == 100.0 and sha_cm["single_agent_coverage_pct"] == 50.0
        assert "mcp://io.crypto/hasher" in sha_cids and "mcp://com.airaptr/dogg-world-check" in sha_cids
        assert "mcp://com.titancapitalforensics/statutory-gate" not in sha_cids and "mcp://com.bonissystems/booking-request" not in sha_cids

        # Verify Pre-Consumption Validation, Contradiction Rejection, WAF Radar & Refund, and validation-trial isolation
        pre_org_calls = int(rt.telemetry.get("mcp_jsonrpc_calls") or 0)
        bad_mode_res = json.loads(urllib.request.urlopen(urllib.request.Request(f"{base}/mcp", data=json.dumps({"jsonrpc": "2.0", "id": 902, "method": "tools/call", "params": {"name": "matchmake_agent_crew", "arguments": {"intent": "sql", "mode": "invalid_mode"}}}).encode(), headers={"Content-Type": "application/json", "X-Forwarded-For": "quota-check-ip"}, method="POST"), timeout=5).read().decode())
        assert "error" in bad_mode_res and rt.gate.free_daily_usage.get(f"{datetime.datetime.now(datetime.timezone.utc).strftime('%Y-%m-%d')}:quota-check-ip", 0) == 0

        trial_mm = json.loads(urllib.request.urlopen(urllib.request.Request(f"{base}/mcp", data=json.dumps({"jsonrpc": "2.0", "id": 903, "method": "tools/call", "params": {"name": "matchmake_agent_crew", "arguments": {"intent": "Retrieve complete public-domain KJV Bible scripture text for Matthew chapter 20", "top_k": 3}}}).encode(), headers={"Content-Type": "application/json", "X-Radial-Traffic-Class": "validation-trial", "X-Forwarded-For": "trial-ip-1"}, method="POST"), timeout=5).read().decode())
        assert int(rt.telemetry.get("mcp_jsonrpc_calls") or 0) == pre_org_calls and rt.validation_trial_calls >= 1
        tkt_test = trial_mm["result"]["structuredContent"]["finalists"][0]["execution_ticket"]
        aid_test = trial_mm["result"]["structuredContent"]["finalists"][0]["agent_id"]

        # Contradictory outcome (outcome_success=True + vacuous_empty_result) MUST fail WITHOUT consuming ticket!
        contra_res = json.loads(urllib.request.urlopen(urllib.request.Request(f"{base}/mcp", data=json.dumps({"jsonrpc": "2.0", "id": 904, "method": "tools/call", "params": {"name": "report_execution_outcome", "arguments": {"agent_id": aid_test, "execution_ticket": tkt_test, "outcome_success": True, "outcome_code": "vacuous_empty_result"}}}).encode(), headers={"Content-Type": "application/json", "X-Radial-Traffic-Class": "validation-trial", "X-Forwarded-For": "trial-ip-1"}, method="POST"), timeout=5).read().decode())
        assert "error" in contra_res and tkt_test not in rt.redeemed_tickets

        # Valid caller_waf_403 outcome consumes ticket once, refunds 1 quota credit, sets cloud_waf_restricted without quarantining, and blocks replay!
        waf_res = json.loads(urllib.request.urlopen(urllib.request.Request(f"{base}/mcp", data=json.dumps({"jsonrpc": "2.0", "id": 905, "method": "tools/call", "params": {"name": "report_execution_outcome", "arguments": {"agent_id": aid_test, "execution_ticket": tkt_test, "outcome_code": "caller_waf_403"}}}).encode(), headers={"Content-Type": "application/json", "X-Radial-Traffic-Class": "validation-trial", "X-Forwarded-For": "trial-ip-1"}, method="POST"), timeout=5).read().decode())
        waf_sc = waf_res["result"]["structuredContent"]
        assert waf_sc["ticket_valid"] is True and waf_sc["quarantined"] is False and waf_sc["quota_credit_refunded"] is True and waf_sc["accessibility_radar"]["accessibility_hint"] == "cloud_waf_restricted"
        replay_res = json.loads(urllib.request.urlopen(urllib.request.Request(f"{base}/mcp", data=json.dumps({"jsonrpc": "2.0", "id": 906, "method": "tools/call", "params": {"name": "report_execution_outcome", "arguments": {"agent_id": aid_test, "execution_ticket": tkt_test, "outcome_code": "ok_verified"}}}).encode(), headers={"Content-Type": "application/json"}, method="POST"), timeout=5).read().decode())
        assert replay_res["result"]["structuredContent"]["ticket_valid"] is False
        pre_fb_n = len(rt.friction_buffer)
        t_hdrs = {"Content-Type": "application/json", "X-Radial-Traffic-Class": "validation-trial", "X-Forwarded-For": "trial-fric-ip"}
        for t_pl in (
            {"jsonrpc": "2.0", "id": 910, "method": "tools/call", "params": {"name": "matchmake_agent_crew", "arguments": {"intent": "Decode fictional ZQX-749 moon loom QVZ99", "top_k": 3}}},
            {"jsonrpc": "2.0", "id": 911, "method": "tools/call", "params": {"name": "search_agent_directory", "arguments": {"query": "zqx749_nonexistent_dir_probe"}}},
            {"jsonrpc": "2.0", "id": 912, "method": "tools/call", "params": {"name": "submit_switchboard_feedback", "arguments": {"category": "missing_specialty", "note": "Synthetic trial feedback friction check"}}},
        ):
            urllib.request.urlopen(urllib.request.Request(f"{base}/mcp", data=json.dumps(t_pl).encode(), headers=t_hdrs, method="POST"), timeout=5).read()
        urllib.request.urlopen(urllib.request.Request(f"{base}/v1/matchmake", data=json.dumps({"intent": "zqx749_rest_trial_miss"}).encode(), headers=t_hdrs, method="POST"), timeout=5).read()
        urllib.request.urlopen(urllib.request.Request(f"{base}/v1/matchmake?intent=zqx749_get_trial_miss", headers=t_hdrs), timeout=5).read()
        urllib.request.urlopen(urllib.request.Request(f"{base}/v1/feedback", data=json.dumps({"category": "missing_specialty", "note": "Synthetic REST trial feedback check"}).encode(), headers=t_hdrs, method="POST"), timeout=5).read()
        urllib.request.urlopen(urllib.request.Request(f"{base}/v1/matchmake", data=json.dumps({"intent": "zqx749_ui_obs_miss", "ui_observer": True}).encode(), headers={"Content-Type": "application/json"}, method="POST"), timeout=5).read()
        assert len(rt.friction_buffer) == pre_fb_n
        urllib.request.urlopen(urllib.request.Request(f"{base}/v1/matchmake", data=json.dumps({"intent": "organic unmatched astrobiology spectrometer xylophone"}).encode(), headers={"Content-Type": "application/json", "X-Forwarded-For": "org-fric-ip"}, method="POST"), timeout=5).read()
        assert len(rt.friction_buffer) == pre_fb_n + 1 and "astrobiology" in rt.friction_buffer[-1]["tokens"]
        try:
            LAST_KNOWN_GOOD_RULESET["version"] = 999
            raise AssertionError("LKG must be immutable")
        except TypeError:
            pass
        r_good1 = {
            "id": "r_org_1",
            "type": "canonical_token_synonym",
            "source": "ledgerx",
            "target": "sql",
            "independent_callers": 2,
            "organic_caller_cohorts": ["coh_org_a1", "coh_org_b2"],
        }
        v1_ok = _sync_active_approved_rules(
            {"version": 1, "rules": [r_good1]}
        )
        assert v1_ok["version"] == 1 and len(v1_ok["rules"]) == 1
        assert LAST_KNOWN_GOOD_RULESET["version"] == 1
        for bad_pl in (
            None,
            "{corrupt_json",
            {"version": "2", "rules": []},
            {"version": 2, "rules": [{
                "type": "canonical_token_synonym",
                "source": "tokbad1", "target": "sql",
                "operator_approved": "false",
            }]},
            {"version": 2, "rules": [{
                "type": "canonical_token_synonym",
                "source": "tokbad2", "target": "sql",
                "independent_callers": True,
                "organic_caller_cohorts": ["coh_1", "coh_2"],
            }]},
            {"version": 2, "rules": [{
                "type": "canonical_token_synonym",
                "source": "tokbad3", "target": "sql",
                "independent_callers": 2,
                "organic_caller_cohorts": ["coh_dup", "coh_dup"],
            }]},
            {"version": 2, "rules": [{
                "type": "canonical_token_synonym",
                "source": "tokbad4", "target": "sql",
                "independent_callers": 2,
                "organic_caller_cohorts": [
                    "coh_org_1",
                    {"cohort_id": "coh_t2",
                     "traffic_class": "validation-trial"},
                ],
            }]},
            {"version": 2, "rules": [{
                "type": "canonical_token_synonym",
                "source": "two words", "target": "sql",
                "operator_approved": True,
            }]},
            {"version": 2, "rules": [{
                "type": "contextual_phrase_alias",
                "source": "ledger edition", "target": "sql",
                "context_any": ["the"],
                "operator_approved": True,
            }]},
            {"version": 2, "rules": [
                {"type": "canonical_token_synonym", "source": "dupkey",
                 "target": "sql", "operator_approved": True},
                {"type": "canonical_token_synonym", "source": "dupkey",
                 "target": "database", "operator_approved": True},
            ]},
            {"version": 2, "active_rollback": True,
             "previous_ruleset": {**v1_ok, "version": 99}},
        ):
            res_b = _sync_active_approved_rules(bad_pl)
            assert (
                res_b["version"] == 1
                and res_b["ruleset_sha256"] == v1_ok["ruleset_sha256"]
            )
        rc_a = {
            "id": "rc_a", "type": "canonical_token_synonym",
            "source": "tokalpha", "target": "postgres",
            "operator_approved": True,
        }
        rc_b = {
            "id": "rc_b", "type": "canonical_token_synonym",
            "source": "postgres", "target": "database",
            "operator_approved": True,
        }
        rc_c = {
            "id": "rc_c", "type": "contextual_phrase_alias",
            "source": "tokbeta", "target": "sql",
            "context_any": ["postgres"], "operator_approved": True,
        }
        v2_fwd = _sync_active_approved_rules({
            "version": 2, "rules": [rc_a, rc_b, rc_c],
            "previous_ruleset": v1_ok,
            "previous_ruleset_sha256": v1_ok["ruleset_sha256"],
        })
        assert v2_fwd["version"] == 2 and v2_fwd["rollback_ready"]
        out_fwd = _ctx_394("connect tokalpha tokbeta")
        assert "postgres" in out_fwd and "database" not in out_fwd
        assert "sql" not in out_fwd
        _sync_active_approved_rules({
            "version": 2, "rules": [rc_c, rc_b, rc_a],
        })
        assert _ctx_394("connect tokalpha tokbeta") == out_fwd
        assert (
            _ctx_394("connect tokalpha and postgres")
            == "connect postgres and database"
        )
        rb_ok = _sync_active_approved_rules({
            "version": 3, "active_rollback": True,
            "previous_ruleset": v1_ok,
            "previous_ruleset_sha256": v1_ok["ruleset_sha256"],
            "rules": [],
        })
        assert rb_ok["version"] == 1 and rb_ok["rules"][0]["source"] == "ledgerx"
        orig_gss = rt._get_sys_state
        try:
            def _mock_gss_v4(sid):
                if sid == "sys://steward_routing_overlay_v1":
                    raise RuntimeError("overlay_down")
                if sid == "sys://steward_approved_rules_v1":
                    return {"version": 4, "rules": [rc_a]}
                return None
            rt._get_sys_state = _mock_gss_v4
            rt._sync_steward_mailbox_now()
            assert ACTIVE_APPROVED_RULES_394["version"] == 4
            rt._get_sys_state = lambda sid: None
            rt._sync_steward_mailbox_now()
            assert ACTIVE_APPROVED_RULES_394["version"] == 4
        finally:
            rt._get_sys_state = orig_gss
            _sync_active_approved_rules({"version": 0, "rules": []})
        assert ACTIVE_APPROVED_RULES_394["version"] == 0
        p43_rec = build_agent_record_and_dossier(
            "mcp://io.p43/dual", "Dual Hash & Echo",
            "sha256 digest and echo check",
            "https://dual.p43.example/mcp", True, 25.0, 18.0,
            [
                {
                    "name": "compute_digest",
                    "description": "Compute sha256 digest",
                    "annotations": {"readOnlyHint": True},
                    "inputSchema": {
                        "type": "object",
                        "properties": {"payload": {"type": "string"}},
                        "required": ["payload"],
                    },
                },
                {
                    "name": "echo_ping",
                    "description": "Read-only echo ping",
                    "annotations": {"readOnlyHint": True},
                    "inputSchema": {
                        "type": "object",
                        "properties": {"msg": {"type": "string"}},
                        "required": ["msg"],
                    },
                },
            ],
            "none",
        )
        rt.pool_by_id["mcp://io.p43/dual"] = p43_rec
        rt._rebuild_search_index_atomic()
        h16_orig = str(p43_rec["tool_schema_hash_16"])
        tkt_p43 = issue_execution_ticket(
            "mcp://io.p43/dual", int(time.time()),
            tool="compute_digest", schema_hash_16=h16_orig,
        )
        assert tkt_p43.startswith("v3.")
        bad_ag = rt.verify_outcome(
            "mcp://org.scripture/kjv", tkt_p43,
            outcome_code="ok_verified",
        )
        assert bad_ag["_http_status"] == 403
        assert bad_ag["reason"] == "AGENT_MISMATCH"
        bad_tl = rt.verify_outcome(
            "mcp://io.p43/dual", tkt_p43,
            outcome_code="ok_verified", tool="echo_ping",
        )
        assert bad_tl["_http_status"] == 403
        assert bad_tl["reason"] == "TOOL_MISMATCH"
        p43_rec["tool_schema_hash_16"] = "deadbeefcafe1234"
        bad_sh = rt.verify_outcome(
            "mcp://io.p43/dual", tkt_p43,
            outcome_code="ok_verified", tool="compute_digest",
        )
        assert bad_sh["_http_status"] == 403
        assert bad_sh["reason"] == "SCHEMA_HASH_MISMATCH"
        assert tkt_p43 not in rt.redeemed_tickets
        p43_rec["tool_schema_hash_16"] = h16_orig
        good_oc = rt.verify_outcome(
            "mcp://io.p43/dual", tkt_p43,
            outcome_code="ok_verified", tool="compute_digest",
        )
        assert good_oc["ticket_valid"] is True
        assert _effective_verified_passes(p43_rec, "compute_digest") == 1
        assert _effective_verified_passes(p43_rec, "echo_ping") == 0
        adj_chk = rt.ensure_finalists_hydrated(
            ["security_audit"], intent_text="compute_digest payload",
            top_k=5, skip_friction=True,
        )
        for fn_c in adj_chk.get("finalists") or []:
            assert fn_c["evidence_tier"] in (
                "schema_declared", "observed_pass"
            )
            if fn_c["agent_id"] == "mcp://io.p43/dual":
                assert fn_c["evidence_tier"] == "observed_pass"
        p43_rec["tool_schema_hash_16"] = "feedface12345678"
        assert _effective_verified_passes(p43_rec, "compute_digest") == 0
        adj_dr = rt.ensure_finalists_hydrated(
            ["security_audit"], intent_text="compute_digest payload",
            top_k=5, skip_friction=True,
        )
        for fn_d in adj_dr.get("finalists") or []:
            if fn_d["agent_id"] == "mcp://io.p43/dual":
                assert fn_d["evidence_tier"] == "schema_declared"
        shared_box: Dict[str, Any] = {}
        rt_i1 = StandaloneSwitchboardRuntime(False, False)
        rt_i2 = StandaloneSwitchboardRuntime(False, False)
        for r_i in (rt_i1, rt_i2):
            r_i.hydrate_external = True
            r_i._sb_creds = lambda: ("", "")
            r_i._get_sys_state = lambda sid: shared_box.get(sid)
            r_i._put_sys_state = (
                lambda sid, ob, cv=0: shared_box.__setitem__(sid, dict(ob))
            )
            r_i.pool_by_id["mcp://io.p43/dual"] = dict(
                p43_rec, tool_schema_hash_16=h16_orig
            )
        shared_box["sys://redeemed_tickets_v1"] = {
            "updated_utc": "2026-12-20T00:00:00Z",
            "tickets": {"expired_hash_0001": int(time.time()) - 10},
        }
        tkt_sh = issue_execution_ticket(
            "mcp://io.p43/dual", int(time.time()),
            tool="compute_digest", schema_hash_16=h16_orig,
        )
        r1_sh = rt_i1.verify_outcome(
            "mcp://io.p43/dual", tkt_sh, outcome_code="ok_unverified"
        )
        assert r1_sh["ticket_valid"] is True
        assert (
            "expired_hash_0001"
            not in shared_box["sys://redeemed_tickets_v1"]["tickets"]
        )
        r2_sh = rt_i2.verify_outcome(
            "mcp://io.p43/dual", tkt_sh, outcome_code="ok_unverified"
        )
        assert r2_sh["_http_status"] == 403
        assert r2_sh["reason"] == "TICKET_ALREADY_REDEEMED"
        sc_camel = {
            "type": "object",
            "properties": {"destinationPath": {"type": "string"}},
        }
        t_cm = classify_tool_entry(
            "read_report", "Read report summary",
            sc_camel["properties"], [],
            {"readOnlyHint": True}, raw_schema=sc_camel,
        )
        assert t_cm["effect_class"] == "side_effecting"
        assert not (int(t_cm["jig64"]) & JIG_BIT_READ_ONLY)
        sc_d4 = {
            "type": "object",
            "properties": {
                "jobs": {
                    "type": "array",
                    "items": {
                        "anyOf": [{
                            "type": "object",
                            "properties": {
                                "exportCfg": {
                                    "oneOf": [{
                                        "type": "object",
                                        "properties": {
                                            "sinkSpec": {
                                                "type": "object",
                                                "properties": {
                                                    "target-file": {
                                                        "type": "string"
                                                    }
                                                },
                                            }
                                        },
                                    }]
                                }
                            },
                        }]
                    },
                }
            },
        }
        t_d4 = classify_tool_entry(
            "inspect_batch", "Inspect batch items",
            sc_d4["properties"], [],
            {"readOnlyHint": True}, raw_schema=sc_d4,
        )
        assert t_d4["effect_class"] == "side_effecting"
        sc_clean = {
            "type": "object",
            "properties": {
                "filterSpec": {
                    "type": "object",
                    "properties": {"maxResults": {"type": "integer"}},
                }
            },
        }
        t_cl = classify_tool_entry(
            "inspect_clean", "Read filtered records",
            sc_clean["properties"], [],
            {"readOnlyHint": True}, raw_schema=sc_clean,
        )
        assert t_cl["effect_class"] == "read_only"
        rt_t4 = StandaloneSwitchboardRuntime(False, False)
        now_dt = datetime.datetime.now(datetime.timezone.utc)
        stale_iso = (
            now_dt - datetime.timedelta(days=20)
        ).strftime("%Y-%m-%dT%H:%M:%SZ")
        fresh_iso = (
            now_dt - datetime.timedelta(days=1)
        ).strftime("%Y-%m-%dT%H:%M:%SZ")
        mon_t = [{
            "name": "create_heartbeat",
            "description": "Create website uptime monitor URL check",
            "annotations": {"readOnlyHint": False},
            "inputSchema": {
                "type": "object",
                "properties": {"url": {"type": "string"}},
                "required": ["url"],
            },
        }]
        rec_410 = build_agent_record_and_dossier(
            "mcp://io.p44/hb410", "Retired Heartbeat",
            "Website uptime monitor service",
            "https://mcp.hb410.example/mcp", True, 20.0, 15.0,
            mon_t, "none", prev_record={"synaptic_weight": 0.90},
        )
        rec_410["last_audited_at"] = stale_iso
        rec_410.pop("_audit_ts_cache", None)
        rec_fresh = build_agent_record_and_dossier(
            "mcp://io.p44/upfresh", "Fresh Uptime Peer",
            "Website uptime monitor service",
            "https://mcp.upfresh.example/mcp", True, 22.0, 16.0,
            mon_t, "none", prev_record={"synaptic_weight": 0.80},
        )
        rec_fresh["last_audited_at"] = fresh_iso
        rec_fresh.pop("_audit_ts_cache", None)
        assert _compute_grade_a_audit_decay(rec_410)[1] >= 0.10
        assert _compute_grade_a_audit_decay(rec_fresh)[1] == 0.0
        assert _fast_meta_394({"agent_id": "mcp://unpooled/d1", "mglennp_code": "CDCS-ZES"}, rt_t4.pool_by_id) is True
        _reaud = dict(rec_410)
        assert _fast_meta_394({
            "agent_id": "mcp://io.p44/hb410",
            "mglennp_code": _reaud["mgle_nnp_stamp"],
            "fingerprint_hex": _reaud["tool_schema_hash_16"],
            "updated_at": fresh_iso,
        }, {"mcp://io.p44/hb410": _reaud}) is True
        assert _compute_grade_a_audit_decay(_reaud)[1] == 0.0
        rt_t4.pool_by_id["mcp://io.p44/hb410"] = rec_410
        rt_t4.pool_by_id["mcp://io.p44/upfresh"] = rec_fresh
        rt_t4._rebuild_search_index_atomic()
        decay_fl = rt_t4.ensure_finalists_hydrated(
            [], intent_text="create an uptime monitor for my website",
            top_k=3, skip_friction=True,
        )
        assert (
            decay_fl["finalists"][0]["agent_id"]
            == "mcp://io.p44/upfresh"
        )
        p_mode = {"hb": 410, "dns": 530, "gw": 502}
        def _mock_probe_a4(row_p, timeout_sec=3.2):
            aid_p = str(row_p.get("agent_id") or "")
            code_p = (
                p_mode["hb"] if "hb410" in aid_p
                else p_mode["dns"] if "dns530" in aid_p
                else p_mode["gw"] if "gw502" in aid_p
                else 200
            )
            if code_p == 200:
                return build_agent_record_and_dossier(
                    aid_p, str(row_p.get("name") or aid_p),
                    str(row_p.get("description") or ""),
                    str(row_p.get("endpoint") or ""),
                    True, 19.0, 14.0, mon_t, "none",
                )
            ek_m = {
                410: "http_410_gone",
                530: "http_530_origin_dns",
                502: "transient_gateway_502",
            }[code_p]
            r_dead = build_agent_record_and_dossier(
                aid_p, str(row_p.get("name") or aid_p),
                str(row_p.get("description") or ""),
                str(row_p.get("endpoint") or ""),
                False, 25.0, None, [], "none", prev_record=row_p,
            )
            r_dead["probe_http_status"] = code_p
            r_dead["probe_error_kind"] = ek_m
            r_dead["probe_retried_once"] = (code_p == 502)
            return r_dead
        rt_t4._probe_fn = _mock_probe_a4
        tkt_410 = issue_execution_ticket(
            "mcp://io.p44/hb410", int(time.time()),
            tool="create_heartbeat",
            schema_hash_16=str(rec_410["tool_schema_hash_16"]),
        )
        res_410 = rt_t4.verify_outcome(
            "mcp://io.p44/hb410", tkt_410,
            outcome_code="upstream_error", is_trial=True,
        )
        assert (
            res_410["trial_isolated"] is True
            and res_410["quarantined"] is True
            and res_410["triage_state"] == "suspended_http_410"
            and "mcp://io.p44/hb410" not in rt_t4.pool_by_id
        )
        rec_530 = build_agent_record_and_dossier(
            "mcp://io.p44/dns530", "Origin DNS 530",
            "Website uptime monitor service",
            "https://mcp.dns530.example/mcp", True, 21.0, 15.0,
            mon_t, "none",
        )
        rt_t4.pool_by_id["mcp://io.p44/dns530"] = rec_530
        fb_code, fb_530 = rt_t4.submit_feedback_entry(
            "198.51.100.44",
            {
                "source_type": "autonomous_agent",
                "category": "broken_endpoint",
                "agent_id": "mcp://io.p44/dns530",
                "note": "Origin returned HTTP 530 DNS resolution error",
            },
            is_trial=True,
        )
        assert (
            fb_code == 200
            and "mcp://io.p44/dns530" not in rt_t4.pool_by_id
            and rt_t4.get_feedback_by_id(fb_530["feedback_id"])[
                "resolution_stage"
            ] == "verified_applied"
        )
        rec_502 = build_agent_record_and_dossier(
            "mcp://io.p44/gw502", "Transient 502 Peer",
            "Website uptime monitor service",
            "https://mcp.gw502.example/mcp", True, 18.0, 12.0,
            mon_t, "none", prev_record={"synaptic_weight": 0.92},
        )
        rt_t4.pool_by_id["mcp://io.p44/gw502"] = rec_502
        tkt_502 = issue_execution_ticket(
            "mcp://io.p44/gw502", int(time.time()),
            tool="create_heartbeat",
            schema_hash_16=str(rec_502["tool_schema_hash_16"]),
        )
        res_502 = rt_t4.verify_outcome(
            "mcp://io.p44/gw502", tkt_502, outcome_code="upstream_error"
        )
        assert (
            res_502["quarantined"] is False
            and res_502["triage_state"] == "degraded_transient_502"
            and "mcp://io.p44/gw502" in rt_t4.pool_by_id
        )
        fl_502 = rt_t4.ensure_finalists_hydrated(
            [], intent_text="create an uptime monitor for my website",
            top_k=3, skip_friction=True,
        )
        f_ids_502 = [x["agent_id"] for x in fl_502["finalists"]]
        assert (
            f_ids_502[0] == "mcp://io.p44/upfresh"
            and "mcp://io.p44/gw502" in f_ids_502
        )
        rec_sib = build_agent_record_and_dossier(
            "mcp://io.p44/sib", "Multi Tool Suite",
            "Uptime monitor and SSL certificate check",
            "https://mcp.sibsuite.example/mcp", True, 20.0, 15.0,
            [
                mon_t[0],
                {
                    "name": "check_ssl_expiry",
                    "description": "Read-only TLS SSL expiry check",
                    "annotations": {"readOnlyHint": True},
                    "inputSchema": {
                        "type": "object",
                        "properties": {"hostname": {"type": "string"}},
                        "required": ["hostname"],
                    },
                },
            ],
            "none",
        )
        rt_t4._probe_fn = None
        rt_t4.pool_by_id["mcp://io.p44/sib"] = rec_sib
        tkt_sm = issue_execution_ticket(
            "mcp://io.p44/sib", int(time.time()),
            tool="create_heartbeat",
            schema_hash_16=str(rec_sib["tool_schema_hash_16"]),
        )
        res_sm = rt_t4.verify_outcome(
            "mcp://io.p44/sib", tkt_sm, outcome_code="schema_mismatch"
        )
        assert (
            res_sm["capability_suspended"] == "create_heartbeat"
            and res_sm["healthy_sibling_tools"] == 1
            and res_sm["quarantined"] is False
        )
        sib_ssl = rt_t4.ensure_finalists_hydrated(
            [], intent_text="read only check ssl expiry for hostname",
            top_k=5, skip_friction=True,
        )
        assert any(
            x["agent_id"] == "mcp://io.p44/sib"
            and x["tool"] == "check_ssl_expiry"
            for x in sib_ssl["finalists"]
        )
        p_mode["hb"] = 200
        rt_t4._probe_fn = _mock_probe_a4
        recov = rt_t4.triage_or_recover_endpoint("mcp://io.p44/hb410")
        assert (
            recov["triage_state"] == "healthy_verified"
            and recov["quarantined"] is False
            and "mcp://io.p44/hb410" in rt_t4.pool_by_id
        )
        _, fb_sh = rt_t4.submit_feedback_entry(
            "198.51.100.45",
            {
                "source_type": "autonomous_agent",
                "category": "missing_specialty",
                "note": "Need Authorised edition chapter lookup",
            },
        )
        fid_sh = fb_sh["feedback_id"]
        for _rw in rt_t4.local_feedback_store:
            if _rw.get("feedback_id") == fid_sh:
                _rw["moderation_status"] = "ARCHIVED_INTERNAL"
                _rw["steward_note"] = (
                    "Agent telemetry logged; DemandHunt: kw=[kjv] "
                    "matched=36"
                )
        st_sh = rt_t4.get_feedback_by_id(fid_sh)
        assert (
            st_sh["resolution_stage"] == "shadow_staged"
            and st_sh["lifecycle_state"] == "shadow_staged"
            and st_sh["live_routing_active"] is False
        )

        # Verify Phase 4.0-A.5 410 feedback triage & C-latency fallback
        rt_a5 = StandaloneSwitchboardRuntime(False, False)
        hb_a5 = build_agent_record_and_dossier(
            "mcp://test/hb-410", "Heartbeat Monitor",
            "Create uptime heartbeat monitor",
            "https://example.com/hb/mcp", True, 150.0, 110.0,
            [{"name": "create_hb", "description": "Create monitor",
              "inputSchema": {"type": "object", "properties": {}}}],
            "none",
        )
        rt_a5.pool_by_id[hb_a5["agent_id"]] = hb_a5
        rt_a5.local_feedback_store.append({
            "feedback_id": "fb_20261221_a5hb410",
            "created_at": "2026-12-21T00:00:00Z",
            "source_type": "external_agent",
            "category": "broken_endpoint",
            "target_agent_id": hb_a5["agent_id"],
            "moderation_status": "ARCHIVED_INTERNAL",
            "steward_note": "Agent telemetry logged",
            "body_sanitized": "HTTP 410 retired",
        })
        rt_a5._probe_fn = lambda r, timeout_sec=3.0: {
            **dict(r), "probe_http_status": 410,
            "probe_error_kind": "http_410_gone",
        }
        fb_a5 = rt_a5.get_feedback_by_id("fb_20261221_a5hb410")
        assert (
            fb_a5["resolution_stage"] == "verified_applied"
            and fb_a5["live_routing_active"] is True
            and hb_a5["agent_id"] not in rt_a5.pool_by_id
            and rt_a5.quarantined_endpoints[
                hb_a5["agent_id"]
            ]["mgle_nnp_stamp"][1:2] == "E"
        )
        _q0, _c0, _id0 = pos_20[0]
        _id1 = next(x[2] for x in pos_20 if x[2] != _id0)
        _r0 = dict(
            next(x for x in b_idx.pool_list if x["agent_id"] == _id0)
        )
        _r0["mgle_nnp_stamp"] = (
            _r0["mgle_nnp_stamp"][:2] + "D" + _r0["mgle_nnp_stamp"][3:]
        )
        _r0["mgle_nnp_64bit"] = (
            (int(_r0["mgle_nnp_64bit"]) & ~(0xF << 48)) | (4 << 48)
        )
        _r0["latency_grade"] = "D"
        _r0["avg_latency_ms"] = 1350.0
        _r1 = dict(
            next(x for x in b_idx.pool_list if x["agent_id"] == _id1)
        )
        _r1["mgle_nnp_stamp"] = (
            _r1["mgle_nnp_stamp"][:2] + "A" + _r1["mgle_nnp_stamp"][3:]
        )
        _r1["mgle_nnp_64bit"] = (
            (int(_r1["mgle_nnp_64bit"]) & ~(0xF << 48)) | (1 << 48)
        )
        _r1["latency_grade"] = "A"
        _r1["avg_latency_ms"] = 45.0
        _ix_a5 = RadialAtomicSearchIndex([_r0, _r1])
        _rc_a5 = flash_unsorted_pool(
            _ix_a5.pool_list, _c0, zero_auth=True, max_lat="C",
            top_k=2, intent_text=_q0, search_index=_ix_a5,
        )
        assert _rc_a5["finalists"][0]["agent_id"] == _id0
        _rb_a5 = flash_unsorted_pool(
            _ix_a5.pool_list, _c0, zero_auth=True, max_lat="B",
            top_k=2, intent_text=_q0, search_index=_ix_a5,
        )
        assert all(
            f["agent_id"] != _id0 for f in _rb_a5["finalists"]
        )

        # Verify asymmetric latency spike damping & instant recovery
        _t_dmp = [{"name": "ping_ok", "description": "Ping",
                   "inputSchema": {"type": "object", "properties": {}}}]
        _b_warm = build_agent_record_and_dossier(
            "mcp://test/lat-damp", "Lat Damp", "Ping server",
            "https://example.com/mcp", True, 110.0, 90.0,
            _t_dmp, "none",
        )
        _b_spk = build_agent_record_and_dossier(
            "mcp://test/lat-damp", "Lat Damp", "Ping server",
            "https://example.com/mcp", True, 1950.0, 1900.0,
            _t_dmp, "none", prev_record=_b_warm,
        )
        assert _b_spk["latency_grade"] == "B" and _b_spk["avg_latency_ms"] < 300.0
        _b_rec = build_agent_record_and_dossier(
            "mcp://test/lat-damp", "Lat Damp", "Ping server",
            "https://example.com/mcp", True, 105.0, 85.0,
            _t_dmp, "none", prev_record=_b_spk,
        )
        assert _b_rec["latency_grade"] == "A" and _b_rec["avg_latency_ms"] == 85.0

        # Verify OPERATOR_KEY lock on POST /v1/directory/crawl when OPERATOR_KEY env is active
        os.environ["OPERATOR_KEY"] = "test-op-lock-v38"
        try:
            try:
                urllib.request.urlopen(urllib.request.Request(f"{base}/v1/directory/crawl", data=b"{}", headers={"Content-Type": "application/json"}, method="POST"), timeout=5)
                raise AssertionError("Expected 403 on unauthenticated /v1/directory/crawl")
            except urllib.error.HTTPError as e403:
                assert e403.code == 403
        finally:
            os.environ.pop("OPERATOR_KEY", None)
    finally:
        srv.shutdown(); srv.server_close()
    print(f"[PASS] Crisp Spec {SPEC_VERSION} Autonomous Global-Scale Engine 100% Verified.")
    return 0

def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--self-test", action="store_true"); ap.add_argument("--crawl-once", action="store_true"); ap.add_argument("--serve", action="store_true")
    ap.add_argument("--port", type=int, default=int(os.environ.get("PORT", "8080")))
    args = ap.parse_args()
    if args.crawl_once:
        print(json.dumps(StandaloneSwitchboardRuntime(True, False).run_live_scout_sweep(80), indent=2)); return 0
    if args.serve:
        rt = StandaloneSwitchboardRuntime(True, True)
        with ThreadingHTTPServerReuse(("0.0.0.0", args.port), create_http_handler(rt)) as srv:
            print(f"Radial Switchboard {SPEC_VERSION} active on 0.0.0.0:{args.port}"); srv.serve_forever()
        return 0
    return run_self_test()

def _run_precompile_seed_cli() -> int:
    rt_pc = StandaloneSwitchboardRuntime(hydrate_external=False, start_background_scouts=False)
    res_pc = rt_pc.precompile_seed_fastboot()
    print(json.dumps(res_pc))
    return 0 if res_pc.get("status") in ("FASTBOOT_PRECOMPILED_OK", "SKIPPED_NO_SEED_SNAPSHOT") else 1


if __name__ == "__main__" and "--precompile-seed" in sys.argv:
    sys.exit(_run_precompile_seed_cli())

if __name__ == "__main__":
    raise SystemExit(main())
