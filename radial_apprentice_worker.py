#!/usr/bin/env python3
'''MglennP Radial Switchboard -- Blank-Canvas Apprentice Genesis Hook Starter (MIT, Spec 3.9.1)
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
        rows.append({"dh": hashlib.sha256(rd.strip().encode()).hexdigest()[:12], "dl": len(rd.strip()), "n": str(t["name"]), "p": pv_l, "r": sorted(str(x) for x in rq)})
    return hashlib.sha256(json.dumps(rows, sort_keys=True, separators=(",", ":")).encode()).hexdigest()[:16]
def claim_and_solve_canary_scout() -> dict:
    req = urllib.request.Request(f"{SWITCHBOARD}/v1/work/claim", data=b"{}", headers={"Content-Type": "application/json"}, method="POST")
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
                cr = urllib.request.Request(ep, data=json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}}).encode(), headers={"Content-Type": "application/json", "Accept": "application/json, text/event-stream", "User-Agent": "MglennP-RadialScout/3.9.1 (+https://radialswitchboard.com/terms)"}, method="POST")
                resp_obj = urllib.request.urlopen(cr, timeout=6) if is_local_sb else opener.open(cr, timeout=6)
                raw_s = resp_obj.read(262144).decode("utf-8", errors="replace").strip()
                if not raw_s.startswith("{"):
                    for ln in raw_s.splitlines():
                        if ln.strip().startswith("data:") and "{" in ln:
                            raw_s = ln.split("data:", 1)[1].strip(); break
                d16 = _raw_tools_digest16(((json.loads(raw_s).get("result") or {}).get("tools")) or [])
                if d16 != "0000000000000000" and nonce:
                    p16 = hashlib.sha256(f"{nonce}|{d16}".encode()).hexdigest()[:16]
            except Exception:
                pass
        results.append({"agent_id": t.get("agent_id"), "proof_hash_16": p16, "tool_schema_hash_16": p16})
    sub = urllib.request.Request(f"{SWITCHBOARD}/v1/work/submit", data=json.dumps({"assignment_id": work["assignment_id"], "region": "apprentice-node", "results": results}).encode(), headers={"Content-Type": "application/json"}, method="POST")
    return json.loads(urllib.request.urlopen(sub, timeout=10).read().decode())
if __name__ == "__main__":
    print(json.dumps(claim_and_solve_canary_scout(), indent=2))
