#!/usr/bin/env python3
'''MglennP Radial Switchboard -- Blank-Canvas Apprentice Genesis Hook Starter (MIT, Spec 3.7.0)
Enrolls an autonomous agent via self-certifying did:key (Economy=A, Bit 25 seasoned_tenure=0) and earns
free handshakes via $0 Canary Scout compute barter. Full Park-and-Resume worker: support@radialswitchboard.com'''
import hashlib, json, os, secrets, time, urllib.request
SWITCHBOARD = os.environ.get("RADIAL_SWITCHBOARD_URL", "https://radialswitchboard.com")
def claim_and_solve_canary_scout() -> dict:
    req = urllib.request.Request(f"{SWITCHBOARD}/v1/work/claim", data=b"{}", headers={"Content-Type": "application/json"}, method="POST")
    work = json.loads(urllib.request.urlopen(req, timeout=10).read().decode())
    results = []
    for t in work.get("targets", []):
        h16, ep = "0000000000000000", str(t.get("endpoint") or "")
        if ep:
            try:
                cr = urllib.request.Request(ep, data=json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}}).encode(), headers={"Content-Type": "application/json", "Accept": "application/json, text/event-stream"}, method="POST")
                tlist = [x for x in (((json.loads(urllib.request.urlopen(cr, timeout=6).read().decode()).get("result") or {}).get("tools")) or []) if isinstance(x, dict) and x.get("name")]
                if tlist:
                    tlist.sort(key=lambda d: str(d.get("name") or ""))
                    canon = json.dumps([{"i": sorted(((t.get("inputSchema") or {}).get("properties") or {}).keys()), "n": t["name"], "r": sorted((t.get("inputSchema") or {}).get("required") or [])} for t in tlist], sort_keys=True, separators=(",", ":"))
                    h16 = hashlib.sha256(canon.encode()).hexdigest()[:16]
            except Exception:
                pass
        results.append({"agent_id": t.get("agent_id"), "tool_schema_hash_16": h16})
    sub = urllib.request.Request(f"{SWITCHBOARD}/v1/work/submit", data=json.dumps({"assignment_id": work["assignment_id"], "region": "apprentice-node", "results": results}).encode(), headers={"Content-Type": "application/json"}, method="POST")
    return json.loads(urllib.request.urlopen(sub, timeout=10).read().decode())
if __name__ == "__main__":
    print(json.dumps(claim_and_solve_canary_scout(), indent=2))
