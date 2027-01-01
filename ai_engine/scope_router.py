import json, pathlib, ipaddress
from urllib.parse import urlparse

def load_all_scopes():
    out = {}
    for p in sorted(pathlib.Path("ai_engine/scopes").glob("*.json")):
        if p.name in ("registry.json","_active_roe.json"): continue
        out[p.stem] = json.loads(p.read_text())
    return out

def get_scope_for_target(target):
    scopes = load_all_scopes()
    parsed = urlparse(target if target.startswith("http") else "https://"+target)
    host = (parsed.hostname or target).lower()
    port = parsed.port or (443 if parsed.scheme=="https" else 80)

    # 1. Try IP CIDR match - HTB / THM
    try:
        ip = ipaddress.ip_address(host)
        for name, s in sorted(scopes.items(), key=lambda x: -max([int(c.split('/')[1]) for c in (x[1].get('match', {}).get('cidrs') or ['0/0'])])):
            for cidr in s.get("match", {}).get("cidrs", []):
                if ip in ipaddress.ip_network(cidr):
                    return s, f"{s['program']} - {s['mode']}"
    except ValueError: pass

    # 2. Try domain match - any program
    for name, s in scopes.items():
        m = s.get("match", {})
        if m.get("ports") and port not in m["ports"]: continue
        for d in [d.lower() for d in m.get("domains", [])]:
            if host == d or (d.startswith("*.") and host.endswith(d[1:])):
                return s, f"{s['program']} - {s['mode']}"

    # 3. Default = safe
    return None, "Unknown - SAFE_POC_ONLY by default"

def add_new_target(name, domains=None, cidrs=None, mode="SAFE_POC_ONLY"):
    """Add a new target without editing code"""
    data = {"program": name, "mode": mode, "match": {"domains": domains or [], "cidrs": cidrs or []}, "allowed": [], "forbidden": [], "rules": {}}
    pathlib.Path(f"ai_engine/scopes/{name}.json").write_text(json.dumps(data, indent=2))
    return f"Added {name} -> {mode}"

if __name__ == "__main__":
    for t in ["https://app.REDACTED_TARGET.com/login", "http://localhost:3000", "10.201.5.10"]:
        s, msg = get_scope_for_target(t)
        print(t, "->", msg)
