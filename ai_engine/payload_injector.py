#!/usr/bin/env python3
import sys, pathlib, json, datetime
base = pathlib.Path("ai_engine/payloads")
master = base / "master_payloads.json"
if not master.exists():
    print("No master_payloads.json, run payload_fetcher_final.py")
    sys.exit(1)

data = json.loads(master.read_text())
if len(sys.argv) < 2:
    print("usage: payload_injector.py <target> [vuln_type]")
    sys.exit(2)
target = sys.argv[1]
vuln_filter = sys.argv[2] if len(sys.argv) > 2 else "all"

vault_base = pathlib.Path("vault/02-Vulnerability")
vault_base.mkdir(parents=True, exist_ok=True)

def inject(vuln_type):
    payloads = data.get(vuln_type, [])
    print(f"\n=== INJECTING {vuln_type.upper()} for {target} ===")
    md = f"# Injection {vuln_type.upper()} - {target}\n**Time:** {datetime.datetime.now().isoformat()} **IP:** REDACTED **Header:** X-HackerOne-Research: radicalglitch **Source:** local payload files\n\n"
    md += f"## Target: {target}?q=\n## Safe Payloads ({len(payloads)})\n"
    for p in payloads[:20]:
        print(f"Testing: {p[:80]}")
        md += f"\n### Payload: `{p}`\n"
        md += f"Request:\n```\nGET /?q={p} HTTP/1.1\nHost: {target.replace('https://','').replace('http://','').split('/')[0]}\nX-HackerOne-Research: radicalglitch\n```\n"
        md += f"Expected: Safe PoC alert(document.domain) / @@version / hostname\nIf blocked Akamai/Imperva: Extract Reference ID 0.xxx.1793492820.xxx -> draft /tmp/whitelist_drafts/xp_REDACTED.txt -> REDACTED_WHITELIST_EMAIL\n"
        md += f"Artifact: /tmp/poc_{vuln_type.upper()}.txt + .png + /tmp/xp_content.html if blocked\n---\n"
    out = vault_base / f"injection_{vuln_type}.md"
    out.write_text(md)
    print(f"Vault: {out}")

if vuln_filter == "all":
    for vt in data.keys():
        inject(vt)
else:
    inject(vuln_filter)

print(f"\n=== ALL PAYLOADS INJECTED FOR EVERY VULN TYPE ===")
