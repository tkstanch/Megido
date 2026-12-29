import requests, pathlib, json, datetime, time, re
HEADERS = {"User-Agent": "MEGIDO-AI/3.0 radicalglitch", "X-HackerOne-Research": "radicalglitch"}
BASE = pathlib.Path("ai_engine/payloads")

VERIFIED_WORKING = {
    "xss": [
        "https://raw.githubusercontent.com/swisskyrepo/PayloadsAllTheThings/master/XSS%20Injection/README.md",
        "https://raw.githubusercontent.com/danielmiessler/SecLists/master/Fuzzing/XSS/XSS-Jhaddix.txt",
        "https://raw.githubusercontent.com/danielmiessler/SecLists/master/Fuzzing/XSS/XSS-BruteLogic.txt",
    ],
    "sqli": [
        "https://raw.githubusercontent.com/swisskyrepo/PayloadsAllTheThings/master/SQL%20Injection/README.md",
        "https://raw.githubusercontent.com/danielmiessler/SecLists/master/Fuzzing/SQLi/Generic-SQLi.txt",
        "https://raw.githubusercontent.com/danielmiessler/SecLists/master/Fuzzing/SQLi/MySQL.fuzzdb.txt",
    ],
    "ssrf": [
        "https://raw.githubusercontent.com/swisskyrepo/PayloadsAllTheThings/master/Server%20Side%20Request%20Forgery/README.md",
        "https://raw.githubusercontent.com/danielmiessler/SecLists/master/Fuzzing/SSRF/SSRF-Url-List.txt",
    ],
    "ssti": [
        "https://raw.githubusercontent.com/swisskyrepo/PayloadsAllTheThings/master/Server%20Side%20Template%20Injection/README.md",
    ],
    "idor": [
        "https://raw.githubusercontent.com/swisskyrepo/PayloadsAllTheThings/master/Insecure%20Direct%20Object%20References/README.md",
    ],
    "openredirect": [
        "https://raw.githubusercontent.com/swisskyrepo/PayloadsAllTheThings/master/Open%20Redirect/README.md",
        "https://raw.githubusercontent.com/danielmiessler/SecLists/master/Fuzzing/LFI/LFI-Jhaddix.txt"
    ],
    "waf_bypass": [
        "https://raw.githubusercontent.com/swisskyrepo/PayloadsAllTheThings/master/WAF%20Bypass/README.md",
        "https://raw.githubusercontent.com/danielmiessler/SecLists/master/Fuzzing/XSS/XSS-WAF-Bypass.txt"
    ]
}

def fetch(url, dest):
    try:
        r = requests.get(url, headers=HEADERS, timeout=15)
        r.raise_for_status()
        dest.write_text(r.text[:50000])
        print(f"OK {url.split('/')[-1]} {len(r.text)} bytes -> {dest}")
        time.sleep(0.5)
        return r.text
    except Exception as e:
        print(f"FAIL {url}: {e}")
        return ""

# Fetch
for vuln, urls in VERIFIED_WORKING.items():
    raw_dir = BASE / "raw" / vuln
    raw_dir.mkdir(parents=True, exist_ok=True)
    for i, url in enumerate(urls):
        dest = raw_dir / f"{i}_{url.split('/')[-1][:40]}.txt"
        if not dest.exists() or dest.stat().st_size < 100:
            fetch(url, dest)

print("\n=== REBUILD MASTER PAYLOADS FROM ALL RAW ===")
master = {}
for vuln in VERIFIED_WORKING.keys():
    raw_dir = BASE / "raw" / vuln
    safe = []
    # Load existing built json if exists
    json_path = BASE / f"{vuln}.json"
    if json_path.exists():
        try:
            existing = json.loads(json_path.read_text())
            safe = existing.get("safe_payloads", [])
        except:
            safe = []
    # Add extra from raw SecLists (filter safe only)
    for f in raw_dir.glob("*.txt"):
        txt = f.read_text()
        if vuln == "xss":
            # Extract safe XSS lines with alert(document.domain) or safe tags
            lines = [l.strip() for l in txt.split("\n") if "<" in l and ">" in l and len(l) < 200][:20]
            for l in lines:
                if "document.cookie" not in l.lower() and "eval(" not in l.lower():
                    # Convert to safe version with document.domain
                    safe.append(l.replace("alert(1)", "alert(document.domain)").replace("alert('XSS')", "alert(document.domain)")[:200])
        elif vuln == "sqli":
            lines = [l.strip() for l in txt.split("\n") if len(l) < 100 and ("SELECT" in l or "UNION" in l or "SLEEP" in l)][:20]
            safe.extend(lines)
    
    safe = list(dict.fromkeys(safe))[:60]  # dedup, limit
    master[vuln] = safe
    (BASE / f"{vuln}.json").write_text(json.dumps({"type": vuln, "updated": datetime.datetime.now().isoformat(), "sources": VERIFIED_WORKING[vuln], "safe_payloads": safe}, indent=2))
    print(f"{vuln}: {len(safe)} payloads")

(BASE / "master_payloads.json").write_text(json.dumps(master, indent=2))
print(f"\nMASTER: {BASE / 'master_payloads.json'}")

# Update vault
vault_md = "# MEGIDO Payload Library - Verified Links + Books - Updated\n**RoE:** Safe PoC only, X-HackerOne-Research: radicalglitch, IP REDACTED\n\n"
for vuln, payloads in master.items():
    vault_md += f"\n## {vuln.upper()} ({len(payloads)} payloads) - Sources: {VERIFIED_WORKING[vuln][0]}\n"
    for p in payloads[:20]:
        vault_md += f"- `{p[:150]}`\n"
pathlib.Path("vault/06-Compare-Tools/payloads.md").write_text(vault_md)
print("Vault payloads.md updated")

# Train MEGIDO
import sys, os
sys.path.insert(0, '.')
os.environ.setdefault('DJANGO_SETTINGS_MODULE', 'megido_security.settings')
import django
django.setup()
from ai_engine.ai_core import ai_engine
for vuln, payloads in master.items():
    ai_engine.learn(f"PAYLOAD LIBRARY V2 {vuln.upper()} SOURCE LINKS: {', '.join(VERIFIED_WORKING[vuln][:2])}. Safe payloads count {len(payloads)}: {', '.join(payloads[:5])}. All safe, no destruction, RoE X-HackerOne-Research radicalglitch IP REDACTED rate limit 1 req/sec Reference ID handling Akamai Imperva whitelist REDACTED_WHITELIST_EMAIL. Built from local book files + SecLists + PayloadsAllTheThings")
print("MEGIDO V2 payload library trained")
