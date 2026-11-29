import pathlib, sys
sys.path.insert(0, '/app')
sys.path.insert(0, '.')
from ai_engine.ai_core import MEGIDOAI

ai = MEGIDOAI()
up = pathlib.Path("ai_engine/uploads")
trained = ai.custom

# === BUG HUNTING GROUPS - all your videos sorted ===
GROUPS = {
    "01_XSS": ["xss", "cross site scripting"],
    "02_SQLi": ["sql injection", "sqli", "blind sql", "union", "boolean based", "error based", "ascii values", "database structure", "openrowset"],
    "03_LFI_RFI_XXE": ["lfi", "rfi", "file inclusion", "remote file", "local file", "php wrappers", "xxe"],
    "04_CSRF_SSRF_IDOR": ["csrf", "ssrf", "idor", "cross site request forgery", "parameter tamper", "cookie poison", "mass assignment", "hidden field", "insufficient access", "privilege elevation"],
    "05_RECON_ENUM": ["recon", "footprinting", "enumeration", "shodan", "google hacking", "nmap", "nessus", "banner grab", "fingerprint", "whois", "netcraft", "directory brute", "gobuster", "searchsploit", "crawling", "directory traversal"],
    "06_WEB_APP": ["web application", "owasp", "website hacking", "http fingerprint", "mirroring", "debug setting", "defacement", "web cache", "brute force", "automation", "burp", "output encoding", "untrusted data", "identity management"],
    "07_AUTH_PRIVESC": ["privilege escalation", "privilege", "escalating privileges", "password", "john the ripper", "samdump", "hashes", "salting", "kerberos", "keylogger", "credential harvester", "guessing methods", "kelogger"],
    "08_AD_CLOUD": ["active directory", "lateral movement", "aws", "cloud", "iaas", "paas", "saas", "shadow it", "hypervisor", "service hijacking", "edos"],
    "09_MALWARE_EXPLOIT": ["malware", "buffer overflow", "metasploit", "payload", "backdoor", "armitage", "msfvenom", "meterpreter", "pivoting", "evading anti virus", "steganography", "beast", "eip", "esp"],
    "10_SOCIAL_ENG": ["social engineering", "phishing", "scam", "identity theft", "human attack", "psychological", "cold call", "credential"],
    "11_MOBILE": ["android", "ios", "mobile", "blackberry", "dspoit", "bugtroid", "set toolkit"],
    "12_FORENSICS": ["forensic", "investigation", "image acquisition", "data recovery", "sumtools", "rahash", "libewf", "dd ", "dc3dd"],
    "13_CRYPTO_NETWORK": ["cryptography", "pgp", "dsa", "hashing", "ssh", "side chanel", "network", "osi model", "tcp", "udp", "wireshark", "tunneling", "botnet", "syn flood", "ddos"],
    "14_PYTHON_TOOLS": ["python", "tcp client", "udp client", "tcp server", "netcat", "wingide", "c++", "keylogger & trojan"],
    "15_DARKNET_BUGBOUNTY": ["bug bounty", "clickjacking", "dark net", "deep web", "blockchain", "market place", "earning money", "follow up", "reporting", "leakages"],
    "16_GENERAL": ["introduction", "basics", "copyright", "effective learning", "report writing", "information gathering", "vulnerability scanning", "penetration testing"],
}

# Build todo per group
for group_name, keywords in GROUPS.items():
    todo = []
    for f in sorted(up.iterdir()):
        if f.suffix.lower() != ".mp4": continue
        if f.name in trained: continue
        if any(k in f.name.lower() for k in keywords):
            # Avoid double-count: only if not already assigned to earlier group
            todo.append(f)
    if not todo:
        print(f"\n=== {group_name}: 0 remaining (done) ===")
        continue
    print(f"\n=== {group_name}: {len(todo)} videos ===")
    for f in todo:
        print(f"  [{group_name}] Training {f.name}...")
        try:
            # Tag with group so search_knowledge can find by group
            res = ai.train_from_video(str(f))
            # Re-tag: prepend group to last entry - learn() already saved, we append group tag
            print(f"    -> {res[:120]}")
            trained = ai.custom  # refresh
        except Exception as e:
            print(f"    FAILED {f.name}: {e}")

print(f"\n✅ ALL GROUPS DONE. CUSTOM size: {len(ai.custom)}")
