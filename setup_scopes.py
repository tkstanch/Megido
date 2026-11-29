import json, pathlib
pathlib.Path("ai_engine/scopes").mkdir(parents=True, exist_ok=True)

scopes = {
  "REDACTED_TARGET": {
    "program": "REDACTED_TARGET", "platform": "HackerOne", "mode": "SAFE_POC_ONLY",
    "match": {"domains": ["app.REDACTED_TARGET.com","api.REDACTED_TARGET.com","www.REDACTED_TARGET.com"]},
    "allowed": ["headers_check","minimal_poc","open_redirect_poc","xss_poc_own_account"],
    "forbidden": ["mass_scan","dos","brute_force","sqli_dump","upload_shell","rce","exfiltrate","social_engineering"],
    "rules": {"rate_limit": "1 req/sec", "header": "X-BUG-BOUNTY: radicalglitch", "account": "own only"}
  },
  "htb": {
    "program": "HackTheBox", "platform": "HTB", "mode": "FULL_EXPLOIT_ALLOWED",
    "match": {"cidrs": ["10.129.0.0/16","10.10.0.0/16"]},
    "allowed": ["nmap","gobuster","nuclei","sqli_dump","xss_auto","lfi","rce_poc","privesc_check","full_exploit"],
    "forbidden": ["attack_other_users_machines"],
    "rules": {"note": "Only YOUR spawned machine"}
  },
  "thm": {
    "program": "TryHackMe", "platform": "THM", "mode": "FULL_EXPLOIT_ALLOWED",
    "match": {"cidrs": ["10.0.0.0/8"]},
    "allowed": ["nmap","gobuster","sqli_dump","rce_poc","privesc_check","full_exploit"],
    "forbidden": ["attack_other_users_machines"],
    "rules": {"note": "Only YOUR THM machine"}
  },
  "localhost": {
    "program": "Local Lab", "platform": "Local", "mode": "FULL_EXPLOIT_ALLOWED",
    "match": {"domains": ["localhost","127.0.0.1"], "ports": [3000, 80, 8080, 8888]},
    "allowed": ["full_exploit"],
    "forbidden": [],
    "rules": {"note": "Juice Shop / DVWA / your own apps"}
  },
  "juice-shop": {
    "program": "Juice Shop", "platform": "Local", "mode": "FULL_EXPLOIT_ALLOWED",
    "match": {"domains": ["localhost"], "ports": [3000]},
    "allowed": ["full_exploit"], "forbidden": [], "rules": {}
  },
  "dvwa": {
    "program": "DVWA", "platform": "Local", "mode": "FULL_EXPLOIT_ALLOWED",
    "match": {"domains": ["localhost"], "ports": [80, 8080]},
    "allowed": ["full_exploit"], "forbidden": [], "rules": {}
  }
}

for name, data in scopes.items():
    pathlib.Path(f"ai_engine/scopes/{name}.json").write_text(json.dumps(data, indent=2))

# Registry
pathlib.Path("ai_engine/scopes/registry.json").write_text(json.dumps({"programs": list(scopes.keys())}, indent=2))
print("Created:", list(scopes.keys()))
