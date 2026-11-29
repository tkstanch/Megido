import re, json

# Scope model - stored in DB / session
# {
#   "program": "REDACTED_TARGET",
#   "in_scope": ["*.REDACTED_TARGET.com", "app.REDACTED_TARGET.com"],
#   "out_of_scope": ["*.REDACTED_TARGET.io", "api.REDACTED_TARGET.com/billing"],
#   "allowed": ["xss", "open_redirect", "idor", "headers"],
#   "forbidden": ["brute_force", "sqli_dump", "rce", "dos", "social_engineering"],
#   "rate_limit": "1 req/sec",
#   "notes": "No automated scanners, no access to other users data"
# }

def target_in_scope(target, scope):
    if not scope:
        return False, "No scope loaded - safe mode only"
    from urllib.parse import urlparse
    host = urlparse(target if target.startswith("http") else "https://"+target).hostname or target
    # Out of scope wins
    for pat in scope.get("out_of_scope", []):
        if match_host(host, pat):
            return False, f"OUT OF SCOPE: {host} matches {pat}"
    for pat in scope.get("in_scope", []):
        if match_host(host, pat):
            return True, f"In scope: {host} matches {pat}"
    return False, f"NOT IN SCOPE: {host} not listed in program scope"

def match_host(host, pattern):
    pattern = pattern.strip().lower()
    host = host.lower()
    if pattern.startswith("*."):
        return host.endswith(pattern[1:]) or host == pattern[2:]
    return host == pattern

def is_test_allowed(test_name, scope):
    if not scope:
        return False
    test = test_name.lower()
    for f in scope.get("forbidden", []):
        if f.lower() in test:
            return False, f"FORBIDDEN by scope: {f}"
    allowed = scope.get("allowed", [])
    if allowed:
        for a in allowed:
            if a.lower() in test or test in a.lower():
                return True, f"Allowed: {a}"
        return False, f"Not listed as allowed in scope: {test}"
    return True, "Allowed (no allowed-list restriction)"

def parse_scope_text(text):
    """Parse pasted HackerOne scope text into structured scope"""
    scope = {"in_scope": [], "out_of_scope": [], "allowed": [], "forbidden": [], "raw": text}
    # Very simple heuristic - you paste structured form in UI, this is fallback
    lines = text.splitlines()
    mode = None
    for line in lines:
        l = line.strip().lower()
        if "out of scope" in l or "out-of-scope" in l:
            mode = "out_of_scope"; continue
        if "in scope" in l:
            mode = "in_scope"; continue
        if "allowed" in l or "eligible" in l:
            mode = "allowed"; continue
        if "forbidden" in l or "not allowed" in l or "prohibited" in l:
            mode = "forbidden"; continue
        # Extract domains
        m = re.findall(r'(?:\*\.|https?://)?([a-z0-9\-\.]+\.[a-z]{2,})', line)
        if m and mode in ("in_scope", "out_of_scope"):
            for d in m:
                if d not in scope[mode]:
                    scope[mode].append(d)
    return scope
