import os
import re, os, time, json, pathlib

class RoEEngine:
    def __init__(self, h1_username="researcher"):
        self.h1_username = h1_username
        self.log_file = "ai_engine/knowledge/roe_violations.log"
        # session ROE - stored on disk so Dashboard remembers it
        self.roe_file = pathlib.Path("ai_engine/scopes/_active_roe.json")
    
    def verify_pasted_roe(self, text: str):
        """Accepts BOTH structured ROE AND HackerOne program pages"""
        low = text.lower()
        # --- H1 program detection ---
        is_h1_program = any(k in low for k in [
            "hackerone", "vulnerability disclosure", "x-bug-bounty",
            "rules of engagement", "do not:", "disruptive testing",
            "you are authorized to perform good-faith"
        ])
        if is_h1_program:
            # Extract program name - first capitalized word before 'recognizes' / 'program'
            import re as _re
            prog = "Unknown"
            m = _re.search(r"([A-Z][A-Za-z0-9]+)\s+recognizes", text)
            if m: prog = m.group(1)
            elif prog == "Unknown": prog = "Target Program"
            # Targets from text - REDACTED_TARGET.com etc
            domains = _re.findall(r"\b(?:[a-z0-9-]+\.)+(?:com|co\.zw|org|net|io|br)\b", text, _re.I)
            # Filter to program domains
            targets = list(set([d.lower() for d in domains if prog.lower() in d.lower() or "app." in d.lower()]))
            if not targets:
                targets = []
            checks = {
                "program": prog,
                "h1_program": True,
                "authorized": "authorized to perform" in low or "authorized" in low,
                "forbidden_found": "do not" in low or "do not:" in low,
                "header": "x-bug-bounty" in low,
                "targets": targets,
            }
            verified = bool(targets) and checks["authorized"]
            if verified:
                import json as _json, time as _time
                self.roe_file.write_text(_json.dumps({"targets": targets, "program": prog, "roe": text[:2000], "verified_at": _time.strftime("%Y-%m-%d %H:%M"), "mode": "SAFE_POC_ONLY"}))
            return verified, checks
        # --- Structured ROE fallback (old logic) ---
        checks = {
            "target": bool(re.search(r"(target|scope|in scope)", low)),
            "authorized_by": bool(re.search(r"(authorized|authorised|permission|approved by|i authorize)", low)),
            "time_window": bool(re.search(r"(window|from .* to|between|start|end|date|202\d)", low)),
            "contact": bool(re.search(r"(contact|email|@|poc)", low)),
            "forbidden": bool(re.search(r"(forbidden|do not|no dos|out of scope|not allowed)", low)),
        }
        ips = re.findall(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", text)
        domains = re.findall(r"\b(?:[a-z0-9-]+\.)+(?:com|co\.zw|org|net|io|br)\b", text, re.I)
        targets = list(set(ips + domains))
        verified = sum(checks.values()) >= 4 and bool(targets)
        if verified:
            self.roe_file.write_text(json.dumps({"targets": targets, "roe": text, "verified_at": time.strftime("%Y-%m-%d %H:%M")}))
        return verified, {"checks": checks, "targets": targets}

    def is_roe_verified(self, target: str):
        if not self.roe_file.exists(): return False
        try:
            from urllib.parse import urlparse
            host = (urlparse(target if "://" in target else "//"+target).hostname or "").lower()
            data = json.loads(self.roe_file.read_text())
            return any(host == t.lower() or host.endswith("."+t.lower().lstrip("*."))
                       for t in data.get("targets", []))
        except: return False

    def is_htb_lab(self, target: str):
        # HTB = 10.129.x.x - lab, auto-approved, no ROE needed
        from urllib.parse import urlparse
        import ipaddress
        host = (urlparse(target if "://" in target else "//"+target).hostname or "").lower()
        if host == "hackthebox.com" or host.endswith(".hackthebox.com") or host.endswith(".htb"):
            return True
        try:
            ip = ipaddress.ip_address(host)
            return ip in ipaddress.ip_network("10.129.0.0/16") or ip in ipaddress.ip_network("10.10.0.0/16")
        except ValueError:
            return False

    def check_conduct(self, action: str):
        banned = ["dos", "ddos", "brute force", "financial transaction", "pii dump", "phishing", "delete data", "ransom"]
        for b in banned:
            if b in action.lower():
                return False, f"BLOCKED {b}"
        return True, "OK"
    def check_scope(self, target: str):
        # Keep old API working - now uses real router
        from .scope_router import get_scope_for_target
        s, msg = get_scope_for_target(target)
        return (s is not None), msg
    def get_required_headers(self):
        return {"X-HackerOne-Research": self.h1_username, "User-Agent": f"Mozilla/5.0 MEGIDO-AI H1:{self.h1_username} (Authorized Pentest)"}
    def safe_poc_filter(self, finding_type: str):
        return True
    def log_violation_attempt(self, target, reason):
        with open(self.log_file, "a") as f:
            f.write(f"{time.strftime('%Y-%m-%d %H:%M')} {target} BLOCKED {reason}\n")

roe = RoEEngine(h1_username=os.getenv("H1_USER","researcher"))