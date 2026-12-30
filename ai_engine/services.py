from django.conf import settings
import json, re
from django.db.models import Q
from .models import BookKnowledge

class MegidoAI:
    def __init__(self):
        self.model = getattr(settings, 'AI_MODEL', 'megido-ai:v5')
    
    def _get_context_from_books(self, query, limit=3):
        STOP = {"what","is","the","how","to","for","and","with","your","you","can","this","that","from","are","why","when","where","does","do","test","pentest","scan","target","http","https","www","com","login","php"}
        keywords = [k for k in re.split(r'[^a-z0-9]+', query.lower()) if len(k)>2 and k not in STOP]
        if not keywords:
            keywords = [k for k in query.lower().split() if len(k)>2]
        if not keywords:
            return []
        q = Q()
        for k in keywords:
            q |= Q(content__icontains=k) | Q(title__icontains=k)
        # Get 50 candidates from DB, then score in Python for relevance
        candidates = list(BookKnowledge.objects.filter(q)[:50])
        scored = []
        for b in candidates:
            text = (b.title + " " + b.content).lower()
            score = sum(text.count(k) * (3 if len(k)>4 else 1) for k in keywords)
            if b.title.lower().count(keywords[0])>0:
                score += 5
            scored.append((score, b))
        scored.sort(key=lambda x: x[0], reverse=True)
        return [b for _, b in scored[:limit]]

    def _extract_target(self, text):
        m = re.search(r'(https?://[^\s]+|(?:[a-z0-9-]+\.)+[a-z]{2,})', text, re.I)
        return m.group(1) if m else None

    def ask(self, app, question, vuln_type="general", user=None):
        target = self._extract_target(question)
        q_lower = question.lower()
        context_books = self._get_context_from_books(question, 3)
        context_text = "\n".join([f"- {b.title[:60]}: {b.content[:200]}..." for b in context_books])

        # PENTEST INTENT
        if any(w in q_lower for w in ["pentest", "penetration", "hack this", "scan target", "test target"]):
            if not target:
                return f"""[{self.model}] 🎯 **Pentest Mode Activated**

I need a target. Tell me like:
- `pentest https://example.com`
- `scan target.com`
- `perform recon on 192.168.1.0/24`

**MEGIDO Workflow I will run:**
1. **Recon** (`/recon/`) - subdomains, whois, fingerprint
2. **Scanner** (`/scanner/`) - vuln scan, XSS/SQLi/SSRF
3. **Mapper** (`/mapper/`) - sitemap, crawl
4. **Proxy** (`/proxy/`) - intercept traffic
5. **Report** (`/data_tracer/`) - full report

📚 I have {BookKnowledge.objects.count()} books loaded for reference.

Just paste your target!"""

            # Has target - give actionable plan
            return f"""[{self.model}] 🚀 **Starting Pentest for {target}**

**Immediate Actions - Click to run:**

1. **Recon:** Go to /recon/create_project/ -> Create project `{target}` -> Run subdomains + fingerprint
2. **Scan:** Go to /scanner/ -> New Scan -> {target} -> Enable XSS, SQLi, SSRF, LFI
3. **Map:** Go to /mapper/ -> Crawl {target}
4. **Proxy:** Enable proxy at /proxy/dashboard/ to capture traffic

**AI Analysis from books:**
{context_text}

**What I predict for {target}:**
- Check WAF: Try `curl -I {target}` - look for Cloudflare/Akamai
- XSS: Test params with `<svg/onload=alert(1)>`
- SQLi: Test with `' OR 1=1--`
- SSRF: Test with `http://169.254.169.254` if cloud

**Want me to auto-create the recon project?** Say: `yes create project for {target}`

Model: {self.model}"""

        # OTHER INTENTS: real LLM (owner=local megido-ai, others=own provider)
        from .provider import ask_llm
        from .agent_loop import retrieve
        _ctx = ""
        _sys = ("You are a defensive security reviewer writing a remediation report for a lab application the user owns. "
                "Use ONLY the finding given. Never invent endpoints, requests, parameters or results not stated. Answer ONLY: [TYPE] repeat the vulnerability type name exactly, then why it fits the finding, [EVIDENCE] evidence already observed, "
                "Do NOT write [FIX], [VERIFY] or [NEXT]. Stop after [EVIDENCE].")
        _names={'sqli':'SQL Injection','ssrf':'Server-Side Request Forgery','idor':'Insecure Direct Object Reference (broken object-level authorization)','csrf':'Cross-Site Request Forgery','xss':'Cross-Site Scripting','xxe':'XML External Entity','lfi':'Local File Inclusion','rce':'Remote Code Execution'}
        _fixes={'xss':'Context-aware output encoding on render (framework autoescaping, escape user data, never mark user input safe/raw HTML). Input validation allowlist as secondary. CSP as defense in depth only. URL encoding alone is NOT the fix.','sqli':'Parameterized queries / prepared statements for every query. ORM bound parameters. Least privilege DB account. Input validation secondary. Escaping or blocklists alone are NOT the fix.','ssrf':'Allowlist of permitted hosts/schemes, resolve and block private/link-local/metadata IPs, disable redirects to unvalidated hosts, egress filtering.','idor':'Server-side authorization check on every object access: verify the object belongs to the current user/tenant. Unguessable IDs alone are NOT the fix.','csrf':'Anti-CSRF tokens on state-changing requests plus SameSite cookies.','xxe':'Disable DTDs/external entities in the XML parser.','lfi':'Never pass user input as a file path. Allowlist/map IDs to fixed files, canonicalize and confine to base directory.','rce':'Never pass user input to a shell/eval. Use safe APIs with argument arrays and allowlists.'}
        if vuln_type.lower() in ('general',''):
            for _k,_ws in [('sqli',('sql injection','sqli')),('xss',('xss','cross-site scripting','cross site scripting')),('ssrf',('ssrf','server-side request forgery')),('idor',('idor','insecure direct object')),('csrf',('csrf','cross-site request forgery')),('xxe',('xxe','xml external')),('lfi',('lfi','local file inclusion','path traversal')),('rce',('rce','remote code execution','command injection'))]:
                if any(_w in q_lower for _w in _ws): vuln_type=_k; break
        _fix=_fixes.get(vuln_type.lower(),'')
        _prompt = "Vulnerability type: " + _names.get(vuln_type.lower(),vuln_type) + chr(10) + "Finding in my lab app: " + question
        _ans, _err = ask_llm(user, _prompt, system=_sys)
        if _ans:
            import re as _re
            _ans=_re.split(r'\[(?:FIX|VERIFY|NEXT)\]',_ans)[0].strip()
            _verify={'xss':'Resubmit the same payload in the same parameter. Pass: it renders as inert text (encoded entities in page source), no script executes.','sqli':'Resubmit the same payload. Pass: treated as a literal value, no error, no extra rows, no boolean/time difference.','ssrf':'Resubmit the same URL. Pass: request blocked before egress, no internal response returned.','idor':'Repeat the same request as a different user. Pass: 403/404 and no object data returned.','csrf':'Repeat the state-changing request without a valid token. Pass: rejected, no state change.','xxe':'Resubmit the same XML. Pass: external entity not resolved, no file/SSRF content returned.','lfi':'Resubmit the same path. Pass: blocked or 404, no file contents returned.','rce':'Resubmit the same input. Pass: treated as data, no command output or side effect.'}.get(vuln_type.lower(),'Retest the same input. Pass: blocked/inert, no vulnerable behaviour.')
            _name=_names.get(vuln_type.lower(),vuln_type)
            _why=_re.split(r'\[?EVIDENCE\]?\s*:?',_ans,flags=_re.I)[0].strip()
            _why=_re.sub(r'^\[?TYPE\]?\s*:?\s*','',_why,flags=_re.I)
            _why=_why[len(_name):].lstrip(' ,:\n') if _why.lower().startswith(_name.lower()) else _why
            return f"[TYPE] {_name}\n{_why}\n\n[EVIDENCE] {_re.sub(r"^explain this finding:\s*","",question,flags=_re.I).split(" Impact and fix?")[0]}\n\n[FIX] {_fix}\n\n[VERIFY] {_verify}\n\n[NEXT] Re-run the Megido scanner check for this finding and confirm it no longer flags."
        if _err and ('Login required' in _err or 'No AI provider' in _err or 'owner-only' in _err or 'AI settings' in _err):
            return _err
        # provider unreachable: fall through to canned, labelled below
        if "xss" in q_lower:
            return f"[offline canned answer, AI unreachable: {_err}]\n[XSS Expert]\n📚 {context_text}\n\n💉 XSS PoC:\n1. `<svg/onload=alert(document.domain)>`\n2. Bypass: `<img src=x onerror=alert`1`>`\n3. WAF bypass: `<svg%0Aonload%3Dalert%2F1%2F>\nFor {target or 'your target'} test param `q`, `search`, `id`. Generate GIF at /bypasser/"

        if "sqli" in q_lower or "sql injection" in q_lower:
            return f"[offline canned answer, AI unreachable: {_err}]\n[SQLi Expert]\n📚 {context_text}\n\n💉 SQLi:\n- `' OR 1=1--`\n- `UNION SELECT 1,2,3,@@version`\n- WAF bypass: `/*comment*/`, `/*!50000SELECT*/`\nTest at {target or 'target'} with sql_attacker app."

        if target:
            return f"[{self.model}] Target detected: {target}\n📚 {context_text}\n\nSay `pentest {target}` and I'll build full workflow."

        # Fallback - no longer generic
        return f"""[{self.model} - {app}]
👋 Hi! I'm your pentest copilot with {BookKnowledge.objects.count()} books.

**Try:**
- `pentest example.com`
- `how to bypass WAF for XSS?`
- `explain SSRF to RCE`
- `scan 192.168.1.1`

📚 Top context:
{context_text}
"""

megido_ai = MegidoAI()
