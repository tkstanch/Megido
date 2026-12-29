from django.conf import settings
import json, re
from django.db.models import Q
from .models import BookKnowledge

class MegidoAI:
    def __init__(self):
        self.model = getattr(settings, 'AI_MODEL', 'megido-ai:v3')
    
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
        _ctx = "\n".join(retrieve(question)) or context_text
        _prompt = f"App: {app}\nVuln type: {vuln_type}\nRetrieved from books/video notes (may be irrelevant, cite source tag if used, say if they do not answer):\n{_ctx}\n\nQuestion: {question}\nAnswer what to do next, step by step."
        _ans, _err = ask_llm(user, _prompt)
        if _ans:
            return _ans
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
