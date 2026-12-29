"""LLM agent: retrieves from books/videos notes, chooses allowlisted tools,
executes, observes, repeats. Owner uses local model, others own provider."""
import json, re, pathlib
from urllib.parse import urlparse
from .provider import ask_llm
from .roe_engine import RoEEngine
from . import tools as T

TOOLS = {
 'nmap': ('Port/service scan of host', lambda a: T.nmap_scan(a)),
 'nmap_vuln': ('Nmap vuln scripts', lambda a: T.nmap_vuln(a)),
 'whatweb': ('Fingerprint web tech (URL)', lambda a: T.whatweb_scan(a)),
 'gobuster': ('Directory brute force (URL)', lambda a: T.gobuster_scan(a)),
 'nuclei': ('Nuclei templates (URL)', lambda a: T.nuclei_scan(a)),
 'nikto': ('Nikto web scan (URL)', lambda a: T.nikto_scan(a)),
 'sslscan': ('TLS scan of host', lambda a: T.ssl_scan(a)),
 'sqlmap_poc': ('SQLMap level1/risk1 PoC (URL with param)', lambda a: T.sqlmap_poc(a)),
}

def retrieve(query, limit=6):
    """Keyword retrieval over BookKnowledge + custom_trainings (video/book notes)."""
    words = [w for w in re.split(r'[^a-z0-9]+', query.lower()) if len(w) > 3][:8]
    out = []
    try:
        from django.db.models import Q
        from .models import BookKnowledge
        q = Q()
        for w in words:
            q |= Q(content__icontains=w) | Q(title__icontains=w)
        for b in BookKnowledge.objects.filter(q)[:30]:
            score = sum((b.title + b.content).lower().count(w) for w in words)
            out.append((score, f"[book: {b.title[:80]}] {b.content[:600]}"))
    except Exception:
        pass
    f = pathlib.Path(__file__).parent / 'knowledge' / 'custom_trainings.txt'
    if f.exists() and words:
        for line in f.read_text(errors='ignore').splitlines():
            if len(line) > 40:
                score = sum(line.lower().count(w) for w in words)
                if score:
                    out.append((score, f"[notes/videos] {line[:600]}"))
    out.sort(key=lambda x: -x[0])
    seen, res = set(), []
    for _, t in out:
        if t[:60] not in seen:
            seen.add(t[:60]); res.append(t)
        if len(res) >= limit:
            break
    return res

def _host(target):
    t = target if '://' in target else '//' + target
    return (urlparse(t).hostname or '').lower()

def _authorized(target):
    roe = RoEEngine()
    h = _host(target)
    if roe.is_htb_lab(target) or roe.is_roe_verified(h) or roe.is_roe_verified(target):
        return True
    return bool(re.match(r'^(10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.)', h))  # own lab LAN

def run_agent(user, goal, target=None, max_steps=6):
    log = []
    ctx = retrieve(goal + ' ' + (target or ''))
    if ctx:
        log.append('Retrieved:\n' + '\n'.join(c[:160] for c in ctx))
    history = ''
    for step in range(1, max_steps + 1):
        prompt = f"""Goal: {goal}
Target: {target or 'none (question only)'}
Retrieved from user's books/video notes (cite source tag if used, may be irrelevant):
{chr(10).join(ctx) or 'none'}

Tools: {json.dumps({k: v[0] for k, v in TOOLS.items()})}
History of tool results:
{history or 'none yet'}

Reply with ONLY one JSON object, no markdown:
{{"action":"tool","tool":"nmap","arg":"<host or url>","reason":"why"}}
or {{"action":"final","answer":"what to do next / answer, grounded in retrieved text and tool results; say what is unconfirmed"}}
Rules: one tool at a time; start with nmap/whatweb for a new target; never invent tool output; if no target or question only, use final."""
        ans, err = ask_llm(user, prompt)
        if err:
            return err + ('\n\n' + '\n'.join(log) if log else '')
        m = re.search(r'\{.*\}', ans or '', re.S)
        try:
            act = json.loads(m.group(0)) if m else {}
        except Exception:
            act = {}
        if act.get('action') != 'tool':
            return (act.get('answer') or ans) + ('\n\n---\n' + '\n'.join(log) if log else '')
        tool, arg = act.get('tool'), str(act.get('arg') or target or '')
        if tool not in TOOLS:
            history += f"\nStep {step}: rejected unknown tool {tool}"
            continue
        if not target or _host(arg) != _host(target):
            history += f"\nStep {step}: rejected {tool} {arg}: outside authorized target {target}"
            log.append(f"Blocked out-of-scope tool call: {tool} {arg}")
            continue
        if not _authorized(target):
            return f"ROE REQUIRED before executing tools on {target}. Paste RoE first. (HTB 10.129.x and private lab LAN are auto-approved.)\n\n" + '\n'.join(log)
        log.append(f"Step {step}: {tool} {arg} - {act.get('reason','')}")
        try:
            res = TOOLS[tool][1](arg)
            out = res.get('output') or res.get('error') or str(res)
        except Exception as e:
            out = f'ERROR: {e}'
        history += f"\nStep {step} {tool} {arg}:\n{out[:3000]}"
        log.append(out[:1500])
    # out of steps: summarise
    ans, err = ask_llm(user, f"Goal: {goal}\nTarget: {target}\nTool history:\n{history}\nGive findings so far and the single next step. Do not invent output.")
    return (ans or err or 'Step limit reached.') + '\n\n---\n' + '\n'.join(log)
