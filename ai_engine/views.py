from django.http import JsonResponse, HttpResponse
from django.views.decorators.csrf import csrf_exempt
import json, pathlib

# === AUTO-LEARN FROM CHAT - Megido learns from every message ===
def auto_learn_from_chat(user_msg, ai_answer, target="chat"):
    try:
        if not user_msg or len(user_msg.strip()) < 3:
            return
        from ai_engine.learn import learn_from_result, learn_from_session
        # === EXPLICIT LEARN: "learn this:" / "remember this:" / "save this:" ===
        _low = user_msg.lower().strip()
        _explicit = None
        for _prefix in ("learn this:", "learn this", "remember this:", "remember this", "save this:", "save this", "note this:", "remember:", "learn:"):
            if _low.startswith(_prefix):
                _explicit = user_msg[len(_prefix):].strip()
                break
        if _explicit:
            # Save as high-confidence lesson, no pattern matching needed
            from ai_engine.memory import add_lesson
            # pattern name = first 60 chars, generic - no hardcoded names
            _name = _explicit[:60]
            add_lesson(_name, _explicit, "chat_explicit", next_action="", confidence=1.0)
            # Also log it in normal history
            learn_from_result(target=target, technique=_explicit[:200], output=f"EXPLICIT LEARN: {_explicit}", success=True)
            print(f"[explicit-learn] saved: {_name}")
            return
        # === EXPLICIT LEARN: "learn this:" / "remember this:" / "save this:" ===
        _low = user_msg.lower().strip()
        _explicit = None
        for _prefix in ("learn this:", "learn this", "remember this:", "remember this", "save this:", "save this", "note this:", "remember:", "learn:"):
            if _low.startswith(_prefix):
                _explicit = user_msg[len(_prefix):].strip()
                break
        if _explicit:
            # Save as high-confidence lesson, no pattern matching needed
            from ai_engine.memory import add_lesson
            # pattern name = first 60 chars, generic - no hardcoded names
            _name = _explicit[:60]
            add_lesson(_name, _explicit, "chat_explicit", next_action="", confidence=1.0)
            # Also log it in normal history
            learn_from_result(target=target, technique=_explicit[:200], output=f"EXPLICIT LEARN: {_explicit}", success=True)
            print(f"[explicit-learn] saved: {_name}")
            return
        # If user pasted a long log/session, learn it line-by-line
        if len(user_msg) > 500 or user_msg.count("\n") > 5:
            learn_from_session(target, user_msg)
        # Always learn Q + A as one lesson - no hardcoded names/targets
        learn_from_result(
            target=target,
            technique=user_msg[:200],
            output=f"Q: {user_msg[:500]}\nA: {str(ai_answer)[:1000]}",
            success=True
        )
    except Exception as e:
        print(f"[auto-learn-chat] failed: {e}")



def dashboard(request):
    # Try template first, fallback to inline
    try:
        tpl = pathlib.Path(__file__).parent / "templates" / "ai_engine" / "dashboard.html"
        if tpl.exists():
            html = tpl.read_text()
            return HttpResponse(html)
    except:
        pass
    
    # Inline fallback - guaranteed to show
    html = """
<!DOCTYPE html>
<html><head><title>MEGIDO - researcher</title>
<meta name="viewport" content="width=device-width, initial-scale=1">
<style>
body{font-family:monospace;background:#0a0a0a;color:#00ff88;padding:15px}
.card{border:1px solid #00ff88;padding:15px;margin:10px 0;background:#111}
input,select,button{padding:12px;margin:5px;background:#000;color:#00ff88;border:1px solid #00ff88;width:95%}
button{cursor:pointer;background:#00ff88;color:#000;font-weight:bold}
pre{white-space:pre-wrap;background:#000;padding:10px;border:1px solid #333;overflow:auto;max-height:400px}
.badge{padding:3px 8px;background:#00ff88;color:#000}
</style></head><body>
<h1>🤖 MEGIDO AI - H1: researcher</h1>
<div class="card">
<h3>🎯 Auto Pentest + Auto Ref ID + Auto IP</h3>
<input id="target" value="" placeholder="https://target.example/">
<select id="company"><option value="xp">XP Inc.</option><option value="nubank">Nubank</option><option value="generic">Generic</option></select>
<input id="proxy" placeholder="Proxy optional">
<button onclick="runPentest()">RUN AUTO PENTEST</button>
<div id="pentest_result"><pre>Idle...</pre></div>
</div>
<div class="card">
<h3>📧 Auto Whitelist Draft</h3>
<p>IP: <span id="real_ip" class="badge">detecting...</span> | Ref: <span id="ref_id" class="badge">-</span></p>
<input id="custom_email" placeholder="Custom security email">
<button onclick="genWhitelist()">GENERATE WHITELIST EMAIL</button>
<div id="whitelist_result"><pre>Click generate...</pre></div>
<button onclick="copyEmail()">COPY EMAIL</button>
</div>
<div class="card">
<h3>🏢 Add New Company</h3>
<input id="new_id" placeholder="id e.g. mercado">
<input id="new_name" placeholder="Name">
<input id="new_email" placeholder="security email">
<input id="new_target" placeholder="https://...">
<button onclick="addCompany()">ADD COMPANY</button>
<div id="company_result"><pre></pre></div>
</div>
<script>
let lastEmail="";
fetch('https://api.ipify.org?format=json').then(r=>r.json()).then(d=>{
 document.getElementById('real_ip').innerText=d.ip;
}).catch(()=>{document.getElementById('real_ip').innerText='REDACTED'});
async function runPentest(){
 const target=document.getElementById('target').value;
 const company=document.getElementById('company').value;
 const proxy=document.getElementById('proxy').value;
 document.getElementById('pentest_result').innerHTML='<pre>Running + extracting Ref ID...</pre>';
 const res=await fetch('/ai_engine/api/auto_pentest/',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({target,company,proxy})});
 const data=await res.json();
 document.getElementById('pentest_result').innerHTML='<pre>'+JSON.stringify(data,null,2)+'</pre>';
 if(data.reference_id) document.getElementById('ref_id').innerText=data.reference_id;
 if(data.whitelist_draft){lastEmail=data.whitelist_draft;document.getElementById('whitelist_result').innerHTML='<pre>'+data.whitelist_draft+'</pre>';}
}
async function genWhitelist(){
 const company=document.getElementById('company').value;
 const target=document.getElementById('target').value;
 const ref=document.getElementById('ref_id').innerText;
 const ip=document.getElementById('real_ip').innerText;
 const custom_email=document.getElementById('custom_email').value;
 const res=await fetch('/ai_engine/api/whitelist/',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({company,target,reference_id:ref,ip:ip,custom_email:custom_email})});
 const data=await res.json();
 lastEmail=data.email;
 document.getElementById('whitelist_result').innerHTML='<pre>'+data.email+'</pre>';
}
async function addCompany(){
 const id=document.getElementById('new_id').value;
 const name=document.getElementById('new_name').value;
 const email=document.getElementById('new_email').value;
 const target=document.getElementById('new_target').value;
 const res=await fetch('/ai_engine/api/company/',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({id,name,email,target,waf:'WAF'})});
 const data=await res.json();
 document.getElementById('company_result').innerHTML='<pre>'+JSON.stringify(data,null,2)+'</pre>';
 const sel=document.getElementById('company');const opt=document.createElement('option');opt.value=id;opt.text=name;sel.appendChild(opt);
}
function copyEmail(){navigator.clipboard.writeText(lastEmail).then(()=>alert('Copied - send to REDACTED_WHITELIST_EMAIL'));}
</script>
</body></html>
"""
    return HttpResponse(html)

@csrf_exempt
def _api_ask_impl(request):
    try:
        data = json.loads(request.body.decode() or "{}")
    except:
        data = {}
    q = data.get('question','') or ''
    if not q:
        return JsonResponse({"answer": "Ask MEGIDO anything - H1 researcher"})
    low = q.lower().strip()
    if data.get('mode') == 'qa':
        from .services import megido_ai
        ans = megido_ai.ask(data.get('app','scanner'), q,
                            data.get('vuln_type','general'), user=request.user)
        return JsonResponse({"answer": ans, "mode": "qa"})

    # === VALID-BUG HUNT - must come BEFORE generic books fallback ===
    if "hunt" in low or "valid bug" in low or "valid bugs" in low:
        # Clean target: strip backticks, quotes, trailing /
        import re as _re
        m = _re.search(r'https?://[^\s`\'"]+', q)
        target = m.group(0).strip().strip("`'\"").rstrip("/") if m else "https://app.REDACTED_TARGET.com"
        # Parse tokens if user pasted them: A_TOKEN=... B_TOKEN=...
        a_tok = None
        b_tok = None
        ma = _re.search(r'A_TOKEN\s*=\s*([^\s]+)', q)
        mb = _re.search(r'B_TOKEN\s*=\s*([^\s]+)', q)
        if ma: a_tok = ma.group(1)
        if mb: b_tok = mb.group(1)
        from .agent import MegidoAgent
        agent = MegidoAgent()
        # If hunt is called without tokens, run_valid_hunt will return the 2-account instructions
        return JsonResponse({"answer": agent.run_valid_hunt(target, a_tok, b_tok), "mode": "valid_hunt"})


    # === CONVERSATION MEMORY - fixes 'yes' bug ===
    # Megido asked for ROE, user says yes -> ask for ROE paste, don't go to books
    pending = request.session.get('megido_pending')
    if low in ('yes','y','yeah','ok','okay','proceed','go','continue','sure'):
        if pending == 'need_roe':
            return JsonResponse({"answer": "👍 OK, paste your ROE now in one message. Format:\n\nTarget: example.com\nAuthorized by: [name, title]\nTime window: [date start to end]\nContact: [email]\nForbidden: No DoS, No data deletion\n\nPaste it and I'll verify it.", "mode": "roe_prompt"})
        if pending == 'confirm_pentest':
            target = request.session.get('megido_target','')
            request.session['megido_pending'] = None
            from .pentest import full_pentest
            return JsonResponse({"answer": full_pentest(target, allow_exploit=False), "mode": "full_pentest"})
        # No pending = user just said yes to nothing
        return JsonResponse({"answer": "Yes to what? Tell me:\n- `pentest <target>` to start a test\n- Paste your ROE to unlock a live target\n- `pentest <HTB-IP>` for any HTB machine", "mode": "clarify"})
    if low in ('no','n','stop','cancel'):
        request.session['megido_pending'] = None
        return JsonResponse({"answer": "Cancelled. No pentest started.", "mode": "cancelled"})
    # === ROE GATE - NEW ===
    from .roe_engine import roe
    # Fix typo penetrest -> pentest
    if "penetrest" in low or "pen test" in low:
        low = low.replace("penetrest", "pentest").replace("pen test", "pentest")
        q = q.replace("penetrest", "pentest").replace("Penetrest", "pentest")
    # If user pasted H1 program OR structured ROE, verify and unlock
    # H1 pages are long and contain hackerone / vulnerability disclosure / do not:
    is_h1_paste = len(q) > 500 and any(k in low for k in ["hackerone", "vulnerability disclosure", "x-bug-bounty", "do not:", "you are authorized"])
    is_structured_roe = "target" in low and "authorized" in low and len(q) > 100
    if is_h1_paste or is_structured_roe:
        verified, details = roe.verify_pasted_roe(q)
        if verified:
            request.session['megido_pending'] = 'confirm_pentest'
            prog = details.get('program', 'Live target')
            return JsonResponse({"answer": f"✅ ROE VERIFIED - {prog} VDP | SAFE_POC_ONLY | Targets: {details.get('targets')}\nChecks: {details['checks']}\nNow type: pentest <target> to start.", "mode": "roe_verified"})
        missing = [k for k,v in details['checks'].items() if not v]
        return JsonResponse({"answer": f"❌ ROE INCOMPLETE. Missing: {missing}. Need: Target, Authorized By, Time Window, Contact, Forbidden actions.", "mode": "roe_locked"})
    # AGENT MODE - pentest intent + target
    if any(w in low for w in ["pentest","penetration","hack this","scan target","test target","full test"]):
        from .agent import MegidoAgent
        agent = MegidoAgent()
        target = agent.extract_target(q)
        if not target:
            return JsonResponse({"answer": "MEGIDO Agent ready. Paste: pentest <target> (tools run only with RoE, HTB, or private lab target)"})
        # Use existing RoE engine first
        try:
            from .roe_engine import roe
            ok, msg = roe.check_conduct(q)
            if not ok:
                return JsonResponse({"answer": f"⛔ BLOCKED by RoE: {msg}\n\nAgent refused to run. This protects your HackerOne account."})
        except Exception as e:
            return JsonResponse({"answer": f"⛔ BLOCKED: RoE check failed ({e})"})
        # HTB CAP auto - <HTB-IP>
        if roe.is_htb_lab(target):
            from .cap_htb import run_cap
            import re as _re
            ip = _re.search(r"(\d+\.\d+\.\d+\.\d+)", target)
            if ip:
                return JsonResponse({"answer": "🧪 HTB Lab detected - ROE auto-approved.\n" + run_cap(ip.group(1)), "mode": "htb_cap"})
        # LIVE TARGET - must have verified ROE
        if not roe.is_roe_verified(target):
            request.session['megido_pending'] = 'need_roe'
            request.session['megido_target'] = target
            return JsonResponse({"answer": "🔒 ROE REQUIRED for live target.\nPaste your Rules of Engagement first:\nTarget: ...\nAuthorized by: ...\nTime window: ...\nContact: ...\nForbidden: No DoS, No data deletion", "mode": "roe_locked"})
        # FULL PENTEST - 6 phases: Kali tools + auto_pentest, NOT book agent
        if "full pentest" in low or "full test" in low:
            from .pentest import full_pentest
            allow = "exploit" in low and "authorized" in low
            ans = full_pentest(target, allow_exploit=allow)
            return JsonResponse({"answer": ans, "mode": "full_pentest"})
        from .agent_loop import run_agent
        ans = run_agent(request.user, q, target=target)
        return JsonResponse({"answer": ans, "mode": "agent"})
    # Q&A MODE - use services.py (books), NOT ai_core
    from .services import megido_ai
    ans = megido_ai.ask(data.get('app','scanner'), q, data.get('vuln_type','general'), user=request.user)
    return JsonResponse({"answer": ans, "mode": "qa"})


def api_ask(request):
    if not request.user.is_authenticated:
        return JsonResponse({"error": "login required"}, status=401)
    # Wrapper: run original logic, then Megido learns from chat
    import json as _json
    try:
        _data = _json.loads(request.body.decode() or "{}")
        _q = _data.get('question','') or ''
        _target = _data.get('target') or 'chat'
    except:
        _q, _target = '', 'chat'
    resp = _api_ask_impl(request)
    try:
        _payload = _json.loads(resp.content.decode() or "{}")
        _ans = _payload.get('answer','') or ''
        # Learn from this chat turn - paste / ask / do-something all count
        auto_learn_from_chat(_q, _ans, target=_target)
    except Exception as e:
        print(f"[api_ask wrapper] learn failed: {e}")
    return resp

@csrf_exempt
def api_toggle(request):
    return JsonResponse({"status":"ok"})

@csrf_exempt
def api_auto_pentest(request):
    try:
        from .auto_pentest import run_auto_pentest
        data = {}
        try:
            data = json.loads(request.body.decode() or "{}")
        except:
            pass
        target = data.get('target') or request.GET.get('target')
        if not target:
            return JsonResponse({"error": "target required"}, status=400)
        proxy = data.get('proxy') or request.GET.get('proxy')
        company = data.get('company') or request.GET.get('company')
        report = run_auto_pentest(target, proxy=proxy, company=company)
        return JsonResponse(report, safe=False)
    except Exception as e:
        import traceback
        traceback.print_exc()
        return JsonResponse({"error": str(e)}, status=500)

def pentest_report_view(request):
    from .auto_pentest import run_auto_pentest
    target = request.GET.get('target')
    if not target:
        return HttpResponse("target required", status=400)
    proxy = request.GET.get('proxy')
    company = request.GET.get('company')
    report = run_auto_pentest(target, proxy=proxy, company=company)
    # Simple HTML report
    html = f"<pre>{json.dumps(report, indent=2)}</pre>"
    return HttpResponse(html)


# === HTB LEARN - called by htbLearn() in ai_panel.html ===
def api_learn(request):
    from django.http import JsonResponse
    import json
    if request.method != 'POST':
        return JsonResponse({"ok": False, "error": "POST only"})
    try:
        d = json.loads(request.body.decode() or "{}")
        technique = (d.get('technique') or 'unknown').strip()
        target = (d.get('target') or 'unknown').strip()
        output = (d.get('output') or '')[:2000]
        success = d.get('success', True)
        from ai_engine.learn import learn_from_result
        saved = learn_from_result(technique=technique, output=output, target=target, success=success)
        return JsonResponse({"ok": True, "saved": str(saved)[:500], "technique": technique})
    except Exception as e:
        import traceback; traceback.print_exc()
        return JsonResponse({"ok": False, "error": str(e)})
