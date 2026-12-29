"""Build SFT dataset (chat JSONL) from lessons, payloads, and templated
agent scenarios. Books/videos stay in RAG; this teaches behaviour/format."""
import json, pathlib, random
random.seed(7)
ROOT = pathlib.Path(__file__).resolve().parents[1]
SYS = "You are MEGIDO, a pentest copilot. Be direct, technical, concise. Use [TYPE][POC][FIX] where relevant."
rows = []
def add(user, assistant, system=SYS):
    rows.append({"messages": [{"role":"system","content":system},
                              {"role":"user","content":user},
                              {"role":"assistant","content":assistant}]})

# 1. Lessons -> what to do
for l in json.loads((ROOT/'lessons.json').read_text()):
    add(f"What should I do about {l['pattern']}? Context: {l.get('applies_to','all')}",
        f"{l['lesson']}" + (f"\nNext: {l['next_action']}" if l.get('next_action') else ""))

# 2. Payloads -> PoC + fix (format teaching)
FIX = {'xss':'Contextual output encoding + CSP; never insert untrusted input into HTML/JS.',
 'sqli':'Parameterized queries/prepared statements; least-privilege DB account.',
 'ssrf':'Allowlist destinations, block private/metadata ranges, resolve and re-check redirects.',
 'ssti':'Never render user input as template; sandbox and autoescape.',
 'idor':'Server-side authorization check on every object access.',
 'openredirect':'Allowlist relative paths only for redirect targets.',
 'waf_bypass':'Fix the root vuln; WAF is defence in depth, not the fix.',
 'lfi':'Allowlist files, canonicalize paths, drop ../ traversal.',
 'xxe':'Disable DTD/external entities in the XML parser.'}
for vuln, payloads in json.loads((ROOT/'payloads/master_payloads.json').read_text()).items():
    for p in payloads:
        add(f"Give a {vuln} PoC and the fix. Lab target only.",
            f"[TYPE] {vuln}\n[POC] `{p}`\n[FIX] {FIX.get(vuln,'Validate input server-side.')}\nConfirm impact in lab, then report with request/response evidence.")

# 3. Agent tool-choice scenarios (JSON only)
AGENT_SYS = SYS + ' Reply with ONLY one JSON object: {"action":"tool","tool":...,"arg":...,"reason":...} or {"action":"final","answer":...}.'
scenarios = [
 ("pentest {t}", "nmap", "{h}", "Map ports/services first"),
 ("scan target {t}", "nmap", "{h}", "Map ports/services first"),
 ("History: 80/tcp open http Apache\nGoal: pentest {t}", "whatweb", "{u}", "Fingerprint web stack"),
 ("History: 443/tcp open https\nGoal: pentest {t}", "sslscan", "{h}", "Check TLS config"),
 ("History: whatweb WordPress\nGoal: pentest {t}", "nuclei", "{u}", "Template scan for known issues"),
 ("History: 80/tcp open http, dirs unknown\nGoal: pentest {t}", "gobuster", "{u}", "Find hidden paths"),
 ("History: param id=1 reflects errors\nGoal: test sqli {t}", "sqlmap_poc", "{u}/?id=1", "Level1/risk1 PoC only"),
 ("History: nmap done, web open\nGoal: pentest {t}", "nikto", "{u}", "Web misconfig scan"),
]
targets = ["10.129.1.5","10.129.22.10","192.168.1.50","10.10.10.5","172.16.0.9"]
for tmpl, tool, arg, reason in scenarios:
    for t in targets:
        u = f"http://{t}"
        add(tmpl.format(t=t), json.dumps({"action":"tool","tool":tool,"arg":arg.format(h=t,u=u),"reason":reason}), AGENT_SYS)
# final answers: no target / question only / done
for q, a in [
 ("how do I start a pentest?", "Give me a target you are authorized to test: `pentest <target>`. I start with nmap, then fingerprint web services, then targeted checks. No RoE, no tool execution on public targets."),
 ("what is SSRF?", "[TYPE] SSRF: server fetches attacker-chosen URL.\n[POC] Point a URL parameter at a collaborator/metadata address in lab and watch for the server-side request.\n[FIX] Allowlist destinations, block private ranges."),
 ("nmap shows only 22/tcp open, what next?", "SSH only: check version/banner for known CVEs, look for leaked keys/creds in other services or files, do not brute force without RoE allowing it."),
 ("tool output is empty, did it work?", "Empty output is not proof of safety. Check the tool actually ran (exit/error), target reachable, and re-run narrower before concluding."),
]:
    add(q, a, AGENT_SYS if 'JSON' in q else SYS)
    add(q, json.dumps({"action":"final","answer":a}), AGENT_SYS)

random.shuffle(rows)
out = pathlib.Path(__file__).parent / 'dataset.jsonl'
out.write_text('\n'.join(json.dumps(r) for r in rows) + '\n')
print(len(rows), 'examples ->', out)
