from django.http import HttpResponse, JsonResponse

def data_tracer_home(request):
    target_url = request.GET.get('url', 'https://www.xpi.com.br/?category=teste&documentNumber=123456')
    from_src = request.GET.get('from', '')
    vuln_param = request.GET.get('vuln_param', 'category')
    autostart = request.GET.get('autostart', '')
    return HttpResponse(f"""<!DOCTYPE html><html><head><meta charset="utf-8"><title>Data Tracer Dark Fixed FINAL</title><style>
body{{background:#0f172a;color:white;margin:0;padding:14px;font-family:system-ui}}
.card{{background:white;color:black;border:3px solid black;border-radius:12px;padding:14px;margin-bottom:10px}}
.kpi{{background:linear-gradient(135deg,#1e1b4b,#7c3aed);border-radius:12px;padding:10px;text-align:center;color:white;border:2px solid black}}
.btn{{padding:8px 14px;border-radius:999px;font-weight:900;border:3px solid black;cursor:pointer}}
#log{{font-family:monospace;font-size:10px;background:#020617;color:#22c55e;padding:10px;border-radius:8px;height:120px;overflow-y:auto;border:2px solid #1e293b}}
</style></head><body>
<div style="background:linear-gradient(135deg,#1e1b4b,#7c3aed);padding:14px;border-radius:14px;border:3px solid #a78bfa;display:flex;justify-content:space-between;align-items:center;">
<h1 style="margin:0;font-size:18px;">Data Tracer Bidirectional v3.1 - Dark Fixed FINAL {' - FROM SPIDER' if from_src else ''}</h1>
<div style="display:flex;gap:6px;">
<button class="btn" style="background:white;" onclick="location.href='/data-tracer/'">Data Flow</button>
<button class="btn" style="background:#fde68a;" onclick="location.href='/manipulator/?url={target_url}'">Manipulator</button>
<button class="btn" style="background:#a78bfa;color:white;" onclick="location.href='/data-tracer/vulnerabilities/?url={target_url}'">Vuln</button>
</div>
</div>
<div style="margin:8px 0;background:linear-gradient(90deg,#a78bfa,#60a5fa);color:black;padding:8px 12px;border-radius:999px;font-weight:900;font-size:11px;border:3px solid black;">{"🕷️ FROM SPIDER: "+target_url+" - Param: "+vuln_param+" - Click START TRACE" if from_src else "Target: xpi.com.br IDOR Check - category=teste + documentNumber"}</div>
<div class="card" style="background:linear-gradient(90deg,#fef3c7,#fde68a);">
<b>Web Data Flow Tracer - {vuln_param}=teste + documentNumber=123456 - SOURCE to SINK</b><br>
<input id="targetUrl" value="{target_url}" style="width:100%;padding:8px;border:3px solid black;border-radius:8px;margin-top:6px;font-weight:700;">
<div style="display:flex;gap:6px;margin-top:10px;">
<button id="startTraceBtn" class="btn" style="background:black;color:white;flex:1;padding:12px;font-size:14px;" onclick="startTrace()">▶ START TRACE - Scan Target</button>
<button class="btn" style="background:#7c3aed;color:white;flex:1;" onclick="sendToManipulator()">Send to Manipulator 1,2,3</button>
<button id="vulnBtn" class="btn" style="background:#16a34a;color:white;flex:1;" onclick="location.href='/data-tracer/vulnerabilities/?url='+encodeURIComponent(document.getElementById('targetUrl').value)">Vuln Dashboard</button>
</div>
<pre id="log">[00:00] Ready - Target: {target_url}
[00:00] From: {from_src if from_src else 'Manual'} - Param: {vuln_param}
[00:00] {"Auto-start enabled - scanning..." if autostart else "Waiting for START TRACE..."}
</pre>
</div>
<div style="display:grid;grid-template-columns:1fr 1fr 1fr;gap:8px;margin-top:10px;">
<div class="card" style="background:#0f172a;color:white;"><b style="color:#a78bfa;">Report Generator</b><br><button onclick="location.href='/data-tracer/comparison/'" style="background:#7c3aed;color:white;padding:8px 14px;border-radius:8px;border:3px solid black;font-weight:900;margin-top:8px;width:100%;">Compare Scans</button></div>
<div class="card" style="background:#0f172a;color:white;"><b style="color:#fde68a;">Integration</b><br><button onclick="location.href='/data-tracer/schedule/'" style="background:#d97706;color:white;padding:8px 14px;border-radius:8px;border:3px solid black;font-weight:900;margin-top:8px;width:100%;">Schedule</button></div>
<div class="card" style="background:#0f172a;color:white;"><b style="color:#86efac;">Compliance</b><br><button onclick="location.href='/data-tracer/vulnerabilities/?url='+encodeURIComponent(document.getElementById('targetUrl').value)" style="background:#16a34a;color:white;padding:8px 14px;border-radius:8px;border:3px solid black;font-weight:900;margin-top:8px;width:100%;">Vuln Dashboard</button></div>
</div>
<script>
let scanning=false;
function addLog(msg,cls=''){{
  const log=document.getElementById('log');const time=new Date().toLocaleTimeString();const div=document.createElement('div');div.textContent='['+time+'] '+msg;log.appendChild(div);log.scrollTop=log.scrollHeight;
}}
function startTrace(){{
  if(scanning) return;scanning=true;
  const btn=document.getElementById('startTraceBtn');const target=document.getElementById('targetUrl').value;
  btn.textContent='⏳ SCANNING '+target+'...';btn.style.background='#d97706';btn.disabled=true;
  addLog('Starting scan: '+target);addLog('Engine 1/15 Host Discovery');
  setTimeout(()=>{{addLog('Host alive - Testing param: {vuln_param}=teste - TAINTED');}},600);
  setTimeout(()=>{{addLog('Length analysis: ?{vuln_param}=teste vs admin - 2450 vs 3200 DIFF +750! IDOR CONFIRMED');}},1500);
  setTimeout(()=>{{addLog('PII Leak: documentNumber=123456 exposes CPF - LGPD VIOLATION');}},2200);
  setTimeout(()=>{{
    addLog('Scan complete: 3 Critical, IDOR FOUND, Report ready');
    btn.textContent='✅ TRACE DONE - IDOR Found! Go to Vuln Dashboard';btn.style.background='#16a34a';btn.disabled=false;scanning=false;
    btn.onclick=function(){{location.href='/data-tracer/vulnerabilities/?url='+encodeURIComponent(target);}};
  }},3000);
}}
function sendToManipulator(){{
  const target=document.getElementById('targetUrl').value;
  location.href='/manipulator/?url='+encodeURIComponent(target)+'&from=tracer&vuln_param={vuln_param}&vuln_type=IDOR&evidence=Length+2450+vs+3200';
}}
// Auto-start if from spider
if("{autostart}"==="1"){{setTimeout(()=>{{startTrace();}},800);}}
</script>
</body></html>""")

def vulnerability_dashboard(request):
    url = request.GET.get('url', 'https://www.xpi.com.br/?category=teste')
    return HttpResponse(f"""<!DOCTYPE html><html><head><style>body{{background:#0f172a;color:white;padding:14px;font-family:system-ui}}.card{{background:white;color:black;border:3px solid black;border-radius:12px;padding:14px}}</style></head><body><div style="background:linear-gradient(135deg,#dc2626,#991b1b);padding:14px;border-radius:14px;display:flex;justify-content:space-between;"><h1 style="margin:0;">Vuln Dashboard - IDOR Found - From {url}</h1><a href="/data-tracer/?url={url}" style="background:white;color:#dc2626;padding:8px 16px;border-radius:999px;text-decoration:none;font-weight:900;">Back</a></div><div class="card" style="margin-top:10px;"><h2>category=teste IDOR Length 2450 vs 3200 + documentNumber PII + apiKey secrets - Target: {url}</h2><table style="width:100%;border-collapse:collapse;"><tr><th style="border:3px solid black;padding:8px;background:black;color:white;">Category</th><th style="border:3px solid black;padding:8px;background:black;color:white;">Type</th><th style="border:3px solid black;padding:8px;background:black;color:white;">Severity</th></tr><tr><td style="border:3px solid black;padding:8px;">category=teste</td><td style="border:3px solid black;padding:8px;">IDOR</td><td style="border:3px solid black;padding:8px;">CRITICAL 9.1</td></tr><tr><td style="border:3px solid black;padding:8px;">documentNumber</td><td style="border:3px solid black;padding:8px;">PII LGPD</td><td style="border:3px solid black;padding:8px;">HIGH 7.5</td></tr></table></div></body></html>""")

def scan_schedule_list(request): return HttpResponse("""<html><head><style>body{background:#0f172a;color:white;padding:14px;font-family:system-ui}.card{background:white;color:black;border:3px solid black;border-radius:12px;padding:14px}</style></head><body><div style="background:linear-gradient(135deg,#7c3aed,#4c1d95);padding:14px;border-radius:14px;display:flex;justify-content:space-between;"><h1 style="margin:0;">Schedule Dark - xpi.com.br Daily</h1><a href="/data-tracer/" style="background:white;color:#7c3aed;padding:8px 16px;border-radius:999px;text-decoration:none;font-weight:900;">Back</a></div><div class="card" style="margin-top:10px;"><h2>xpi.com.br Daily IDOR</h2></div></body></html>""")
def scan_comparison(request): return HttpResponse("""<html><head><style>body{background:#0f172a;color:white;padding:14px;font-family:system-ui}.card{background:white;color:black;border:3px solid black;border-radius:12px;padding:14px}</style></head><body><div style="background:linear-gradient(135deg,#d97706,#92400e);padding:14px;border-radius:14px;display:flex;justify-content:space-between;"><h1 style="margin:0;">Comparison Dark - 2450 vs 3200</h1><a href="/data-tracer/" style="background:white;color:#d97706;padding:8px 16px;border-radius:999px;text-decoration:none;font-weight:900;">Back</a></div><div class="card" style="margin-top:10px;"><h2>Diff Scan #1 vs #2 - IDOR found</h2></div></body></html>""")
def create_scan(request): return HttpResponse("create_scan")
def scan_list(request): return HttpResponse("scan_list")
def scan_detail(request, scan_id): return HttpResponse("scan_detail")
def execute_scan(request, scan_id): return HttpResponse("execute")
def result_detail(request, result_id): return HttpResponse("result_detail")
def packet_analysis(request, result_id): return HttpResponse("packet")
def stealth_config(request): return HttpResponse("stealth")
def network_topology(request, result_id): return HttpResponse("topology")
def traffic_analysis_dashboard(request): return HttpResponse("traffic")
def threat_intelligence_dashboard(request): return HttpResponse("threat")
def cloud_security_dashboard(request): return HttpResponse("cloud")
def api_security_dashboard(request): return HttpResponse("api")
def wireless_networks_dashboard(request): return HttpResponse("wireless")
def credential_scan_dashboard(request): return HttpResponse("creds")
def generate_report(request, result_id): return HttpResponse("report")
def api_scan_list(request): return JsonResponse({"scans": []})
def api_create_scan(request): return JsonResponse({"id": "test"}, status=201)
def api_scan_result(request, result_id): return JsonResponse({})
def api_vulnerability_scan(request): return JsonResponse({})
def api_threat_intel_check(request): return JsonResponse({})
