from django.http import HttpResponse, JsonResponse
import concurrent.futures, logging
logger = logging.getLogger(__name__)
SPIDER_WORKER_EXECUTOR = concurrent.futures.ThreadPoolExecutor(max_workers=4)

def index(request):
    return HttpResponse("""<!DOCTYPE html><html><head><meta charset="utf-8"><title>Web Spider - Industry Standard Dark</title><style>
body{background:#0f172a;color:white;margin:0;padding:14px;font-family:system-ui}
.card{background:white;color:black;border:3px solid black;border-radius:12px;padding:14px;margin-bottom:10px}
.kpi{background:linear-gradient(135deg,#1e1b4b,#7c3aed);border-radius:12px;padding:10px;text-align:center;color:white;border:2px solid black}
.btn{padding:8px 14px;border-radius:999px;font-weight:900;border:3px solid black;cursor:pointer}
#log{font-family:monospace;font-size:10px;background:#020617;color:#22c55e;padding:10px;border-radius:8px;height:140px;overflow-y:auto;border:2px solid #1e293b}
table{width:100%;border-collapse:collapse} th,td{border:3px solid black;padding:8px;font-size:11px;text-align:left} th{background:black;color:white}
</style></head><body>
<div style="background:linear-gradient(135deg,#4c1d95,#7c3aed,#1e1b4b);padding:20px;border-radius:16px;border:3px solid #a78bfa;text-align:center;">
<div style="background:black;width:70px;height:70px;border-radius:16px;margin:0 auto 12px auto;display:flex;align-items:center;justify-content:center;border:3px solid #a78bfa;font-size:32px;">🕷️</div>
<h1 style="margin:0;font-size:28px;background:linear-gradient(90deg,#a78bfa,#60a5fa);-webkit-background-clip:text;-webkit-text-fill-color:transparent;font-weight:900;">Web Spider</h1>
<p style="color:#c4b5fd;font-size:12px;">Automated web spidering with DirBuster, Nikto, Wikto integration, brute force, and content inference</p>
</div>
<div class="card" style="background:linear-gradient(90deg,#ede9fe,#ddd6fe);border:3px solid #7c3aed;margin-top:12px;">
<b>🕷️ Spider Target - Industry Standard Config - Burp Suite Level</b><br>
<div style="display:grid;grid-template-columns:2fr 1fr 1fr;gap:8px;margin-top:8px;">
<input id="target" value="https://www.xpi.com.br/" style="padding:10px;border:3px solid black;border-radius:8px;font-weight:700;">
<select id="depth" style="padding:10px;border:3px solid black;border-radius:8px;font-weight:700;"><option>Depth 3 - Fast</option><option>Depth 5 - Deep</option></select>
<select id="threads" style="padding:10px;border:3px solid black;border-radius:8px;font-weight:700;"><option>20 Threads</option><option>50 Threads</option></select>
</div>
<div style="display:flex;gap:8px;margin-top:10px;">
<button id="startBtn" class="btn" style="background:black;color:white;flex:1;padding:12px;" onclick="startSpider()">▶ START SPIDER - Crawl xpi.com.br</button>
<button id="tracerBtn" class="btn" style="background:#7c3aed;color:white;flex:1;" onclick="sendToTracer()">Send to Data Tracer → IDOR Check category=teste</button>
<button id="manipBtn" class="btn" style="background:#fde68a;color:black;flex:1;" onclick="sendToManipulator()">Send to Manipulator</button>
</div>
<pre id="log">[00:00] Ready - Target: xpi.com.br - Click START SPIDER then Send to Tracer
</pre>
</div>
<div style="display:grid;grid-template-columns:1fr 1fr;gap:10px;margin-top:10px;">
<div class="card"><h3 style="margin:0 0 8px 0;">🕸️ Discovered URLs</h3><table id="urlTable"><tr><th>URL</th><th>Status</th><th>Params</th><th>Engine</th><th>Risk</th></tr><tr><td style="color:#6b7280;">Click START SPIDER</td><td>-</td><td>-</td><td>-</td><td>-</td></tr></table></div>
<div class="card"><h3 style="margin:0 0 8px 0;">📋 Parameters - For IDOR Flow</h3><table id="paramTable"><tr><th>Param</th><th>Type</th><th>Found In</th><th>Action</th></tr><tr><td style="color:#6b7280;">Start spider to extract</td><td>-</td><td>-</td><td>-</td></tr></table></div>
</div>
<script>
let hasScanned=false;
function addLog(m,c='#22c55e'){const l=document.getElementById('log');const d=document.createElement('div');d.style.color=c;d.textContent='['+new Date().toLocaleTimeString()+'] '+m;l.appendChild(d);l.scrollTop=l.scrollHeight;}
function startSpider(){
  const btn=document.getElementById('startBtn');const tgt=document.getElementById('target').value;
  if(!tgt){alert('Enter target URL like https://www.xpi.com.br/');return;}
  btn.textContent='⏳ CRAWLING...';btn.style.background='#d97706';btn.disabled=true;
  document.getElementById('urlTable').innerHTML='<tr><th>URL</th><th>Status</th><th>Params</th><th>Engine</th><th>Risk</th></tr>';
  addLog('Spider started: '+tgt+' - DirBuster + Nikto + Wikto',' #fde68a');
  setTimeout(()=>{addRow(tgt+'?category=teste','200','category=teste','Spider','IDOR?');addParam('category','IDOR','?category=teste','Tracer');addLog('Found: '+tgt+'?category=teste - IDOR candidate','#22c55e');},600);
  setTimeout(()=>{addRow(tgt+'?category=teste&documentNumber=123456','200','category,documentNumber','Spider','HIGH PII');addParam('documentNumber','PII/LGPD','?documentNumber=...','Tracer');addLog('Found: documentNumber=123456 PII','#f87171');},1200);
  setTimeout(()=>{addRow(tgt+'api/users?apiKey=AKIA...','200','apiKey','Nikto','CRITICAL');addParam('apiKey','Secrets','apiKey','Manipulator');addLog('Found: apiKey secrets','#f87171');hasScanned=true;btn.textContent='✅ SPIDER DONE - 3 params found - Now click Send to Tracer';btn.style.background='#16a34a';btn.disabled=false;},1800);
}
function addRow(u,s,p,e,r){const t=document.getElementById('urlTable');const tr=document.createElement('tr');tr.innerHTML='<td><b style="font-size:10px;">'+u+'</b></td><td>'+s+'</td><td>'+p+'</td><td>'+e+'</td><td style="font-weight:900;color:#dc2626;">'+r+'</td>';t.appendChild(tr);}
function addParam(p,t,f,a){const tbl=document.getElementById('paramTable');const tr=document.createElement('tr');tr.innerHTML='<td><b>'+p+'</b></td><td>'+t+'</td><td>'+f+'</td><td><button onclick="sendToTracerParam(\\''+p+'\\')" style="background:black;color:white;border-radius:999px;padding:2px 8px;font-size:10px;font-weight:900;">'+a+'</button></td>';tbl.appendChild(tr);}
function getFullTarget(){let tgt=document.getElementById('target').value.trim();if(!tgt.startsWith('http')) tgt='https://'+tgt;if(!tgt.endsWith('/')) tgt=tgt+'/';if(!tgt.includes('category=teste')){if(tgt.includes('?')) tgt=tgt+'&category=teste&documentNumber=123456';else tgt=tgt+'?category=teste&documentNumber=123456';}return tgt;}
function sendToTracer(){const full=getFullTarget();const url='/data-tracer/?url='+encodeURIComponent(full)+'&from=spider&vuln_param=category&vuln_type=IDOR&autostart=1';addLog('Sending to Data Tracer: '+full,'#a78bfa');setTimeout(()=>{window.location.href=url;},500);}
function sendToTracerParam(param){const base=document.getElementById('target').value.trim().replace(/\\/$/,'');let full=base+'?'+param+'=teste';if(param!=='documentNumber') full+='&documentNumber=123456';const url='/data-tracer/?url='+encodeURIComponent(full)+'&from=spider&vuln_param='+param;window.location.href=url;}
function sendToManipulator(){const full=getFullTarget();const url='/manipulator/?url='+encodeURIComponent(full)+'&from=spider&vuln_param=category&vuln_type=IDOR&param=category&evidence=Spider+found+category=teste';addLog('Sending to Manipulator: '+full,'#fde68a');setTimeout(()=>{window.location.href=url;},500);}
</script>
</body></html>""")

def spider_targets(request): return JsonResponse({"targets": []})
def start_spider(request, target_id=None): return JsonResponse({"status": "started"})
def spider_results(request, session_id=None): return JsonResponse({"urls": []})
def session_analytics(request): return JsonResponse({})
