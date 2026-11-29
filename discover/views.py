from django.shortcuts import render, get_object_or_404, redirect
from django.http import JsonResponse
from django.views.decorators.csrf import csrf_exempt
from django.contrib.auth.decorators import login_required
from django.utils import timezone
from .models import DiscoverScan, DiscoverEntity, DiscoverReport
from .osint_engine import run_scan
import threading, json, os

def auto_detect_type(target):
    t = target.strip().lower()
    if '@' in t and '.' in t: return 'email'
    if t.replace('.','').replace(':','').isdigit() or ':' in t: return 'ip'
    if t.startswith('http'): return 'url'
    if '.' in t and ' ' not in t: return 'domain'
    if t.startswith('@') or (t.isalnum() and len(t) < 30): return 'username'
    if '+' in t or t.replace(' ','').isdigit(): return 'phone'
    return 'person'

@login_required
def discover_dashboard(request):
    scans = DiscoverScan.objects.filter(user=request.user).order_by('-created_at')[:50]
    return render(request, 'discover/dashboard.html', {'scans':scans})

@csrf_exempt
@login_required
def api_create_scan(request):
    if request.method != 'POST': return JsonResponse({'error':'POST only'}, status=400)
    data = json.loads(request.body or '{}')
    target = data.get('target') or request.POST.get('target')
    if not target: return JsonResponse({'error':'target required'}, status=400)
    
    ttype = data.get('target_type') or auto_detect_type(target)
    scan = DiscoverScan.objects.create(
        user=request.user, target=target, target_type=ttype,
        modules_enabled=data.get('modules', ['dns','cert','wayback','sherlock','breach','dorks']),
        confidence_threshold=data.get('threshold', 60)
    )
    # Async run
    threading.Thread(target=run_scan, args=(scan.id,), daemon=True).start()
    return JsonResponse({'ok':True, 'scan_id':scan.id, 'type':ttype})

@login_required
def api_scan_status(request, scan_id):
    scan = get_object_or_404(DiscoverScan, id=scan_id, user=request.user)
    entities = scan.entities.all().order_by('-confidence')
    # Group by type for UI
    grouped = {}
    for e in entities:
        if e.confidence < scan.confidence_threshold: continue # False positive filter
        grouped.setdefault(e.entity_type, []).append({'value':e.value, 'source':e.source, 'conf':e.confidence, 'verified':e.is_verified, 'meta':e.metadata})
    
    return JsonResponse({
        'id':scan.id, 'target':scan.target, 'type':scan.target_type,
        'status':scan.status, 'created':scan.created_at,
        'entities_count':entities.count(),
        'grouped':grouped,
        'threshold':scan.confidence_threshold
    })

@login_required
def api_export(request, scan_id):
    scan = get_object_or_404(DiscoverScan, id=scan_id, user=request.user)
    data = {
        'scan':{'target':scan.target, 'type':scan.target_type, 'created':str(scan.created_at)},
        'entities':[{'type':e.entity_type, 'value':e.value, 'source':e.source, 'confidence':e.confidence, 'verified':e.is_verified} for e in scan.entities.all()]
    }
    path = f"/tmp/megido_discover_{scan.id}.json"
    with open(path,'w') as f: json.dump(data,f,indent=2)
    return JsonResponse(data)

# Keep old route for backward compat
def start(request): return discover_dashboard(request)
