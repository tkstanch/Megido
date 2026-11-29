from django.shortcuts import render, get_object_or_404
from django.http import JsonResponse
from django.contrib.auth.decorators import login_required
from django.db.models import Q, Count
from django.views.decorators.csrf import csrf_exempt
import json, threading
from .models import ReconProject, ReconTarget, ReconFinding
from .recon_engine import run_recon_target

@login_required
def recon_dashboard(request):
    q = request.GET.get('q','').strip()
    projects = ReconProject.objects.filter(user=request.user, is_archived=False).order_by('-updated_at')
    if q:
        projects = projects.filter(Q(name__icontains=q) | Q(description__icontains=q))
    # Global searchable findings
    findings_q = request.GET.get('fq','')
    findings = ReconFinding.objects.filter(project__user=request.user)
    if findings_q:
        findings = findings.filter(Q(value__icontains=findings_q) | Q(finding_type__icontains=findings_q) | Q(source__icontains=findings_q))
    findings = findings.order_by('-created_at')[:100]
    return render(request, 'recon/dashboard.html', {'projects':projects, 'findings':findings, 'q':q, 'fq':findings_q})

@login_required
def project_detail(request, project_id):
    project = get_object_or_404(ReconProject, id=project_id, user=request.user)
    q = request.GET.get('q','')
    targets = project.targets.all().order_by('-created_at')
    findings = project.findings.all().order_by('-confidence','-created_at')
    if q:
        findings = findings.filter(Q(value__icontains=q) | Q(finding_type__icontains=q))
    stats = project.findings.values('finding_type').annotate(c=Count('id'))
    return render(request, 'recon/project_detail.html', {'project':project, 'targets':targets, 'findings':findings[:500], 'stats':stats, 'q':q})

@csrf_exempt
@login_required
def api_create_project(request):
    data = json.loads(request.body or '{}')
    name = data.get('name') or request.POST.get('name')
    if not name: return JsonResponse({'error':'name required'}, status=400)
    p = ReconProject.objects.create(user=request.user, name=name, description=data.get('description',''))
    return JsonResponse({'ok':True,'id':p.id})

@csrf_exempt
@login_required
def api_add_target(request, project_id):
    project = get_object_or_404(ReconProject, id=project_id, user=request.user)
    data = json.loads(request.body or '{}')
    domain = data.get('domain') or data.get('target')
    if not domain: return JsonResponse({'error':'domain required'}, status=400)
    # allow multiple comma separated
    created=[]
    for d in domain.split(','):
        d=d.strip()
        if not d: continue
        t = ReconTarget.objects.create(project=project, domain=d.lower())
        created.append(t.id)
        threading.Thread(target=run_recon_target, args=(t.id, data.get('modules')), daemon=True).start()
    project.targets_count = project.targets.count()
    project.save()
    return JsonResponse({'ok':True,'ids':created})

@login_required
def api_project_findings(request, project_id):
    project = get_object_or_404(ReconProject, id=project_id, user=request.user)
    q = request.GET.get('q','')
    ftype = request.GET.get('type','')
    findings = project.findings.all()
    if q: findings = findings.filter(Q(value__icontains=q) | Q(source__icontains=q))
    if ftype: findings = findings.filter(finding_type=ftype)
    data = list(findings.order_by('-confidence').values('id','finding_type','value','source','confidence','is_verified','metadata','created_at')[:500])
    return JsonResponse(data, safe=False)

@login_required
def api_search_all(request):
    q = request.GET.get('q','')
    if not q or len(q)<2: return JsonResponse([], safe=False)
    findings = ReconFinding.objects.filter(project__user=request.user).filter(Q(value__icontains=q) | Q(finding_type__icontains=q) | Q(source__icontains=q) | Q(project__name__icontains=q)).order_by('-confidence')[:200]
    data = [{'project':f.project.name,'target':f.target.domain if f.target else '','type':f.finding_type,'value':f.value,'source':f.source,'conf':f.confidence,'verified':f.is_verified} for f in findings]
    return JsonResponse(data, safe=False)

@login_required
def api_export_project(request, project_id):
    project = get_object_or_404(ReconProject, id=project_id, user=request.user)
    findings = list(project.findings.values())
    return JsonResponse({'project':{'name':project.name,'description':project.description}, 'targets':list(project.targets.values()), 'findings':findings})

def start(request): return recon_dashboard(request)
