from recon.services.whois_service import normalize_domain_input
"""
Views for the Recon app.

Provides a dashboard for managing ReconProject objects and individual
module views for triggering and displaying recon results.
"""
import json
import logging

from django.contrib import messages
from django.contrib.auth.decorators import login_required
from django.db.models import Count, Q
from datetime import datetime, date
from django.http import HttpResponse, JsonResponse
from core.ssrf import validate_target_url, SSRFBlocked
from django.shortcuts import get_object_or_404, redirect, render
from django.utils import timezone
from django.views.decorators.http import require_http_methods

from .models import (
    BucketFinding,
    CertificateDiscovery,
    DirectoryFinding,
    GitHubFinding,
    IPDiscovery,
    ReconProject,
    ReconTask,
    ScopeTarget,
    ServicePort,
    SubdomainResult,
    TechFingerprint,
    WhoisResult,
)

logger = logging.getLogger(__name__)



# ---------------------------------------------------------------------------
# Helpers — industry standard: auth scoping + single task-queue path
# ---------------------------------------------------------------------------

def _get_project(request, project_id):
    """Owner-scoped lookup. Legacy unowned projects (user=None) stay visible."""
    qs = ReconProject.objects.filter(pk=project_id)
    if request.user.is_authenticated:
        qs = qs.filter(Q(user=request.user) | Q(user__isnull=True))
    else:
        qs = qs.filter(user__isnull=True)
    return get_object_or_404(qs)

def _queue_task(request, project, task_type, target, celery_fn_name, redirect_name):
    """Create ReconTask + queue Celery. Returns redirect. One path for all 7 modules."""
    task = ReconTask.objects.create(project=project, task_type=task_type, target=target)
    try:
        from . import tasks as recon_tasks
        fn = getattr(recon_tasks, celery_fn_name)
        result = fn.delay(project.pk, target)
        task.celery_task_id = result.id
        task.save(update_fields=["celery_task_id"])
        messages.success(request, f"{task.get_task_type_display()} started for {target}.")
    except Exception as exc:
        logger.error("Failed to queue %s task: %s", task_type, exc)
        messages.warning(request, f"Task queued (runner may be offline): {exc}")
    return redirect(redirect_name, project_id=project.pk)

# ---------------------------------------------------------------------------
# Dashboard
# ---------------------------------------------------------------------------

@require_http_methods(['GET'])
@login_required
def dashboard(request):
    """Display all ReconProject objects with summary statistics."""
    qs = ReconProject.objects.filter(is_active=True)
    if request.user.is_authenticated:
        qs = qs.filter(Q(user=request.user) | Q(user__isnull=True))
    else:
        qs = qs.filter(user__isnull=True)
    # Project search (second black card)
    search = (request.GET.get("search") or "").strip()
    if search:
        qs = qs.filter(Q(name__icontains=search) | Q(description__icontains=search))
    projects = qs.annotate(task_count=Count("tasks")).prefetch_related("tasks")
    # Global findings search (first black card) + recent findings (bottom-right card)
    q = (request.GET.get("q") or "").strip()
    # Restrict findings to visible projects
    visible_ids = list(projects.values_list("id", flat=True))
    def _collect(model, value_fn, label, q_fields):
        items = model.objects.filter(project_id__in=visible_ids).select_related("project").order_by("-discovered_at" if hasattr(model, "discovered_at") else "-id")[:50]
        out = []
        for o in items:
            v = value_fn(o)
            if q:
                hay = " ".join(str(getattr(o, f, "") or "") for f in q_fields) + " " + str(v)
                if q.lower() not in hay.lower():
                    continue
            out.append({"value": v, "label": label, "project_name": o.project.name, "project_id": o.project_id})
        return out
    recent = []
    recent += _collect(SubdomainResult, lambda o: o.subdomain, "Subdomain", ["subdomain", "ip_address", "source", "title"])
    recent += _collect(ServicePort, lambda o: f"{o.host}:{o.port}/{o.protocol} {o.service_name}", "Port", ["host", "service_name", "service_version"])
    recent += _collect(DirectoryFinding, lambda o: o.full_url or o.path, "Directory", ["path", "full_url", "target_url"])
    recent += _collect(BucketFinding, lambda o: f"{o.provider}:{o.bucket_name}", "Bucket", ["bucket_name", "provider", "bucket_url"])
    recent += _collect(GitHubFinding, lambda o: o.repository or o.file_path or o.content[:80], "GitHub", ["repository", "file_path", "content"])
    recent += _collect(TechFingerprint, lambda o: f"{o.technology} {o.version}".strip(), "Fingerprint", ["technology", "version", "category", "target_url"])
    recent += _collect(WhoisResult, lambda o: o.domain, "WHOIS", ["domain", "registrar"])
    # Most recent first — keep stable order by slicing after sort by model order is fine, limit to 10 for card
    recent_findings = recent[:10]
    context = {"projects": projects, "recent_findings": recent_findings, "search": search, "q": q}
    return render(request, "recon/dashboard.html", context)


# ---------------------------------------------------------------------------
# Project management
# ---------------------------------------------------------------------------

@require_http_methods(['GET', 'POST'])
@login_required
def create_project(request):
    """Form to create a new ReconProject."""
    if request.method == 'POST':
        name = request.POST.get('name', '').strip()
        description = request.POST.get('description', '').strip()
        if not name:
            messages.error(request, 'Project name is required.')
            return render(request, 'recon/create_project.html')
        project = ReconProject.objects.create(
            name=name,
            description=description,
            user=request.user if request.user.is_authenticated else None,
        )
        messages.success(request, f'Project "{project.name}" created.')
        return redirect('recon:project_detail', project_id=project.pk)
    return render(request, 'recon/create_project.html')


@require_http_methods(['GET', 'POST'])
@login_required
def project_detail(request, project_id):
    """Project overview: scope targets, module links, task history."""
    project = _get_project(request, project_id)

    if request.method == 'POST':
        target = request.POST.get('target', '').strip()
        target_type = request.POST.get('target_type', 'domain')
        if target:
            ScopeTarget.objects.get_or_create(
                project=project,
                target=target,
                defaults={'target_type': target_type},
            )
            messages.success(request, f'Target "{target}" added.')
        return redirect('recon:project_detail', project_id=project.pk)

    tasks = project.tasks.order_by('-created_at')[:20]
    targets = project.targets.all()
    context = {
        'project': project,
        'tasks': tasks,
        'targets': targets,
        'target_type_choices': ScopeTarget.TARGET_TYPE_CHOICES,
        # Result counts for module badges
        'whois_count': project.whois_results.count(),
        'subdomain_count': project.subdomains.count(),
        'service_count': project.services.filter(is_open=True).count(),
        'directory_count': project.directories.count(),
        'bucket_count': project.buckets.count(),
        'github_count': project.github_findings.count(),
        'fingerprint_count': project.tech_fingerprints.count(),
        # Recent results for inline preview
        'recent_whois': project.whois_results.all()[:3],
        'recent_subdomains': project.subdomains.all()[:5],
        'recent_services': project.services.filter(is_open=True)[:5],
        'recent_directories': project.directories.all()[:5],
        'recent_buckets': project.buckets.all()[:5],
        'recent_github': project.github_findings.all()[:5],
        'recent_fingerprints': project.tech_fingerprints.all()[:5],
    }
    return render(request, 'recon/project_detail.html', context)


# ---------------------------------------------------------------------------
# WHOIS
# ---------------------------------------------------------------------------

def _clean_domain(raw):
    """'https://app.example.com/foo?x=1' -> 'app.example.com'
    'http/com.example.com' -> 'com.example.com'"""
    return normalize_domain_input(raw)

@require_http_methods(['POST'])
@login_required
def whois_lookup(request, project_id):
    """Trigger a WHOIS lookup for the supplied domain."""
    project = _get_project(request, project_id)
    domain = request.POST.get('domain', '').strip()
    domain = normalize_domain_input(domain)
    domain = _clean_domain(domain)
    if not domain:
        messages.error(request, 'Please supply a domain.')
        return redirect('recon:whois_results', project_id=project.pk)
    # Reject IPs, reversed / doubled input, and fake TLDs before queueing
    import ipaddress
    try:
        ipaddress.ip_address(domain)
        is_ip = True
    except ValueError:
        is_ip = False
    import tldextract
    ext = tldextract.extract(domain)
    if is_ip or not ext.domain or not ext.suffix:
        messages.error(request, 'Please supply a valid domain, e.g. example.com.')
        return redirect('recon:whois_results', project_id=project.pk)

    return _queue_task(request, project, 'whois', domain, 'run_whois_lookup', 'recon:whois_results')


@require_http_methods(['GET', 'POST'])
@login_required
def whois_results(request, project_id):
    """Display WhoisResult records for the project."""
    project = _get_project(request, project_id)
    if request.method == 'POST':
        return whois_lookup(request, project_id)
    results = project.whois_results.all()
    failed_tasks = project.tasks.filter(task_type='whois', status='failed').order_by('-completed_at')[:5]
    active_tasks = project.tasks.filter(task_type='whois', status__in=['pending', 'running']).order_by('-created_at')
    context = {'project': project, 'results': results, 'failed_tasks': failed_tasks, 'active_tasks': active_tasks}
    return render(request, 'recon/whois_results.html', context)


# ---------------------------------------------------------------------------
# Subdomain enumeration
# ---------------------------------------------------------------------------

@require_http_methods(['POST'])
@login_required
def subdomain_enum(request, project_id):
    """Start subdomain enumeration for the supplied domain."""
    project = _get_project(request, project_id)
    domain = request.POST.get('domain', '').strip()
    domain = normalize_domain_input(domain)
    if not domain:
        messages.error(request, 'Please supply a domain.')
        return redirect('recon:subdomain_results', project_id=project.pk)
    import tldextract
    ext = tldextract.extract(domain)
    if not ext.domain or not ext.suffix:
        messages.error(request, f'Please supply a valid domain, e.g. example.com. Got: {domain}')
        return redirect('recon:subdomain_results', project_id=project.pk)

    return _queue_task(request, project, 'subdomain_enum', domain, 'run_subdomain_enum', 'recon:subdomain_results')


@require_http_methods(['GET', 'POST'])
@login_required
@login_required
def takeover_recheck(request, project_id):
    """Re-run takeover check for one subdomain (?subdomain=...) or all."""
    from .services.takeover_service import check_takeover
    from django.utils import timezone
    project = _get_project(request, project_id)
    sub = request.GET.get("subdomain", "").strip()
    qs = project.subdomains.all()
    if sub:
        qs = qs.filter(subdomain=sub)
    checked = vuln = 0
    for obj in qs:
        try:
            tk = check_takeover(obj.subdomain)
            obj.cname = tk.get("cname", "")
            obj.takeover_status = tk.get("status", "CHECK")
            obj.takeover_service = tk.get("service", "")
            obj.takeover_evidence = tk.get("evidence", "")
            obj.takeover_checked_at = timezone.now()
            obj.save(update_fields=["cname","takeover_status","takeover_service","takeover_evidence","takeover_checked_at"])
            checked += 1
            if tk.get("status") == "VULNERABLE":
                vuln += 1
        except Exception as e:
            print(f"takeover recheck failed {obj.subdomain}: {e}")
    messages.success(request, f"Takeover recheck done: {checked} checked, {vuln} vulnerable.")
    return redirect("recon:subdomain_results", project_id=project.pk)

def subdomain_results(request, project_id):
    """Display SubdomainResult records for the project."""
    project = _get_project(request, project_id)
    if request.method == 'POST':
        return subdomain_enum(request, project_id)
    results = project.subdomains.all()
    failed_tasks = project.tasks.filter(task_type='subdomain_enum', status='failed').order_by('-completed_at')[:5]
    active_tasks = project.tasks.filter(task_type='subdomain_enum', status__in=['pending', 'running']).order_by('-created_at')
    context = {'project': project, 'results': results, 'failed_tasks': failed_tasks, 'active_tasks': active_tasks}
    return render(request, 'recon/subdomains.html', context)


# ---------------------------------------------------------------------------
# Services / ports
# ---------------------------------------------------------------------------

@require_http_methods(['POST'])
@login_required
def service_scan(request, project_id):
    """Start a port scan for the supplied host."""
    project = _get_project(request, project_id)
    host = request.POST.get('host', '').strip()
    if not host:
        messages.error(request, 'Please supply a host.')
        return redirect('recon:service_results', project_id=project.pk)

    return _queue_task(request, project, 'port_scan', host, 'run_port_scan', 'recon:service_results')


@require_http_methods(['GET', 'POST'])
@login_required
def service_results(request, project_id):
    """Display ServicePort records for the project."""
    project = _get_project(request, project_id)
    if request.method == 'POST':
        return service_scan(request, project_id)
    results = project.services.all()
    failed_tasks = project.tasks.filter(task_type='port_scan', status='failed').order_by('-completed_at')[:5]
    active_tasks = project.tasks.filter(task_type='port_scan', status__in=['pending', 'running']).order_by('-created_at')
    context = {'project': project, 'results': results, 'failed_tasks': failed_tasks, 'active_tasks': active_tasks}
    return render(request, 'recon/services.html', context)


# ---------------------------------------------------------------------------
# Directory brute-force
# ---------------------------------------------------------------------------

@require_http_methods(['POST'])
@login_required
def directory_bruteforce(request, project_id):
    """Start directory brute-force for the supplied URL."""
    project = _get_project(request, project_id)
    target_url = request.POST.get('target_url', '').strip()
    if target_url and not target_url.startswith(('http://', 'https://')):
        target_url = 'https://' + target_url.lstrip('/')
    if not target_url:
        messages.error(request, 'Please supply a target URL.')
        return redirect('recon:directory_results', project_id=project.pk)
    try:
        target_url = validate_target_url(target_url)
    except SSRFBlocked as e:
        messages.error(request, f'Blocked target: {e}')
        return redirect('recon:directory_results', project_id=project.pk)

    return _queue_task(request, project, 'directory_brute', target_url, 'run_directory_bruteforce', 'recon:directory_results')


@require_http_methods(['GET', 'POST'])
@login_required
def directory_results(request, project_id):
    """Display DirectoryFinding records for the project."""
    project = _get_project(request, project_id)
    if request.method == 'POST':
        return directory_bruteforce(request, project_id)
    results = project.directories.all()
    failed_tasks = project.tasks.filter(task_type='directory_brute', status='failed').order_by('-completed_at')[:5]
    active_tasks = project.tasks.filter(task_type='directory_brute', status__in=['pending', 'running']).order_by('-created_at')
    context = {'project': project, 'results': results, 'failed_tasks': failed_tasks, 'active_tasks': active_tasks}
    return render(request, 'recon/directories.html', context)


# ---------------------------------------------------------------------------
# Bucket discovery
# ---------------------------------------------------------------------------

@require_http_methods(['POST'])
@login_required
def bucket_discovery(request, project_id):
    """Start bucket discovery for the supplied keyword."""
    project = _get_project(request, project_id)
    keyword = request.POST.get('keyword', '').strip()
    if not keyword:
        messages.error(request, 'Please supply a keyword.')
        return redirect('recon:bucket_results', project_id=project.pk)

    return _queue_task(request, project, 'bucket_discovery', keyword, 'run_bucket_discovery', 'recon:bucket_results')


@require_http_methods(['GET', 'POST'])
@login_required
def bucket_results(request, project_id):
    """Display BucketFinding records for the project."""
    project = _get_project(request, project_id)
    if request.method == 'POST':
        return bucket_discovery(request, project_id)
    results = project.buckets.all()
    failed_tasks = project.tasks.filter(task_type='bucket_discovery', status='failed').order_by('-completed_at')[:5]
    active_tasks = project.tasks.filter(task_type='bucket_discovery', status__in=['pending', 'running']).order_by('-created_at')
    context = {'project': project, 'results': results, 'failed_tasks': failed_tasks, 'active_tasks': active_tasks}
    return render(request, 'recon/buckets.html', context)


# ---------------------------------------------------------------------------
# GitHub recon
# ---------------------------------------------------------------------------

@require_http_methods(['POST'])
@login_required
def github_recon(request, project_id):
    """Start GitHub reconnaissance for the supplied organisation."""
    project = _get_project(request, project_id)
    org_name = request.POST.get('org_name', '').strip()
    if not org_name:
        messages.error(request, 'Please supply a GitHub organisation name.')
        return redirect('recon:github_results', project_id=project.pk)

    return _queue_task(request, project, 'github_recon', org_name, 'run_github_recon', 'recon:github_results')


@require_http_methods(['GET', 'POST'])
@login_required
def github_results(request, project_id):
    """Display GitHubFinding records for the project."""
    project = _get_project(request, project_id)
    if request.method == 'POST':
        return github_recon(request, project_id)
    results = project.github_findings.all()
    failed_tasks = project.tasks.filter(task_type='github_recon', status='failed').order_by('-completed_at')[:5]
    active_tasks = project.tasks.filter(task_type='github_recon', status__in=['pending', 'running']).order_by('-created_at')
    context = {'project': project, 'results': results, 'failed_tasks': failed_tasks, 'active_tasks': active_tasks}
    return render(request, 'recon/github_recon.html', context)


# ---------------------------------------------------------------------------
# Fingerprinting
# ---------------------------------------------------------------------------

@require_http_methods(['POST'])
@login_required
def fingerprint_scan(request, project_id):
    """Start tech-stack fingerprinting for the supplied URL."""
    project = _get_project(request, project_id)
    target_url = request.POST.get('target_url', '').strip()
    if not target_url:
        messages.error(request, 'Please supply a target URL.')
        return redirect('recon:fingerprint_results', project_id=project.pk)
    try:
        target_url = validate_target_url(target_url)
    except SSRFBlocked as e:
        messages.error(request, f'Blocked target: {e}')
        return redirect('recon:fingerprint_results', project_id=project.pk)

    task = ReconTask.objects.create(
        project=project,
        task_type='fingerprinting',
        target=target_url,
    )
    try:
        from .tasks import run_fingerprinting
        result = run_fingerprinting.delay(project.pk, target_url)
        task.celery_task_id = result.id
        task.save(update_fields=['celery_task_id'])
        messages.success(request, f'Fingerprinting started for {target_url}.')
    except Exception as exc:
        logger.warning("Celery unavailable, running fingerprinting synchronously: %s", exc)
        try:
            from .tasks import _do_fingerprinting
            _do_fingerprinting(project.pk, target_url, task_obj=task)
            messages.success(request, f'Fingerprinting complete for {target_url}.')
        except Exception as sync_exc:
            logger.error("Synchronous fingerprinting also failed for %s: %s", target_url, sync_exc)
            messages.error(request, f'Fingerprinting failed: {sync_exc}')
    return redirect('recon:fingerprint_results', project_id=project.pk)


@require_http_methods(['GET', 'POST'])
@login_required
def fingerprint_results(request, project_id):
    """Display TechFingerprint records for the project."""
    project = _get_project(request, project_id)
    if request.method == 'POST':
        return fingerprint_scan(request, project_id)
    results = project.tech_fingerprints.all()
    failed_tasks = project.tasks.filter(task_type='fingerprinting', status='failed').order_by('-completed_at')[:5]
    active_tasks = project.tasks.filter(task_type='fingerprinting', status__in=['pending', 'running']).order_by('-created_at')
    context = {'project': project, 'results': results, 'failed_tasks': failed_tasks, 'active_tasks': active_tasks}
    return render(request, 'recon/fingerprint.html', context)


# ---------------------------------------------------------------------------
# Report
# ---------------------------------------------------------------------------

@require_http_methods(['GET'])
@login_required
def generate_report(request, project_id):
    """Generate a full recon report aggregating all findings."""
    project = _get_project(request, project_id)
    context = {
        'project': project,
        'whois_results': project.whois_results.all(),
        'subdomains': project.subdomains.all(),
        'services': project.services.filter(is_open=True),
        'directories': project.directories.all(),
        'buckets': project.buckets.all(),
        'github_findings': project.github_findings.all(),
        'tech_fingerprints': project.tech_fingerprints.all(),
        'certificates': project.certificates.all(),
        'ip_discoveries': project.ip_discoveries.all(),
        'tasks': project.tasks.all(),
        'running_tasks': project.tasks.filter(status__in=['pending', 'running']),
        'has_any_data': any([
            project.whois_results.exists(),
            project.subdomains.exists(),
            project.services.filter(is_open=True).exists(),
            project.directories.exists(),
            project.buckets.exists(),
            project.github_findings.exists(),
            project.tech_fingerprints.exists(),
        ]),
    }
    return render(request, 'recon/report.html', context)


# ---------------------------------------------------------------------------
# Task status API
# ---------------------------------------------------------------------------

@require_http_methods(['GET'])
@login_required
@login_required
def task_status_api(request, task_id):
    """JSON: {success, data} or {success:false, error}."""
    try:
        task = ReconTask.objects.select_related("project").get(pk=task_id)
    except ReconTask.DoesNotExist:
        return JsonResponse({"success": False, "error": "Task not found"}, status=404)
    if task.project.user_id is not None and task.project.user_id != request.user.id:
        return JsonResponse({"success": False, "error": "Not found"}, status=404)
    return JsonResponse({"success": True, "data": {
        "id": task.pk, "task_type": task.task_type, "status": task.status,
        "progress": task.progress, "target": task.target,
        "result_summary": task.result_summary, "error_message": task.error_message,
        "created_at": task.created_at.isoformat(),
        "started_at": task.started_at.isoformat() if task.started_at else None,
        "completed_at": task.completed_at.isoformat() if task.completed_at else None,
    }})


def project_active_tasks_api(request, project_id):
    """JSON endpoint returning all pending/running tasks for a project."""
    project = _get_project(request, project_id)
    tasks = project.tasks.filter(status__in=['pending', 'running']).values(
        'id', 'task_type', 'status', 'progress', 'target', 'result_summary',
        'created_at', 'started_at',
    )
    return JsonResponse({'success': True, 'tasks': list(tasks)})


def _serialize_for_json(obj):
    """Convert model instances to JSON-serialisable dicts."""
    if isinstance(obj, (datetime, date)):
        return obj.isoformat()
    raise TypeError(f'Object of type {type(obj)} is not JSON serialisable')


@require_http_methods(['GET'])
@login_required
@login_required
def export_report_json(request, project_id):
    """Export all recon findings as a downloadable JSON report."""
    project = _get_project(request, project_id)

    def whois_to_dict(r):
        return {
            'domain': r.domain,
            'registrar': r.registrar,
            'registrant_name': r.registrant_name,
            'registrant_email': r.registrant_email,
            'registrant_org': r.registrant_org,
            'creation_date': r.creation_date,
            'expiration_date': r.expiration_date,
            'name_servers': r.name_servers,
            'queried_at': r.queried_at.isoformat() if r.queried_at else None,
        }

    def subdomain_to_dict(r):
        return {
            'subdomain': r.subdomain,
            'ip_address': r.ip_address,
            'is_alive': r.is_alive,
            'status_code': r.status_code,
            'source': r.source,
            'discovered_at': r.discovered_at.isoformat() if r.discovered_at else None,
        }

    def service_to_dict(r):
        return {
            'host': r.host,
            'port': r.port,
            'protocol': r.protocol,
            'service_name': r.service_name,
            'service_version': r.service_version,
            'is_open': r.is_open,
            'source': r.source,
        }

    def directory_to_dict(r):
        return {
            'path': r.path,
            'full_url': r.full_url,
            'status_code': r.status_code,
            'content_length': r.content_length,
            'content_type': r.content_type,
            'is_interesting': r.is_interesting,
        }

    def bucket_to_dict(r):
        return {
            'bucket_name': r.bucket_name,
            'bucket_url': r.bucket_url,
            'provider': r.provider,
            'is_public': r.is_public,
            'is_listable': r.is_listable,
            'is_writable': r.is_writable,
            'discovered_at': r.discovered_at.isoformat() if r.discovered_at else None,
        }

    def github_to_dict(r):
        return {
            'finding_type': r.finding_type,
            'repository': r.repository,
            'url': r.url,
            'file_path': r.file_path,
            'severity': r.severity,
            'is_verified': r.is_verified,
            'discovered_at': r.discovered_at.isoformat() if r.discovered_at else None,
        }

    def fingerprint_to_dict(r):
        return {
            'technology': r.technology,
            'version': r.version,
            'category': r.category,
            'confidence': r.confidence,
            'cve_count': r.cve_count,
            'evidence': r.evidence,
        }

    report_data = {
        'project': {
            'id': project.pk,
            'name': project.name,
            'description': project.description,
            'created_at': project.created_at.isoformat(),
        },
        'generated_at': timezone.now().isoformat(),
        'whois_results': [whois_to_dict(r) for r in project.whois_results.all()],
        'subdomains': [subdomain_to_dict(r) for r in project.subdomains.all()],
        'services': [service_to_dict(r) for r in project.services.filter(is_open=True)],
        'directories': [directory_to_dict(r) for r in project.directories.all()],
        'buckets': [bucket_to_dict(r) for r in project.buckets.all()],
        'github_findings': [github_to_dict(r) for r in project.github_findings.all()],
        'tech_fingerprints': [fingerprint_to_dict(r) for r in project.tech_fingerprints.all()],
    }

    json_bytes = json.dumps(report_data, indent=2, default=_serialize_for_json).encode('utf-8')
    filename = f'recon_report_{project.pk}.json'
    response = HttpResponse(json_bytes, content_type='application/json')
    response['Content-Disposition'] = f'attachment; filename="{filename}"'
    return response
