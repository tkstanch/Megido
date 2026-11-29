from django.shortcuts import render, get_object_or_404, redirect
from django.contrib.auth.decorators import login_required
from django.db.models import Q
from django.utils import timezone
from .models import ForensicCase, Evidence, ForensicArtifact, TimelineEvent, ForensicReport
import hashlib, mimetypes, os, json, subprocess

@login_required
def forensics_dashboard(request):
    q = request.GET.get('q','')
    case_type = request.GET.get('type','')
    cases = ForensicCase.objects.all()
    if q: cases = cases.filter(Q(title__icontains=q) | Q(case_id__icontains=q) | Q(tags__icontains=q))
    if case_type: cases = cases.filter(case_type=case_type)
    stats = {
        'total_cases': ForensicCase.objects.count(),
        'open_cases': ForensicCase.objects.filter(status='open').count(),
        'total_evidence': Evidence.objects.count(),
        'total_evidences': Evidence.objects.count(),
        'malicious_artifacts': ForensicArtifact.objects.filter(is_malicious=True).count(),
        'threats': ForensicArtifact.objects.filter(is_malicious=True).count(),
        'yara_hits': ForensicArtifact.objects.filter(artifact_type='yara_match').count(),
    }
    recent_artifacts = ForensicArtifact.objects.select_related('evidence','evidence__case').order_by('-created_at')[:20]
    # Provide both stats dict and flat vars for dashboard compatibility
    ctx = {'cases': cases[:50], 'stats': stats, 'recent_artifacts': recent_artifacts, 'query': q, 'case_types': ForensicCase.CASE_TYPES}
    ctx.update(stats)  # so dashboard.html can use {{ total_cases }} directly
    return render(request, 'forensics/dashboard.html', ctx)

@login_required
def case_detail(request, case_id):
    case = get_object_or_404(ForensicCase, case_id=case_id)
    evidences = case.evidences.all().order_by('-collected_at')
    artifacts = ForensicArtifact.objects.filter(evidence__case=case).order_by('-created_at')
    timeline = case.timeline.order_by('-timestamp')
    search = request.GET.get('search','')
    if search: artifacts = artifacts.filter(Q(name__icontains=search) | Q(value__icontains=search) | Q(artifact_type__icontains=search))
    return render(request, 'forensics/case_detail.html', {'case': case, 'evidences': evidences, 'artifacts': artifacts[:200], 'timeline': timeline, 'search': search})

@login_required
def create_case(request):
    if request.method == 'POST':
        c = ForensicCase.objects.create(title=request.POST.get('title'), case_type=request.POST.get('case_type','disk'), description=request.POST.get('description',''), tags=request.POST.get('tags',''), investigator=request.user)
        c.chain_of_custody.append({'action':'Case Created','by':request.user.username,'note':f'{c.case_id} created'})
        c.save()
        TimelineEvent.objects.create(case=c, timestamp=timezone.now(), source='System', event_type='case_created', description=f'Case {c.case_id} - {c.title} created by {request.user.username}')
        return redirect('forensics:case_detail', case_id=c.case_id)
    return render(request, 'forensics/create_case.html', {'case_types': ForensicCase.CASE_TYPES})

@login_required
def upload_evidence(request, case_id):
    case = get_object_or_404(ForensicCase, case_id=case_id)
    if request.method == 'POST':
        # FIX: accept both 'files' (plural) and 'file' (singular)
        files = request.FILES.getlist('files')
        if not files:
            if 'file' in request.FILES:
                files = [request.FILES['file']]
            elif 'evidence_file' in request.FILES:
                files = [request.FILES['evidence_file']]

        print(f"[UPLOAD DEBUG] Got {len(files)} files for case {case_id}")

        evidence_type = request.POST.get('evidence_type','file')
        # Normalize evidence_type to match model choices
        valid_types = [x[0] for x in Evidence.EVIDENCE_TYPES]
        if evidence_type not in valid_types:
            # map common aliases
            mapping = {'disk_image':'disk_image','memory_dump':'memory_dump','network_pcap':'pcap','pcap':'pcap','log_file':'log','malware_sample':'file','file':'file','disk':'disk_image','memory':'memory_dump'}
            evidence_type = mapping.get(evidence_type, 'file')

        for f in files:
            ev = Evidence.objects.create(case=case, name=f.name, evidence_type=evidence_type, file=f, collected_from=request.POST.get('collected_from','web upload'), collected_by=request.user.username)
            try:
                f.seek(0)
                data = f.read(10*1024*1024)  # hash first 10MB for speed
                ev.md5 = hashlib.md5(data).hexdigest()
                ev.sha256 = hashlib.sha256(data).hexdigest()
                ev.sha1 = hashlib.sha1(data).hexdigest()
                ev.mime_type = mimetypes.guess_type(f.name)[0] or 'application/octet-stream'
                ev.size = f.size
                ev.save()
                print(f"[UPLOAD] Saved evidence {ev.name} sha256={ev.sha256}")

                # Timeline: uploading
                TimelineEvent.objects.create(case=case, timestamp=timezone.now(), source=ev.name, event_type='evidence_uploaded', description=f'Uploaded {ev.name} ({ev.size} bytes) - SHA256 {ev.sha256[:16]}...', evidence=ev)

                # Timeline: scanning start
                TimelineEvent.objects.create(case=case, timestamp=timezone.now(), source=ev.name, event_type='scan_started', description=f'Starting ClamAV + YARA scan for {ev.name}', evidence=ev)

                analyze_evidence(ev)

                # Timeline: scan done
                TimelineEvent.objects.create(case=case, timestamp=timezone.now(), source=ev.name, event_type='scan_completed', description=f'Scan completed for {ev.name} - {ev.artifacts.count()} artifacts found', evidence=ev)

            except Exception as e:
                print(f"[UPLOAD ERROR] {e}")
                import traceback; traceback.print_exc()
                TimelineEvent.objects.create(case=case, timestamp=timezone.now(), source=ev.name, event_type='error', description=f'Error analyzing {ev.name}: {e}', evidence=ev)

        return redirect('forensics:case_detail', case_id=case_id)
    return render(request, 'forensics/upload.html', {'case': case, 'types': Evidence.EVIDENCE_TYPES})

def analyze_evidence(evidence):
    try:
        from .services.analyzers import ForensicsAnalyzer
        analyzer = ForensicsAnalyzer(evidence)
        artifacts = analyzer.run()
        print(f"[Forensics Pro] Analyzed {evidence.name} -> {len(artifacts) if artifacts else 0} artifacts")
        return artifacts
    except Exception as e:
        print(f"analyze error {e}")
        import traceback; traceback.print_exc()
        # Fallback minimal artifact so UI shows something
        try:
            path = evidence.file.path if evidence.file else None
            if path and os.path.exists(path):
                stat = os.stat(path)
                ForensicArtifact.objects.create(evidence=evidence, artifact_type='metadata', name=f'Metadata: {evidence.name}', value=f'Size: {stat.st_size} bytes, Mime: {evidence.mime_type}, SHA256: {evidence.sha256}', metadata={'size': stat.st_size}, confidence=100)
                ForensicArtifact.objects.create(evidence=evidence, artifact_type='hash_match', name=f'SHA256 {evidence.sha256[:16]}', value=evidence.sha256, metadata={}, confidence=100)
                print(f"[Fallback] Created metadata artifacts for {evidence.name}")
        except Exception as ex:
            print(f"Fallback error {ex}")
        return []

@login_required
def search_artifacts(request):
    q = request.GET.get('q',''); artifacts = ForensicArtifact.objects.select_related('evidence','evidence__case').order_by('-created_at')
    if q: artifacts = artifacts.filter(Q(name__icontains=q) | Q(value__icontains=q) | Q(artifact_type__icontains=q))
    return render(request, 'forensics/search.html', {'artifacts': artifacts[:100], 'q': q})

@login_required
def generate_report(request, case_id):
    case = get_object_or_404(ForensicCase, case_id=case_id)
    artifacts = ForensicArtifact.objects.filter(evidence__case=case)
    ForensicReport.objects.create(case=case, title=f'Forensic Report - {case.case_id}', summary=f'Case {case.title} with {artifacts.count()} artifacts', findings=[{'type':a.artifact_type,'name':a.name} for a in artifacts[:50]], iocs=[{'name':a.name} for a in artifacts if a.is_malicious], generated_by=request.user)
    TimelineEvent.objects.create(case=case, timestamp=timezone.now(), source='System', event_type='report_generated', description=f'Report generated for case {case.case_id} - {artifacts.count()} artifacts')
    return redirect('forensics:case_detail', case_id=case_id)
