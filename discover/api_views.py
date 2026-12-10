"""
REST API views for the Discover app.
"""
from rest_framework import viewsets, status, filters
from rest_framework.decorators import action, api_view, permission_classes
from rest_framework.response import Response
from rest_framework.permissions import IsAuthenticated, AllowAny
from rest_framework.pagination import PageNumberPagination
from django.db.models import Q, Count
from django.utils import timezone
import json
import threading
import logging

from .models import Scan, SensitiveFinding
from .serializers import (
    ScanSerializer, ScanListSerializer, ScanCreateSerializer,
    SensitiveFindingSerializer, SensitiveFindingListSerializer,
    ScanStatusSerializer
)
from .utils import (
    collect_wayback_urls, 
    collect_shodan_data, 
    collect_hunter_emails,
    collect_leakcheck,
    collect_holehe,
    collect_dns_data,
    collect_cert_data,
    collect_sherlock_data,
    extract_domain,
    search_google_dorks
)
from .dorks import generate_dorks_for_target
from .views import run_sensitive_scan_async
from .export_utils import (
    export_scans_to_json_file,
    export_findings_to_csv,
    export_findings_to_json,
    export_to_sarif,
    import_scan_from_json,
)
from .audit import audit_logger


logger = logging.getLogger(__name__)


class StandardResultsSetPagination(PageNumberPagination):
    """Standard pagination class"""
    page_size = 20
    page_size_query_param = 'page_size'
    max_page_size = 100


class ScanViewSet(viewsets.ModelViewSet):
    """
    ViewSet for OSINT Scans.
    
    Provides:
    - list: Get all scans
    - retrieve: Get a specific scan
    - create: Start a new scan
    - update/partial_update: Update scan details
    - destroy: Delete a scan
    
    Custom actions:
    - status: Get real-time scan status
    - findings: Get findings for a scan with filtering
    - statistics: Get statistics about scans
    """
    queryset = Scan.objects.all()
    serializer_class = ScanSerializer
    pagination_class = StandardResultsSetPagination
    permission_classes = [AllowAny]  # Configure based on requirements
    filter_backends = [filters.SearchFilter, filters.OrderingFilter]
    search_fields = ['target']
    ordering_fields = ['scan_date', 'total_findings', 'high_risk_findings']
    ordering = ['-scan_date']
    
    def get_serializer_class(self):
        """Use different serializers for list vs detail views"""
        if self.action == 'list':
            return ScanListSerializer
        elif self.action == 'create':
            return ScanCreateSerializer
        return ScanSerializer
    
    def create(self, request, *args, **kwargs):
        """
        Create a new scan.
        
        POST /api/scans/
        {
            "target": "example.com",
            "enable_sensitive_scan": true,
            "enable_dork_search": false
        }
        """
        serializer = self.get_serializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        
        target = serializer.validated_data['target']
        enable_sensitive_scan = serializer.validated_data.get('enable_sensitive_scan', True)
        enable_dork_search = serializer.validated_data.get('enable_dork_search', False)
        
        # Clean target - KEEP original
        raw_target = serializer.validated_data['target'].strip()
        # Modules from UI checkboxes (dashboard now sends them)
        mods_raw = request.data.get('modules', None)
        if isinstance(mods_raw, str):
            mods = [m.strip() for m in mods_raw.split(',') if m.strip()]
        elif isinstance(mods_raw, list):
            mods = mods_raw
        else:
            mods = ['dns','certificates','wayback','sherlock','dorks','shodan','hunter','leakcheck','holehe']
        # normalise: UI sends 'cert' -> 'certificates'
        mods = ['certificates' if m in ('cert','certs') else m for m in mods]
        def want(n): return n in mods
        import ipaddress
        def is_ip(s):
            try: ipaddress.ip_address(s); return True
            except Exception: return False
        is_email = '@' in raw_target
        email = raw_target if is_email else None
        username = raw_target.lstrip('@') if (raw_target.startswith('@') or request.data.get('target_type')=='username') else None
        target = extract_domain(raw_target) if is_email else raw_target.lstrip('@').split('/')[0]
        kind = 'email' if is_email else ('username' if username else ('ip' if is_ip(target) else 'domain'))
        logger.info(f"Scan {raw_target} kind={kind} mods={mods}")
        ms = {}  # module_status: name -> {status, detail}
        def mark(n, status, detail=''):
            ms[n] = {'status': status, 'detail': str(detail)[:200]}
        wayback_results = {'urls': [], 'success': False}
        shodan_results = {'data': {}, 'success': False}
        hunter_results = {'emails': [], 'success': False}
        dns_res = {'records': {}, 'success': False}
        cert_res = {'cert': {}, 'success': False}
        sherlock_res = {'found': [], 'success': False}
        combined_emails = []
        # DNS
        if want('dns'):
            if kind in ('domain','ip') or (is_email and True):
                dns_res = collect_dns_data(target if kind!='email' else target)
                mark('dns', 'ok' if dns_res.get('success') else 'error', dns_res.get('error') or str(dns_res.get('records'))[:100])
            else: mark('dns', 'skipped', 'Needs domain/IP')
        else: mark('dns', 'off', 'Unchecked')
        # Certs
        if want('certificates'):
            if kind == 'domain':
                cert_res = collect_cert_data(target)
                mark('certificates', 'ok' if cert_res.get('success') else 'error', cert_res.get('error') or cert_res.get('cert',{}).get('notAfter',''))
            else: mark('certificates', 'skipped', 'Needs domain (not email/IP/username)')
        else: mark('certificates', 'off', 'Unchecked')
        # Wayback
        if want('wayback'):
            if kind == 'domain':
                wayback_results = collect_wayback_urls(target)
                mark('wayback', 'ok' if wayback_results.get('success') else 'error', wayback_results.get('error') or f"{len(wayback_results.get('urls',[]))} urls")
            else: mark('wayback', 'skipped', 'Needs domain')
        else: mark('wayback', 'off', 'Unchecked')
        # Sherlock
        if want('sherlock'):
            if kind == 'username' or (kind=='email' and username is None):
                u = username or (email.split('@')[0] if email else target)
                sherlock_res = collect_sherlock_data(u)
                mark('sherlock', 'ok', f"{len(sherlock_res.get('found',[]))} profiles")
            else: mark('sherlock', 'skipped', 'Needs username (use @name)')
        else: mark('sherlock', 'off', 'Unchecked')
        # Dorks
        dork_queries = generate_dorks_for_target(target)
        if want('dorks'):
            mark('dorks', 'ok', f"{len(dork_queries) if isinstance(dork_queries, (list,dict)) else 0} queries generated (search disabled)")
        else: mark('dorks', 'off', 'Unchecked')
        # Shodan
        if want('shodan'):
            if kind in ('domain','ip'):
                shodan_results = collect_shodan_data(target)
                mark('shodan', 'ok' if shodan_results.get('success') else 'error', shodan_results.get('error') or str(shodan_results.get('data',{}).get('ports')))
            else: mark('shodan', 'skipped', 'Needs IP/domain')
        else: mark('shodan', 'off', 'Unchecked')
        # Hunter
        if want('hunter'):
            if kind in ('domain','email'):
                hunter_results = collect_hunter_emails(target)
                combined_emails = list(hunter_results.get('emails', []))
                mark('hunter', 'ok' if hunter_results.get('success') else 'error', hunter_results.get('error') or f"{len(combined_emails)} emails")
            else: mark('hunter', 'skipped', 'Needs domain/email')
        else: mark('hunter', 'off', 'Unchecked')
        # LeakCheck + Holehe (email only)
        if is_email:
            if want('leakcheck'):
                leak = collect_leakcheck(email)
                mark('leakcheck', 'ok' if leak.get('success') else 'error', leak.get('error') or f"{len(leak.get('breaches',[]))} breaches")
            else:
                leak = {'breaches': [], 'error': 'Unchecked'}; mark('leakcheck', 'off', 'Unchecked')
            if want('holehe'):
                holehe = collect_holehe(email)
                mark('holehe', 'ok' if holehe.get('success') else 'error', holehe.get('error') or f"{len(holehe.get('accounts',[]))} accounts")
            else:
                holehe = {'accounts': [], 'error': 'Unchecked'}; mark('holehe', 'off', 'Unchecked')
            combined_emails.append({'email': email, 'leakcheck_breaches': leak.get('breaches', []), 'leakcheck_error': leak.get('error'), 'holehe_accounts': holehe.get('accounts', []), 'holehe_error': holehe.get('error'), 'source': 'leakcheck+holehe'})
        else:
            if want('leakcheck'): mark('leakcheck', 'skipped', 'Needs email')
            else: mark('leakcheck', 'off', 'Unchecked')
            if want('holehe'): mark('holehe', 'skipped', 'Needs email')
            else: mark('holehe', 'off', 'Unchecked')
        dork_results = {'search_enabled': False, 'api_configured': False, 'categories': {}, 'module_status': ms, 'module_data': {'dns': dns_res, 'cert': cert_res, 'sherlock': sherlock_res}}
        if enable_dork_search:
            dork_results = {**dork_results, **search_google_dorks(target, dork_queries)}
        scan = Scan.objects.create(target=raw_target, wayback_urls=json.dumps(wayback_results.get('urls', [])), shodan_data=json.dumps(shodan_results.get('data', {})), hunter_data=json.dumps(combined_emails), dork_queries=json.dumps(dork_queries), dork_results=json.dumps(dork_results), total_urls=len(wayback_results.get('urls', [])), total_emails=len(combined_emails), sensitive_scan_completed=True)
        if enable_sensitive_scan:
            urls = wayback_results.get('urls', [])
            if urls:
                url_list = [u.get('original') if isinstance(u, dict) else u for u in urls]
                thread = threading.Thread(target=run_sensitive_scan_async, args=(scan.id, url_list), daemon=True)
                thread.start()
        # Return created scan


        response_serializer = ScanSerializer(scan)
        return Response(response_serializer.data, status=status.HTTP_201_CREATED)
    
    @action(detail=True, methods=['get'])
    def status(self, request, pk=None):
        """
        Get real-time status of a scan.
        
        GET /api/scans/{id}/status/
        """
        scan = self.get_object()
        serializer = ScanStatusSerializer({
            'scan_id': scan.id,
            'target': scan.target,
            'scan_completed': True,
            'sensitive_scan_completed': scan.sensitive_scan_completed,
            'total_findings': scan.total_findings,
            'high_risk_findings': scan.high_risk_findings,
            'scan_date': scan.scan_date,
        })
        return Response(serializer.data)
    
    @action(detail=True, methods=['get'])
    def findings(self, request, pk=None):
        """
        Get findings for a scan with filtering options.
        
        GET /api/scans/{id}/findings/?severity=critical&verified=true
        """
        scan = self.get_object()
        findings = scan.sensitive_findings.all()
        
        # Apply filters
        severity = request.query_params.get('severity')
        if severity:
            findings = findings.filter(severity=severity)
        
        verified = request.query_params.get('verified')
        if verified is not None:
            findings = findings.filter(verified=verified.lower() == 'true')
        
        false_positive = request.query_params.get('false_positive')
        if false_positive is not None:
            findings = findings.filter(false_positive=false_positive.lower() == 'true')
        
        finding_type = request.query_params.get('type')
        if finding_type:
            findings = findings.filter(finding_type__icontains=finding_type)
        
        # Paginate results
        page = self.paginate_queryset(findings)
        if page is not None:
            serializer = SensitiveFindingSerializer(page, many=True)
            return self.get_paginated_response(serializer.data)
        
        serializer = SensitiveFindingSerializer(findings, many=True)
        return Response(serializer.data)
    
    @action(detail=False, methods=['get'])
    def statistics(self, request):
        """
        Get overall statistics about all scans.
        
        GET /api/scans/statistics/
        """
        total_scans = Scan.objects.count()
        total_findings = Scan.objects.aggregate(
            total=Count('sensitive_findings')
        )['total'] or 0
        
        recent_scans = Scan.objects.filter(
            scan_date__gte=timezone.now() - timezone.timedelta(days=7)
        ).count()
        
        high_risk_scans = Scan.objects.filter(
            high_risk_findings__gt=0
        ).count()
        
        # Findings by severity across all scans
        severity_stats = SensitiveFinding.objects.aggregate(
            critical=Count('id', filter=Q(severity='critical')),
            high=Count('id', filter=Q(severity='high')),
            medium=Count('id', filter=Q(severity='medium')),
            low=Count('id', filter=Q(severity='low')),
            info=Count('id', filter=Q(severity='info')),
        )
        
        return Response({
            'total_scans': total_scans,
            'total_findings': total_findings,
            'recent_scans_last_7_days': recent_scans,
            'scans_with_high_risk_findings': high_risk_scans,
            'findings_by_severity': severity_stats,
        })
    
    @action(detail=False, methods=['get'], url_path='export')
    def export(self, request):
        """
        Export scans to JSON format.
        
        GET /api/scans/export/?format=json
        """
        scan_ids = request.query_params.get('scan_ids', '').split(',')
        if scan_ids and scan_ids[0]:
            scans = Scan.objects.filter(id__in=scan_ids)
        else:
            scans = Scan.objects.all()[:100]  # Limit to 100 scans
        
        # Log export
        audit_logger.log_data_export(
            request.user if request.user.is_authenticated else None,
            'scans',
            scans.count(),
            request
        )
        
        return export_scans_to_json_file(scans)
    
    @action(detail=True, methods=['get'])
    def export_single(self, request, pk=None):
        """
        Export a single scan to JSON format.
        
        GET /api/scans/{id}/export_single/
        """
        scan = self.get_object()
        
        # Log export
        audit_logger.log_data_export(
            request.user if request.user.is_authenticated else None,
            'scan',
            1,
            request
        )
        
        fmt = (request.query_params.get('format') or request.query_params.get('export_format') or 'json').lower()
        if fmt == 'csv':
            import csv, io
            from django.http import HttpResponse
            dr = json.loads(scan.dork_results or '{}') if scan.dork_results else {}
            ms = dr.get('module_status', {})
            md = dr.get('module_data', {})
            hunter = json.loads(scan.hunter_data or '[]') if scan.hunter_data else []
            holehe = []
            for e in hunter:
                if isinstance(e, dict):
                    holehe += [a.get('site') if isinstance(a, dict) else str(a) for a in (e.get('holehe_accounts') or [])]
            rows = [['section','key','value']]
            rows.append(['scan','target',scan.target])
            rows.append(['scan','scan_date',str(scan.scan_date)])
            for k,v in ms.items(): rows.append(['module',k,f"{v.get('status')} - {v.get('detail','')}"])
            for a in holehe: rows.append(['holehe','account',a])
            for e in hunter:
                if isinstance(e, dict):
                    rows.append(['hunter','email',e.get('email','')])
                    for b in (e.get('leakcheck_breaches') or []): rows.append(['leakcheck','breach',str(b)])
            for f in scan.sensitive_findings.all(): rows.append(['finding',f.finding_type,f"{f.severity} | {f.url} | {f.value}"])
            buf = io.StringIO(); w = csv.writer(buf); w.writerows(rows)
            r = HttpResponse(buf.getvalue(), content_type='text/csv'); r['Content-Disposition'] = f'attachment; filename="scan_{scan.id}.csv"'; return r
        if fmt == 'sarif':
            from django.http import HttpResponse
            results = []
            for f in scan.sensitive_findings.all():
                results.append({'ruleId': f.finding_type, 'level': 'error' if f.severity in ('high','critical') else 'warning', 'message': {'text': f"{f.value} @ {f.url}"}, 'locations': [{'physicalLocation': {'artifactLocation': {'uri': f.url or ''}}}]})
            sarif = {'version':'2.1.0','$schema':'https://json.schemastore.org/sarif-2.1.0.json','runs':[{'tool':{'driver':{'name':'Megido Discover','version':'1.0'}},'results':results}]}
            r = HttpResponse(json.dumps(sarif, indent=2), content_type='application/json'); r['Content-Disposition'] = f'attachment; filename="scan_{scan.id}.sarif"'; return r
        return export_scans_to_json_file([scan], filename=f'scan_{scan.id}.json')


class SensitiveFindingViewSet(viewsets.ModelViewSet):
    """
    ViewSet for Sensitive Findings.
    
    Provides CRUD operations and filtering for findings.
    """
    queryset = SensitiveFinding.objects.all()
    serializer_class = SensitiveFindingSerializer
    pagination_class = StandardResultsSetPagination
    permission_classes = [AllowAny]  # Configure based on requirements
    filter_backends = [filters.SearchFilter, filters.OrderingFilter]
    search_fields = ['finding_type', 'url', 'value']
    ordering_fields = ['discovered_at', 'severity']
    ordering = ['-discovered_at']
    
    def get_serializer_class(self):
        """Use lighter serializer for list views"""
        if self.action == 'list':
            return SensitiveFindingListSerializer
        return SensitiveFindingSerializer
    
    def get_queryset(self):
        """Apply query parameter filters"""
        queryset = super().get_queryset()
        
        # Filter by severity
        severity = self.request.query_params.get('severity')
        if severity:
            queryset = queryset.filter(severity=severity)
        
        # Filter by scan
        scan_id = self.request.query_params.get('scan_id')
        if scan_id:
            queryset = queryset.filter(scan_id=scan_id)
        
        # Filter by verified status
        verified = self.request.query_params.get('verified')
        if verified is not None:
            queryset = queryset.filter(verified=verified.lower() == 'true')
        
        # Filter by false positive
        false_positive = self.request.query_params.get('false_positive')
        if false_positive is not None:
            queryset = queryset.filter(false_positive=false_positive.lower() == 'true')
        
        return queryset
    
    @action(detail=True, methods=['post'])
    def verify(self, request, pk=None):
        """
        Mark a finding as verified.
        
        POST /api/findings/{id}/verify/
        """
        finding = self.get_object()
        finding.verified = True
        finding.save()
        serializer = self.get_serializer(finding)
        return Response(serializer.data)
    
    @action(detail=True, methods=['post'])
    def mark_false_positive(self, request, pk=None):
        """
        Mark a finding as false positive.
        
        POST /api/findings/{id}/mark_false_positive/
        """
        finding = self.get_object()
        finding.false_positive = True
        finding.verified = False
        finding.save()
        serializer = self.get_serializer(finding)
        return Response(serializer.data)
    
    @action(detail=False, methods=['get'], url_path='export')
    def export(self, request):
        """
        Export findings to various formats.
        
        GET /api/findings/export/?format=csv|json|sarif
        """
        export_format = request.query_params.get('export_format') or request.query_params.get('format', 'json')
        
        # Apply filters
        queryset = self.filter_queryset(self.get_queryset())
        
        # Limit to prevent memory issues
        findings = list(queryset[:1000])
        
        # Log export
        audit_logger.log_data_export(
            request.user if request.user.is_authenticated else None,
            f'findings_{export_format}',
            len(findings),
            request
        )
        
        if export_format == 'csv':
            return export_findings_to_csv(findings)
        elif export_format == 'sarif':
            return export_to_sarif(findings)
        else:  # json
            return export_findings_to_json(findings)


@api_view(['GET'])
@permission_classes([AllowAny])
def api_health(request):
    """
    Health check endpoint for the API.
    
    GET /api/health/
    """
    return Response({
        'status': 'healthy',
        'service': 'Megido Discover API',
        'timestamp': timezone.now().isoformat(),
    })
