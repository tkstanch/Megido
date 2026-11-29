from django.http import HttpResponse
from django.utils import timezone

class OOBCollaboratorMiddleware:
    def __init__(self, get_response):
        self.get_response = get_response

    def __call__(self, request):
        host = request.get_host().split(':')[0].lower()
        # Catch OOB domains: <token>.oob.*  or <token>.collaborator.*
        if '.oob.' in host or '.collaborator.' in host or host.endswith('.oob') or host.endswith('.oob.megido.local'):
            try:
                from collaborator.models import CollaboratorServer, CollaboratorPayload, Interaction
                def get_default_server():
                    s,_ = CollaboratorServer.objects.get_or_create(domain="oob.megido.local", defaults={"is_active": True})
                    return s
                token = host.split('.')[0]
                payload = CollaboratorPayload.objects.filter(token=token).first()
                server = payload.server if payload else get_default_server()
                
                interaction = Interaction.objects.create(
                    server=server,
                    payload=payload,
                    interaction_type='http',
                    source_ip=request.META.get('REMOTE_ADDR'),
                    http_method=request.method,
                    http_path=request.path,
                    http_headers=str(dict(request.headers)),
                    http_body=request.body.decode('utf-8', errors='ignore')[:5000] if request.body else '',
                    raw_data=f"Host: {host}\nPath: {request.path}\nMethod: {request.method}\nIP: {request.META.get('REMOTE_ADDR')}\nHeaders: {dict(request.headers)}",
                    dns_query_name=host,
                )
                if payload:
                    payload.hit_count += 1
                    payload.last_hit = timezone.now()
                    payload.save()
                    # Auto-create vuln
                    if payload.scan_id_ref or getattr(payload, 'scan_id', None):
                        try:
                            from scanner.models import Vulnerability
                            sid = payload.scan_id_ref or payload.scan_id
                            if not Vulnerability.objects.filter(scan_id=sid, evidence__contains=payload.token).exists():
                                Vulnerability.objects.create(
                                    scan_id=sid,
                                    vulnerability_type=payload.vuln_type if payload.vuln_type in ['xss','sqli','ssrf','xxe','rce','lfi'] else 'ssrf',
                                    severity='critical' if payload.vuln_type in ['ssrf','rce'] else 'high',
                                    url=payload.url or f"http://{host}",
                                    parameter=payload.parameter or "OOB",
                                    description=f"OOB {payload.vuln_type.upper()} CONFIRMED via collaborator callback from {request.META.get('REMOTE_ADDR')}. Token {payload.token} triggered.",
                                    evidence=f"Collaborator Interaction:\n{interaction.raw_data}\nPayload: http://{payload.oob_domain}\nTime: {interaction.timestamp}",
                                    remediation=f"Validate and sanitize {payload.parameter} to prevent {payload.vuln_type}",
                                    confidence_score=1.0,
                                    verified=True,
                                    risk_score=95.0
                                )
                        except Exception as e:
                            print(f"OOB auto-vuln error: {e}")
                return HttpResponse("OK - OOB Interaction Logged", content_type="text/plain")
            except Exception as e:
                print(f"OOB middleware error: {e}")
        return self.get_response(request)
