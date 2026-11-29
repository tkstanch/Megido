from django.db import models
import uuid
class CollaboratorServer(models.Model):
    domain = models.CharField(max_length=255, unique=True)
    ip_address = models.GenericIPAddressField(blank=True, null=True)
    description = models.TextField(blank=True, null=True)
    is_active = models.BooleanField(default=True)
    created_at = models.DateTimeField(auto_now_add=True)
    def __str__(self): return self.domain
class CollaboratorPayload(models.Model):
    server = models.ForeignKey(CollaboratorServer, on_delete=models.CASCADE, related_name='payloads')
    token = models.CharField(max_length=100, unique=True, db_index=True)
    scan = models.ForeignKey('scanner.Scan', on_delete=models.CASCADE, null=True, blank=True, related_name='oob_payloads')
    scan_id_ref = models.IntegerField(null=True, blank=True, db_index=True)
    vuln_type = models.CharField(max_length=50, default='ssrf')
    url = models.URLField(max_length=2048, blank=True, null=True)
    parameter = models.CharField(max_length=255, blank=True, null=True)
    hit_count = models.IntegerField(default=0)
    created_at = models.DateTimeField(auto_now_add=True)
    last_hit = models.DateTimeField(blank=True, null=True)
    @property
    def oob_domain(self): return f"{self.token}.{self.server.domain}"
    @property
    def oob_url(self): return f"http://{self.oob_domain}"
class Interaction(models.Model):
    server = models.ForeignKey(CollaboratorServer, on_delete=models.CASCADE, related_name='interactions')
    payload = models.ForeignKey(CollaboratorPayload, on_delete=models.SET_NULL, null=True, blank=True, related_name='interactions')
    interaction_type = models.CharField(max_length=20, default='http')
    source_ip = models.GenericIPAddressField(blank=True, null=True)
    timestamp = models.DateTimeField(auto_now_add=True)
    raw_data = models.TextField(blank=True)
    http_method = models.CharField(max_length=10, blank=True, null=True)
    http_path = models.CharField(max_length=2048, blank=True, null=True)
    http_headers = models.TextField(blank=True, null=True)
    http_body = models.TextField(blank=True, null=True)
    dns_query_type = models.CharField(max_length=20, blank=True, null=True)
    dns_query_name = models.CharField(max_length=255, blank=True, null=True)
