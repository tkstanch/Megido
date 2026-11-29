from django.db import models
from django.contrib.auth.models import User
from django.utils import timezone

class ReconProject(models.Model):
    user = models.ForeignKey(User, on_delete=models.CASCADE, related_name='recon_projects')
    name = models.CharField(max_length=200)
    description = models.TextField(blank=True)
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)
    targets_count = models.IntegerField(default=0)
    findings_count = models.IntegerField(default=0)
    is_archived = models.BooleanField(default=False)

    def __str__(self): return f"{self.name} ({self.user})"

class ReconTarget(models.Model):
    STATUS_CHOICES = [('pending','pending'),('running','running'),('completed','completed'),('failed','failed')]
    project = models.ForeignKey(ReconProject, on_delete=models.CASCADE, related_name='targets')
    domain = models.CharField(max_length=500, db_index=True)
    ip = models.GenericIPAddressField(null=True, blank=True)
    status = models.CharField(max_length=20, choices=STATUS_CHOICES, default='pending')
    created_at = models.DateTimeField(auto_now_add=True)
    completed_at = models.DateTimeField(null=True, blank=True)
    risk_score = models.IntegerField(default=0)

    class Meta:
        indexes = [models.Index(fields=['domain']), models.Index(fields=['project','domain'])]
    def __str__(self): return self.domain

class ReconFinding(models.Model):
    FINDING_TYPES = [
        ('subdomain','subdomain'), ('port','port'), ('directory','directory'),
        ('bucket','bucket'), ('whois','whois'), ('tech','tech'), ('vuln','vuln'),
        ('email','email'), ('github','github'), ('ip','ip'), ('url','url'), ('cert','cert')
    ]
    project = models.ForeignKey(ReconProject, on_delete=models.CASCADE, related_name='findings')
    target = models.ForeignKey(ReconTarget, on_delete=models.CASCADE, related_name='findings', null=True)
    finding_type = models.CharField(max_length=20, choices=FINDING_TYPES, db_index=True)
    value = models.TextField(db_index=True)  # searchable
    source = models.CharField(max_length=100)  # e.g., crt.sh, shodan, dirb
    confidence = models.IntegerField(default=50)  # 0-100 false positive reduction
    is_verified = models.BooleanField(default=False, db_index=True)
    metadata = models.JSONField(default=dict, blank=True)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        indexes = [
            models.Index(fields=['project','finding_type']),
            models.Index(fields=['value']),
            models.Index(fields=['confidence']),
        ]
    def __str__(self): return f"[{self.finding_type}] {self.value[:50]}"
