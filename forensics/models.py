from django.db import models
from django.contrib.auth.models import User
import uuid

def generate_case_id():
    return f"CASE-{uuid.uuid4().hex[:8].upper()}"

class ForensicCase(models.Model):
    CASE_TYPES = [
        ('disk', 'Disk Forensics'),
        ('memory', 'Memory Forensics'),
        ('network', 'Network Forensics'),
        ('mobile', 'Mobile Forensics'),
        ('malware', 'Malware Forensics'),
        ('cloud', 'Cloud Forensics'),
        ('email', 'Email Forensics'),
        ('file', 'File Forensics'),
        ('multimedia', 'Multimedia Forensics'),
        ('incident', 'Incident Response'),
    ]
    STATUS = [('open','Open'),('in_progress','In Progress'),('closed','Closed'),('archived','Archived')]
    case_id = models.CharField(max_length=20, unique=True, default=generate_case_id)
    title = models.CharField(max_length=255)
    case_type = models.CharField(max_length=20, choices=CASE_TYPES, default='disk')
    description = models.TextField(blank=True)
    investigator = models.ForeignKey(User, on_delete=models.SET_NULL, null=True, related_name='forensic_cases')
    status = models.CharField(max_length=20, choices=STATUS, default='open')
    tags = models.CharField(max_length=255, blank=True)
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)
    chain_of_custody = models.JSONField(default=list, blank=True)
    class Meta:
        ordering = ['-created_at']
        indexes = [models.Index(fields=['case_type','status']), models.Index(fields=['case_id'])]
    def __str__(self): return f"{self.case_id} - {self.title}"

def evidence_upload_path(instance, filename):
    return f"forensics/{instance.case.case_id}/{instance.evidence_type}/{filename}"

class Evidence(models.Model):
    EVIDENCE_TYPES = [
        ('disk_image','Disk Image (E01/DD/RAW)'),
        ('memory_dump','Memory Dump'),
        ('pcap','Network Capture (PCAP)'),
        ('mobile_image','Mobile Image'),
        ('file','Suspicious File'),
        ('email','Email / PST'),
        ('cloud_log','Cloud Logs'),
        ('media','Image / Video / Audio'),
        ('log','System Logs'),
    ]
    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    case = models.ForeignKey(ForensicCase, on_delete=models.CASCADE, related_name='evidences')
    name = models.CharField(max_length=255)
    evidence_type = models.CharField(max_length=20, choices=EVIDENCE_TYPES)
    file = models.FileField(upload_to=evidence_upload_path, blank=True, null=True)
    original_path = models.CharField(max_length=500, blank=True)
    size = models.BigIntegerField(default=0)
    md5 = models.CharField(max_length=32, blank=True)
    sha1 = models.CharField(max_length=40, blank=True)
    sha256 = models.CharField(max_length=64, blank=True)
    mime_type = models.CharField(max_length=100, blank=True)
    is_encrypted = models.BooleanField(default=False)
    collected_from = models.CharField(max_length=255, blank=True)
    collected_by = models.CharField(max_length=100, blank=True)
    collected_at = models.DateTimeField(auto_now_add=True)
    chain_log = models.JSONField(default=list, blank=True)
    def __str__(self): return f"{self.name} [{self.get_evidence_type_display()}]"

class ForensicArtifact(models.Model):
    ARTIFACT_TYPES = [
        ('file_system','File System'),('deleted_file','Deleted / Carved'),('registry','Registry'),
        ('event_log','Event Log'),('browser_history','Browser History'),('email','Email Artifact'),
        ('process','Process / Memory'),('network_conn','Network Connection'),('timeline','Timeline Event'),
        ('yara_match','YARA Match'),('hash_match','Hash Match'),('metadata','File Metadata'),
        ('geo','Geo Location'),('malware_ioc','Malware IOC'),('mobile_artifact','Mobile SMS/Call/App'),
    ]
    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    evidence = models.ForeignKey(Evidence, on_delete=models.CASCADE, related_name='artifacts')
    artifact_type = models.CharField(max_length=20, choices=ARTIFACT_TYPES)
    name = models.CharField(max_length=500)
    value = models.TextField(blank=True)
    metadata = models.JSONField(default=dict, blank=True)
    confidence = models.IntegerField(default=50)
    is_malicious = models.BooleanField(default=False)
    created_at = models.DateTimeField(auto_now_add=True)
    class Meta:
        indexes = [models.Index(fields=['artifact_type']), models.Index(fields=['is_malicious']), models.Index(fields=['name'])]
    def __str__(self): return f"{self.artifact_type}: {self.name[:100]}"

class TimelineEvent(models.Model):
    case = models.ForeignKey(ForensicCase, on_delete=models.CASCADE, related_name='timeline')
    timestamp = models.DateTimeField()
    source = models.CharField(max_length=255)
    event_type = models.CharField(max_length=100)
    description = models.TextField()
    evidence = models.ForeignKey(Evidence, on_delete=models.SET_NULL, null=True, blank=True)
    artifact = models.ForeignKey(ForensicArtifact, on_delete=models.SET_NULL, null=True, blank=True)
    created_at = models.DateTimeField(auto_now_add=True)
    class Meta: ordering = ['timestamp']

class ForensicReport(models.Model):
    case = models.ForeignKey(ForensicCase, on_delete=models.CASCADE, related_name='reports')
    title = models.CharField(max_length=255)
    summary = models.TextField()
    findings = models.JSONField(default=list, blank=True)
    iocs = models.JSONField(default=list, blank=True)
    recommendations = models.TextField(blank=True)
    generated_by = models.ForeignKey(User, on_delete=models.SET_NULL, null=True)
    created_at = models.DateTimeField(auto_now_add=True)
    def __str__(self): return f"Report: {self.title}"
