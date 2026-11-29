from django.contrib import admin
from .models import ForensicCase, Evidence, ForensicArtifact, TimelineEvent, ForensicReport
@admin.register(ForensicCase)
class ForensicCaseAdmin(admin.ModelAdmin):
    list_display = ('case_id','title','case_type','status','investigator','created_at')
    list_filter = ('case_type','status'); search_fields = ('case_id','title')
@admin.register(Evidence)
class EvidenceAdmin(admin.ModelAdmin):
    list_display = ('name','evidence_type','case','md5','size','collected_at'); list_filter = ('evidence_type',)
@admin.register(ForensicArtifact)
class ArtifactAdmin(admin.ModelAdmin):
    list_display = ('name','artifact_type','is_malicious','confidence','created_at'); list_filter = ('artifact_type','is_malicious')
@admin.register(TimelineEvent)
class TimelineAdmin(admin.ModelAdmin):
    list_display = ('timestamp','event_type','source','case')
@admin.register(ForensicReport)
class ReportAdmin(admin.ModelAdmin):
    list_display = ('title','case','created_at')
