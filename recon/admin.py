from django.contrib import admin
from .models import ReconProject, ReconTarget, ReconFinding

@admin.register(ReconProject)
class ReconProjectAdmin(admin.ModelAdmin):
    list_display = ('id','name','user','targets_count','findings_count','created_at','is_archived')
    list_filter = ('is_archived','created_at')
    search_fields = ('name','description','user__username')

@admin.register(ReconTarget)
class ReconTargetAdmin(admin.ModelAdmin):
    list_display = ('id','domain','project','ip','status','risk_score','created_at')
    list_filter = ('status',)
    search_fields = ('domain','ip','project__name')

@admin.register(ReconFinding)
class ReconFindingAdmin(admin.ModelAdmin):
    list_display = ('id','project','finding_type','value','source','confidence','is_verified','created_at')
    list_filter = ('finding_type','is_verified','source')
    search_fields = ('value','source','project__name')
    list_per_page = 100
