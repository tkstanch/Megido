from django.contrib import admin
from .models import BookKnowledge, TrainingAudit

@admin.register(BookKnowledge)
class BookAdmin(admin.ModelAdmin):
    list_display = ('title', 'created_at')
    search_fields = ('title', 'content')

@admin.register(TrainingAudit)
class TrainingAuditAdmin(admin.ModelAdmin):
    list_display = ('created_at', 'username', 'ip_address', 'status', 'reason')
    list_filter = ('status', 'created_at')
    search_fields = ('username', 'content', 'ip_address')
    readonly_fields = ('created_at', 'content_hash', 'ip_address', 'user_agent')
    list_per_page = 50
