from django.db import models
from django.contrib.auth.models import User

# --- YOUR ORIGINAL MODEL (restored) ---
class BookKnowledge(models.Model):
    title = models.CharField(max_length=500, blank=True)
    content = models.TextField(blank=True)
    file_path = models.CharField(max_length=500, blank=True)
    created_at = models.DateTimeField(auto_now_add=True)
    
    def __str__(self):
        return self.title[:50]

# --- NEW AUDIT MODEL ---
class TrainingAudit(models.Model):
    user = models.ForeignKey(User, null=True, blank=True, on_delete=models.SET_NULL)
    username = models.CharField(max_length=150, default="anon")
    ip_address = models.GenericIPAddressField(null=True, blank=True)
    user_agent = models.TextField(blank=True)
    content = models.TextField()
    content_hash = models.CharField(max_length=64)
    status = models.CharField(max_length=20, choices=[
        ('approved','Approved'),
        ('blocked','Blocked - Malicious'),
        ('rejected','Rejected - Not Admin'),
    ])
    reason = models.TextField(blank=True)
    created_at = models.DateTimeField(auto_now_add=True)
    
    class Meta:
        ordering = ['-created_at']
    
    def __str__(self):
        return f"{self.username} - {self.status} - {self.created_at}"

    def content_short(self):
        return self.content[:80]

class UserAISettings(models.Model):
    """Per-user AI provider. Owner (superuser) defaults to local megido-ai;
    other users bring their own provider/key. Key is never returned by API."""
    PROVIDERS = [('local','Local Megido (Ollama on this PC)'),
                 ('ollama','My Ollama endpoint'),
                 ('openai_compat','OpenAI-compatible API (own key)')]
    user = models.OneToOneField(User, on_delete=models.CASCADE, related_name='ai_settings')
    provider = models.CharField(max_length=20, choices=PROVIDERS, default='openai_compat')
    model = models.CharField(max_length=120, blank=True)
    base_url = models.URLField(blank=True)
    api_key = models.CharField(max_length=300, blank=True)
    updated_at = models.DateTimeField(auto_now=True)
