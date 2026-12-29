import json
from django.contrib.auth.decorators import login_required
from django.http import JsonResponse
from django.views.decorators.http import require_http_methods
from .models import UserAISettings
from .provider import config_for_user

@login_required
@require_http_methods(['GET','POST'])
def api_ai_settings(request):
    s, _ = UserAISettings.objects.get_or_create(
        user=request.user,
        defaults={'provider': 'local' if request.user.is_superuser else 'openai_compat'})
    if request.method == 'POST':
        d = json.loads(request.body.decode() or '{}')
        provider = d.get('provider', s.provider)
        if provider not in dict(UserAISettings.PROVIDERS):
            return JsonResponse({'error': 'unknown provider'}, status=400)
        if provider == 'local' and not request.user.is_superuser:
            return JsonResponse({'error': 'Local Megido model is owner-only'}, status=403)
        s.provider = provider
        s.model = (d.get('model') or '').strip()[:120]
        s.base_url = (d.get('base_url') or '').strip()
        if d.get('api_key'):
            s.api_key = d['api_key'].strip()
        s.save()
    c, err = config_for_user(request.user)
    return JsonResponse({'provider': s.provider, 'model': s.model, 'base_url': s.base_url,
                         'api_key_set': bool(s.api_key), 'is_owner': request.user.is_superuser,
                         'effective': None if err else {'provider': c['provider'], 'model': c['model']},
                         'error': err})
