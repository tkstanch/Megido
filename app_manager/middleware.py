from django.shortcuts import redirect
from django.contrib import messages
from .models import AppConfiguration
class AppEnabledMiddleware:
    def __init__(self, get_response): self.get_response = get_response
    def __call__(self, request):
        skip = ['/app-manager', '/admin', '/static', '/media', '/login', '/logout', '/api/auth']
        if any(request.path.startswith(s) for s in skip): return self.get_response(request)
        try:
            for app in AppConfiguration.objects.filter(is_enabled=False):
                if app.url_prefix and request.path.startswith(app.url_prefix):
                    if 'XMLHttpRequest' in request.headers.get('X-Requested-With','') or request.path.startswith('/api/'):
                        from django.http import JsonResponse
                        return JsonResponse({'error': f'{app.display_name} is disabled', 'code': 'APP_DISABLED'}, status=503)
                    messages.error(request, f"⛔ {app.display_name} is disabled by admin.")
                    return redirect('app_manager:dashboard')
        except: pass
        return self.get_response(request)
