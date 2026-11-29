from django.shortcuts import render
from django.http import JsonResponse
from django.contrib.auth.decorators import login_required
from rest_framework.decorators import api_view
from rest_framework.response import Response
from .models import AppConfiguration, AppStateChange
import logging
logger = logging.getLogger(__name__)

def get_client_ip(request):
    x = request.META.get('HTTP_X_FORWARDED_FOR')
    return x.split(',')[0] if x else request.META.get('REMOTE_ADDR')

def dashboard(request):
    apps = AppConfiguration.objects.all()
    total = apps.count()
    enabled = apps.filter(is_enabled=True).count()
    logs = AppStateChange.objects.select_related('app_config','user').order_by('-timestamp')[:25]
    return render(request, 'app_manager/dashboard.html', {'apps': apps, 'total': total, 'enabled': enabled, 'disabled': total-enabled, 'logs': logs})

@api_view(['GET'])
def list_apps(request):
    apps = AppConfiguration.objects.all()
    data = [{'id': a.id, 'app_name': a.app_name, 'display_name': a.display_name, 'description': a.description, 'is_enabled': a.is_enabled, 'icon': a.icon, 'category': a.category, 'capabilities': a.get_capabilities_list()} for a in apps]
    return Response(data)

@api_view(['POST'])
def toggle_app(request, app_id):
    try:
        app = AppConfiguration.objects.get(id=app_id)
        if app.is_core and app.is_enabled:
            return Response({'success': False, 'error': f'{app.display_name} is CORE'}, status=403)
        prev = app.is_enabled
        app.is_enabled = not prev
        app.save()
        user = request.user if request.user.is_authenticated else None
        AppStateChange.objects.create(app_config=app, user=user, previous_state=prev, new_state=app.is_enabled, ip_address=get_client_ip(request))
        return Response({'success': True, 'app_name': app.app_name, 'is_enabled': app.is_enabled})
    except AppConfiguration.DoesNotExist:
        return Response({'success': False, 'error': 'App not found'}, status=404)

@api_view(['GET'])
def app_detail(request, app_id):
    try:
        app = AppConfiguration.objects.get(id=app_id)
        return Response({'id': app.id, 'app_name': app.app_name, 'display_name': app.display_name, 'description': app.description, 'is_enabled': app.is_enabled, 'icon': app.icon, 'category': app.category, 'capabilities': app.get_capabilities_list()})
    except AppConfiguration.DoesNotExist:
        return Response({'error': 'App not found'}, status=404)

@api_view(['GET'])
def app_state_history(request, app_id):
    try:
        app = AppConfiguration.objects.get(id=app_id)
        changes = app.state_changes.all()[:50]
        data = [{'user': c.user.username if c.user else 'Anonymous', 'previous_state': c.previous_state, 'new_state': c.new_state, 'timestamp': c.timestamp.isoformat(), 'ip_address': c.ip_address} for c in changes]
        return Response(data)
    except AppConfiguration.DoesNotExist:
        return Response({'error': 'App not found'}, status=404)
