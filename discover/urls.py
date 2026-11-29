from django.urls import path
from . import views

app_name = 'discover'
urlpatterns = [
    path('', views.discover_dashboard, name='dashboard'),
    path('start/', views.discover_dashboard, name='start'),
    path('api/create/', views.api_create_scan, name='api_create'),
    path('api/status/<int:scan_id>/', views.api_scan_status, name='api_status'),
    path('api/export/<int:scan_id>/', views.api_export, name='api_export'),
    path('api/recent/', lambda r: __import__('django.http').http.JsonResponse(list(__import__('discover.models', fromlist=['DiscoverScan']).DiscoverScan.objects.filter(user=r.user).order_by('-created_at').values('id','target','target_type','status')[:20]), safe=False), name='api_recent'),
]
