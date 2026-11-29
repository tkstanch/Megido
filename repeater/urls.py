from django.urls import path
from . import views

urlpatterns = [
    path('', views.repeater_dashboard, name='repeater_dashboard'),
    
    # Core API
    path('api/requests/', views.repeater_requests, name='repeater_requests'),
    path('api/requests/<int:request_id>/', views.repeater_request_detail, name='repeater_request_detail'),
    path('api/requests/<int:request_id>/send/', views.send_request, name='send_request'),
    path('api/requests/<int:request_id>/send-to/<str:tool>/', views.send_to_tool, name='send_to_tool'),
    path('api/requests/<int:request_id>/inject/', views.inject_payloads, name='inject_payloads'),
    
    # Tabs & history
    path('api/tabs/', views.tab_list, name='tab_list'),
    path('api/tabs/<int:tab_id>/', views.tab_detail, name='tab_detail'),
    path('api/tabs/<int:tab_id>/history/', views.tab_history, name='tab_history'),
    path('api/tabs/<int:tab_id>/navigate/', views.tab_navigate, name='tab_navigate'),
    
    # Utilities (for buttons)
    path('api/bypass-techniques/', views.bypass_techniques, name='bypass_techniques'),
    path('api/encode-decode/', views.encode_decode, name='encode_decode'),
    path('api/parse-raw/', views.parse_raw, name='parse_raw'),
    path('api/build-raw/', views.build_raw, name='build_raw'),
    path('api/compare/', views.compare_responses_view, name='compare_responses'),
    path('api/hexdump/', views.hexdump_view, name='hexdump'),
    path('api/target-info/<int:request_id>/', views.target_info, name='target_info'),
    path('api/scan-requests/<int:scan_id>/', views.scan_requests, name='scan_requests'),
    
    # Integrations
    path('api/from-scanner/', views.from_scanner, name='from_scanner'),
    path('api/from-interceptor/', views.from_interceptor, name='from_interceptor'),
    
    # Direct send (for new UI)
    path('api/send/', views.repeater_direct_send, name='repeater_direct_send'),
]
