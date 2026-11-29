from django.urls import path
from . import views
app_name = 'mapper'
urlpatterns = [
    path('', views.mapper_dashboard, name='dashboard'),
    path('api/map/', views.api_map_target, name='api_map'),
    path('api/status/', views.api_map_status, name='api_status'),
]
