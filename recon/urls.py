from django.urls import path
from . import views
app_name='recon'
urlpatterns=[
    path('', views.recon_dashboard, name='dashboard'),
    path('start/', views.recon_dashboard, name='start'),
    path('project/<int:project_id>/', views.project_detail, name='project_detail'),
    path('api/project/create/', views.api_create_project, name='api_create_project'),
    path('api/project/<int:project_id>/target/add/', views.api_add_target, name='api_add_target'),
    path('api/project/<int:project_id>/findings/', views.api_project_findings, name='api_findings'),
    path('api/search/', views.api_search_all, name='api_search_all'),
    path('api/project/<int:project_id>/export/', views.api_export_project, name='api_export'),
]
