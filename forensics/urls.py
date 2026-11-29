from django.urls import path
from . import views
app_name = 'forensics'
urlpatterns = [
    path('', views.forensics_dashboard, name='dashboard'),
    path('search/', views.search_artifacts, name='search'),
    path('case/new/', views.create_case, name='create_case'),
    path('case/<str:case_id>/', views.case_detail, name='case_detail'),
    path('case/<str:case_id>/upload/', views.upload_evidence, name='upload_evidence'),
    path('case/<str:case_id>/report/', views.generate_report, name='generate_report'),
]
