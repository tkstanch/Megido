from django.urls import path
from .views import api_ask, api_learn, dashboard, api_toggle, api_auto_pentest, pentest_report_view
from .training_upload import train_upload, train_delete
from .views_whitelist import api_whitelist, api_add_company

urlpatterns = [
    path('', dashboard, name='dashboard'),
    path('api/ask/', api_ask, name='api_ask'),
    path('api/learn/', api_learn, name='api_learn'),
    path('api/toggle/', api_toggle, name='api_toggle'),
    path('api/auto_pentest/', api_auto_pentest, name='api_auto_pentest'),
    path('api/whitelist/', api_whitelist, name='api_whitelist'),
    path('api/company/', api_add_company, name='api_add_company'),
    path('pentest-report/', pentest_report_view, name='pentest_report'),
    path('train/', train_upload, name='train_upload'),
    path('train/delete/<int:pk>/', train_delete, name='train_delete'),
]
