from django.urls import path
from . import views
urlpatterns = [
    path('', views.dashboard, name='manipulator_dashboard'),
    path('api/attack/', views.api_attack, name='manipulator_attack'),
]
