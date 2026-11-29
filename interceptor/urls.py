from django.urls import path
from . import views
urlpatterns = [
    path("", views.interceptor_dashboard, name="interceptor_dashboard"),
    path("api/toggle/", views.api_toggle, name="interceptor_toggle"),
    path("api/queue/", views.api_queue, name="interceptor_queue"),
    path("api/forward/", views.api_forward, name="interceptor_forward"),
    path("api/drop/", views.api_drop, name="interceptor_drop"),
]
