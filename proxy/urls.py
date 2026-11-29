from django.urls import path
from . import views

urlpatterns = [
    path("", views.proxy_dashboard, name="proxy_dashboard"),
    path("api/list/", views.proxy_list_api, name="proxy_list_api"),
    path("api/detail/<int:pk>/", views.proxy_detail_api, name="proxy_detail_api"),
    path("api/log/", views.proxy_log_api, name="proxy_log_api"),
    path("api/clear/", views.proxy_clear_api, name="proxy_clear_api"),
]
