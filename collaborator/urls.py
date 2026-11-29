from django.urls import path
from . import views

urlpatterns = [
    path('api/collaborator/create/', views.create_payload, name='create_payload'),
    path('api/poll/<str:server_id>/<str:token>/', views.poll_payload, name='poll_payload'),
    path('api/hits/', views.list_hits, name='list_hits'),
    path('api/servers/', views.list_servers, name='list_servers'),
    path('api/servers/<str:server_id>/interactions/', views.server_interactions, name='server_interactions'),
    path('api/servers/<str:server_id>/interactions/poll/', views.server_interactions_poll, name='server_interactions_poll'),
    path('api/servers/<str:server_id>/interactions/clear/', views.clear_interactions, name='clear_interactions'),
    path('dashboard/', views.dashboard, name='dashboard'),
    path('', views.index, name='index'),
]
