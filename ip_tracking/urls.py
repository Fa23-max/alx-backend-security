"""
URL patterns for IP tracking app.
"""
from django.urls import path
from . import views

urlpatterns = [
    path('', views.home_view, name='home'),
    path('login/', views.login_view, name='login'),
    path('dashboard/', views.dashboard_view, name='dashboard'),
    path('suspicious-ips/', views.suspicious_ips_view, name='suspicious_ips'),
    path('admin-panel/', views.admin_panel_view, name='admin_panel'),
    
    # API endpoints
    path('api/logs/', views.api_request_logs, name='api_request_logs'),
    path('api/block-ip/', views.api_block_ip, name='api_block_ip'),
]
