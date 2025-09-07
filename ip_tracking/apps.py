"""
App configuration for IP tracking.
"""
from django.apps import AppConfig


class IpTrackingConfig(AppConfig):
    default_auto_field = 'django.db.models.BigAutoField'
    name = 'ip_tracking'
    verbose_name = 'IP Tracking & Security'
    
    def ready(self):
        """
        Initialize the app when Django starts.
        """
        # Import signal handlers if any
        pass
