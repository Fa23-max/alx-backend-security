"""
Models for IP tracking and security features.
"""
from django.db import models
from django.utils import timezone


class RequestLog(models.Model):
    """
    Model to log all incoming requests with IP address, timestamp, path, and geolocation data.
    """
    ip_address = models.GenericIPAddressField()
    timestamp = models.DateTimeField(default=timezone.now)
    path = models.CharField(max_length=500)
    country = models.CharField(max_length=100, blank=True, null=True)
    city = models.CharField(max_length=100, blank=True, null=True)
    user_agent = models.TextField(blank=True, null=True)
    method = models.CharField(max_length=10, default='GET')

    class Meta:
        db_table = 'ip_tracking_request_log'
        ordering = ['-timestamp']
        indexes = [
            models.Index(fields=['ip_address']),
            models.Index(fields=['timestamp']),
            models.Index(fields=['path']),
        ]

    def __str__(self):
        return f"{self.ip_address} - {self.path} - {self.timestamp}"


class BlockedIP(models.Model):
    """
    Model to store blocked IP addresses.
    """
    ip_address = models.GenericIPAddressField(unique=True)
    reason = models.TextField(blank=True, null=True)
    blocked_at = models.DateTimeField(default=timezone.now)
    blocked_by = models.CharField(max_length=100, blank=True, null=True)
    is_active = models.BooleanField(default=True)

    class Meta:
        db_table = 'ip_tracking_blocked_ip'
        ordering = ['-blocked_at']

    def __str__(self):
        return f"Blocked IP: {self.ip_address}"


class SuspiciousIP(models.Model):
    """
    Model to store IPs flagged by anomaly detection.
    """
    REASON_CHOICES = [
        ('high_request_rate', 'High Request Rate'),
        ('sensitive_path_access', 'Sensitive Path Access'),
        ('multiple_failed_logins', 'Multiple Failed Logins'),
        ('unusual_pattern', 'Unusual Access Pattern'),
    ]

    ip_address = models.GenericIPAddressField()
    reason = models.CharField(max_length=50, choices=REASON_CHOICES)
    details = models.TextField(blank=True, null=True)
    flagged_at = models.DateTimeField(default=timezone.now)
    request_count = models.IntegerField(default=0)
    is_resolved = models.BooleanField(default=False)
    resolved_at = models.DateTimeField(blank=True, null=True)
    resolved_by = models.CharField(max_length=100, blank=True, null=True)

    class Meta:
        db_table = 'ip_tracking_suspicious_ip'
        ordering = ['-flagged_at']
        indexes = [
            models.Index(fields=['ip_address']),
            models.Index(fields=['flagged_at']),
            models.Index(fields=['is_resolved']),
        ]

    def __str__(self):
        return f"Suspicious IP: {self.ip_address} - {self.get_reason_display()}"


class IPGeolocationCache(models.Model):
    """
    Model to cache geolocation data for IP addresses.
    """
    ip_address = models.GenericIPAddressField(unique=True)
    country = models.CharField(max_length=100, blank=True, null=True)
    city = models.CharField(max_length=100, blank=True, null=True)
    latitude = models.FloatField(blank=True, null=True)
    longitude = models.FloatField(blank=True, null=True)
    cached_at = models.DateTimeField(default=timezone.now)
    expires_at = models.DateTimeField()

    class Meta:
        db_table = 'ip_tracking_geolocation_cache'
        indexes = [
            models.Index(fields=['ip_address']),
            models.Index(fields=['expires_at']),
        ]

    def __str__(self):
        return f"Geolocation cache for {self.ip_address}"

    def is_expired(self):
        return timezone.now() > self.expires_at
