"""
Celery tasks for IP tracking anomaly detection.
"""
import logging
from datetime import datetime, timedelta
from django.utils import timezone
from django.db.models import Count, Q
from celery import shared_task
from .models import RequestLog, SuspiciousIP

logger = logging.getLogger('ip_tracking')


@shared_task
def detect_anomalies():
    """
    Hourly task to detect suspicious IP behavior and flag anomalies.
    """
    logger.info("Starting anomaly detection task")
    
    # Define time window (last hour)
    end_time = timezone.now()
    start_time = end_time - timedelta(hours=1)
    
    # Get request logs from the last hour
    recent_logs = RequestLog.objects.filter(
        timestamp__gte=start_time,
        timestamp__lte=end_time
    )
    
    # Detect high request rate IPs (more than 100 requests/hour)
    high_rate_ips = recent_logs.values('ip_address').annotate(
        request_count=Count('id')
    ).filter(request_count__gt=100)
    
    for ip_data in high_rate_ips:
        ip_address = ip_data['ip_address']
        request_count = ip_data['request_count']
        
        # Check if already flagged recently
        if not SuspiciousIP.objects.filter(
            ip_address=ip_address,
            reason='high_request_rate',
            flagged_at__gte=start_time,
            is_resolved=False
        ).exists():
            
            SuspiciousIP.objects.create(
                ip_address=ip_address,
                reason='high_request_rate',
                details=f'Made {request_count} requests in the last hour',
                request_count=request_count
            )
            logger.warning(f"Flagged IP {ip_address} for high request rate: {request_count} requests/hour")
    
    # Detect IPs accessing sensitive paths
    sensitive_paths = ['/admin', '/login', '/api', '/dashboard']
    
    for path in sensitive_paths:
        sensitive_access_ips = recent_logs.filter(
            path__startswith=path
        ).values('ip_address').annotate(
            access_count=Count('id')
        ).filter(access_count__gt=10)  # More than 10 accesses to sensitive paths
        
        for ip_data in sensitive_access_ips:
            ip_address = ip_data['ip_address']
            access_count = ip_data['access_count']
            
            # Check if already flagged recently
            if not SuspiciousIP.objects.filter(
                ip_address=ip_address,
                reason='sensitive_path_access',
                flagged_at__gte=start_time,
                is_resolved=False
            ).exists():
                
                SuspiciousIP.objects.create(
                    ip_address=ip_address,
                    reason='sensitive_path_access',
                    details=f'Accessed {path} {access_count} times in the last hour',
                    request_count=access_count
                )
                logger.warning(f"Flagged IP {ip_address} for sensitive path access: {access_count} accesses to {path}")
    
    # Detect unusual patterns (e.g., requests from new countries with high frequency)
    unusual_pattern_detection()
    
    logger.info("Anomaly detection task completed")
    return "Anomaly detection completed successfully"


def unusual_pattern_detection():
    """
    Detect unusual access patterns based on geolocation and timing.
    """
    # Define time window (last 2 hours for pattern analysis)
    end_time = timezone.now()
    start_time = end_time - timedelta(hours=2)
    
    # Find IPs with requests from multiple countries in short time
    multi_country_ips = RequestLog.objects.filter(
        timestamp__gte=start_time,
        country__isnull=False
    ).exclude(country='').values('ip_address').annotate(
        country_count=Count('country', distinct=True),
        request_count=Count('id')
    ).filter(country_count__gt=1, request_count__gt=20)
    
    for ip_data in multi_country_ips:
        ip_address = ip_data['ip_address']
        country_count = ip_data['country_count']
        request_count = ip_data['request_count']
        
        # Get the countries for this IP
        countries = RequestLog.objects.filter(
            ip_address=ip_address,
            timestamp__gte=start_time,
            country__isnull=False
        ).exclude(country='').values_list('country', flat=True).distinct()
        
        # Check if already flagged recently
        if not SuspiciousIP.objects.filter(
            ip_address=ip_address,
            reason='unusual_pattern',
            flagged_at__gte=start_time,
            is_resolved=False
        ).exists():
            
            SuspiciousIP.objects.create(
                ip_address=ip_address,
                reason='unusual_pattern',
                details=f'Requests from {country_count} different countries: {", ".join(countries)} ({request_count} total requests)',
                request_count=request_count
            )
            logger.warning(f"Flagged IP {ip_address} for unusual pattern: requests from {country_count} countries")


@shared_task
def cleanup_old_logs():
    """
    Daily task to clean up old request logs (older than 30 days).
    """
    logger.info("Starting log cleanup task")
    
    # Delete logs older than 30 days
    cutoff_date = timezone.now() - timedelta(days=30)
    deleted_count = RequestLog.objects.filter(timestamp__lt=cutoff_date).delete()[0]
    
    logger.info(f"Deleted {deleted_count} old request logs")
    
    # Clean up resolved suspicious IPs older than 7 days
    resolved_cutoff = timezone.now() - timedelta(days=7)
    resolved_deleted = SuspiciousIP.objects.filter(
        is_resolved=True,
        resolved_at__lt=resolved_cutoff
    ).delete()[0]
    
    logger.info(f"Deleted {resolved_deleted} old resolved suspicious IP records")
    
    return f"Cleanup completed: {deleted_count} logs, {resolved_deleted} suspicious IPs"


@shared_task
def generate_security_report():
    """
    Daily task to generate security reports.
    """
    logger.info("Generating security report")
    
    # Get statistics for the last 24 hours
    end_time = timezone.now()
    start_time = end_time - timedelta(hours=24)
    
    total_requests = RequestLog.objects.filter(
        timestamp__gte=start_time
    ).count()
    
    unique_ips = RequestLog.objects.filter(
        timestamp__gte=start_time
    ).values('ip_address').distinct().count()
    
    suspicious_ips = SuspiciousIP.objects.filter(
        flagged_at__gte=start_time
    ).count()
    
    top_countries = RequestLog.objects.filter(
        timestamp__gte=start_time,
        country__isnull=False
    ).exclude(country='').values('country').annotate(
        count=Count('id')
    ).order_by('-count')[:5]
    
    top_paths = RequestLog.objects.filter(
        timestamp__gte=start_time
    ).values('path').annotate(
        count=Count('id')
    ).order_by('-count')[:10]
    
    report = {
        'period': f"{start_time.strftime('%Y-%m-%d %H:%M')} - {end_time.strftime('%Y-%m-%d %H:%M')}",
        'total_requests': total_requests,
        'unique_ips': unique_ips,
        'suspicious_ips': suspicious_ips,
        'top_countries': list(top_countries),
        'top_paths': list(top_paths)
    }
    
    logger.info(f"Security report generated: {report}")
    
    # In a real implementation, you might send this report via email
    # or save it to a file/database
    
    return report
