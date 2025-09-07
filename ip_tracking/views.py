"""
Views for IP tracking with rate limiting applied to sensitive endpoints.
"""
import logging
from django.shortcuts import render, redirect
from django.contrib.auth import authenticate, login
from django.contrib.auth.decorators import login_required
from django.http import JsonResponse, HttpResponse
from django.views.decorators.csrf import csrf_exempt
from django.views.decorators.http import require_http_methods
from django_ratelimit.decorators import ratelimit
from django.contrib import messages
from .models import RequestLog, BlockedIP, SuspiciousIP

logger = logging.getLogger('ip_tracking')


@ratelimit(key='ip', rate='5/m', method='POST', block=True)
@csrf_exempt
@require_http_methods(["GET", "POST"])
def login_view(request):
    """
    Login view with rate limiting - 5 requests per minute for anonymous users.
    """
    if request.method == 'GET':
        return render(request, 'ip_tracking/login.html')
    
    username = request.POST.get('username')
    password = request.POST.get('password')
    
    if not username or not password:
        messages.error(request, 'Username and password are required.')
        return render(request, 'ip_tracking/login.html')
    
    user = authenticate(request, username=username, password=password)
    if user is not None:
        login(request, user)
        logger.info(f"Successful login for user: {username} from IP: {request.META.get('REMOTE_ADDR')}")
        return redirect('dashboard')
    else:
        logger.warning(f"Failed login attempt for user: {username} from IP: {request.META.get('REMOTE_ADDR')}")
        messages.error(request, 'Invalid username or password.')
        return render(request, 'ip_tracking/login.html')


@ratelimit(key='ip', rate='10/m', method='GET', block=True)
@login_required
def dashboard_view(request):
    """
    Dashboard view with rate limiting - 10 requests per minute for authenticated users.
    """
    # Get recent request logs
    recent_logs = RequestLog.objects.select_related().order_by('-timestamp')[:50]
    
    # Get blocked IPs count
    blocked_ips_count = BlockedIP.objects.filter(is_active=True).count()
    
    # Get suspicious IPs count
    suspicious_ips_count = SuspiciousIP.objects.filter(is_resolved=False).count()
    
    # Get top countries
    top_countries = RequestLog.objects.values('country').exclude(
        country__isnull=True
    ).exclude(country='').distinct()[:10]
    
    context = {
        'recent_logs': recent_logs,
        'blocked_ips_count': blocked_ips_count,
        'suspicious_ips_count': suspicious_ips_count,
        'top_countries': top_countries,
    }
    
    return render(request, 'ip_tracking/dashboard.html', context)


@ratelimit(key='ip', rate='20/m', method='GET', block=True)
@login_required
def api_request_logs(request):
    """
    API endpoint to get request logs with rate limiting.
    """
    limit = min(int(request.GET.get('limit', 100)), 1000)  # Max 1000 records
    offset = int(request.GET.get('offset', 0))
    
    logs = RequestLog.objects.order_by('-timestamp')[offset:offset + limit]
    
    data = []
    for log in logs:
        data.append({
            'ip_address': log.ip_address,
            'timestamp': log.timestamp.isoformat(),
            'path': log.path,
            'country': log.country,
            'city': log.city,
            'method': log.method,
        })
    
    return JsonResponse({
        'logs': data,
        'count': len(data),
        'total': RequestLog.objects.count()
    })


@ratelimit(key='ip', rate='5/m', method='POST', block=True)
@login_required
@csrf_exempt
def api_block_ip(request):
    """
    API endpoint to block an IP address with rate limiting.
    """
    if request.method != 'POST':
        return JsonResponse({'error': 'Method not allowed'}, status=405)
    
    ip_address = request.POST.get('ip_address')
    reason = request.POST.get('reason', 'Blocked via API')
    
    if not ip_address:
        return JsonResponse({'error': 'IP address is required'}, status=400)
    
    try:
        blocked_ip, created = BlockedIP.objects.get_or_create(
            ip_address=ip_address,
            defaults={
                'reason': reason,
                'blocked_by': request.user.username,
                'is_active': True
            }
        )
        
        if created:
            logger.info(f"IP {ip_address} blocked by {request.user.username}")
            return JsonResponse({
                'success': True,
                'message': f'IP address {ip_address} has been blocked.'
            })
        else:
            if blocked_ip.is_active:
                return JsonResponse({
                    'success': False,
                    'message': f'IP address {ip_address} is already blocked.'
                })
            else:
                # Reactivate
                blocked_ip.is_active = True
                blocked_ip.reason = reason
                blocked_ip.blocked_by = request.user.username
                blocked_ip.save()
                logger.info(f"IP {ip_address} reactivated by {request.user.username}")
                return JsonResponse({
                    'success': True,
                    'message': f'IP address {ip_address} block has been reactivated.'
                })
    
    except Exception as e:
        logger.error(f"Error blocking IP {ip_address}: {e}")
        return JsonResponse({'error': 'Internal server error'}, status=500)


@ratelimit(key='ip', rate='30/m', method='GET', block=True)
@login_required
def suspicious_ips_view(request):
    """
    View to display suspicious IPs with rate limiting.
    """
    suspicious_ips = SuspiciousIP.objects.filter(
        is_resolved=False
    ).order_by('-flagged_at')[:100]
    
    context = {
        'suspicious_ips': suspicious_ips,
    }
    
    return render(request, 'ip_tracking/suspicious_ips.html', context)


@ratelimit(key='ip', rate='2/m', method='GET', block=True)
def admin_panel_view(request):
    """
    Highly restricted admin panel view - 2 requests per minute.
    """
    if not request.user.is_staff:
        return HttpResponse('Forbidden', status=403)
    
    return render(request, 'ip_tracking/admin_panel.html')


def home_view(request):
    """
    Simple home page without rate limiting.
    """
    return render(request, 'ip_tracking/home.html')
