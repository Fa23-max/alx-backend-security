"""
Middleware for IP tracking, blocking, and geolocation.
"""
import logging
import requests
from datetime import timedelta
from django.http import HttpResponseForbidden
from django.utils import timezone
from django.core.cache import cache
from django.conf import settings
from .models import RequestLog, BlockedIP, IPGeolocationCache

logger = logging.getLogger('ip_tracking')


class IPTrackingMiddleware:
    """
    Middleware to track IP addresses, block malicious IPs, and log geolocation data.
    """
    
    def __init__(self, get_response):
        self.get_response = get_response

    def __call__(self, request):
        # Get client IP address
        ip_address = self.get_client_ip(request)
        
        # Check if IP is blocked
        if self.is_ip_blocked(ip_address):
            logger.warning(f"Blocked IP attempt: {ip_address} tried to access {request.path}")
            return HttpResponseForbidden("Access denied. Your IP address has been blocked.")
        
        # Get geolocation data
        country, city = self.get_geolocation_data(ip_address)
        
        # Log the request
        try:
            RequestLog.objects.create(
                ip_address=ip_address,
                path=request.path,
                country=country,
                city=city,
                user_agent=request.META.get('HTTP_USER_AGENT', ''),
                method=request.method
            )
            logger.info(f"Request logged: {ip_address} - {request.method} {request.path}")
        except Exception as e:
            logger.error(f"Failed to log request: {e}")
        
        response = self.get_response(request)
        return response

    def get_client_ip(self, request):
        """
        Extract the client's IP address from the request.
        """
        x_forwarded_for = request.META.get('HTTP_X_FORWARDED_FOR')
        if x_forwarded_for:
            ip = x_forwarded_for.split(',')[0].strip()
        else:
            ip = request.META.get('REMOTE_ADDR')
        return ip

    def is_ip_blocked(self, ip_address):
        """
        Check if an IP address is in the blocked list.
        """
        try:
            return BlockedIP.objects.filter(
                ip_address=ip_address, 
                is_active=True
            ).exists()
        except Exception as e:
            logger.error(f"Error checking blocked IP: {e}")
            return False

    def get_geolocation_data(self, ip_address):
        """
        Get geolocation data for an IP address with caching.
        """
        # Skip private/local IPs
        if self.is_private_ip(ip_address):
            return None, None
        
        # Check cache first
        cache_key = f"geolocation_{ip_address}"
        cached_data = cache.get(cache_key)
        if cached_data:
            return cached_data.get('country'), cached_data.get('city')
        
        # Check database cache
        try:
            geo_cache = IPGeolocationCache.objects.get(ip_address=ip_address)
            if not geo_cache.is_expired():
                # Update cache
                cache.set(cache_key, {
                    'country': geo_cache.country,
                    'city': geo_cache.city
                }, timeout=86400)  # 24 hours
                return geo_cache.country, geo_cache.city
            else:
                # Delete expired cache entry
                geo_cache.delete()
        except IPGeolocationCache.DoesNotExist:
            pass
        
        # Fetch from API
        country, city = self.fetch_geolocation_from_api(ip_address)
        
        # Cache the result
        if country or city:
            try:
                # Save to database cache
                IPGeolocationCache.objects.create(
                    ip_address=ip_address,
                    country=country,
                    city=city,
                    expires_at=timezone.now() + timedelta(hours=24)
                )
                
                # Save to memory cache
                cache.set(cache_key, {
                    'country': country,
                    'city': city
                }, timeout=86400)  # 24 hours
            except Exception as e:
                logger.error(f"Failed to cache geolocation data: {e}")
        
        return country, city

    def fetch_geolocation_from_api(self, ip_address):
        """
        Fetch geolocation data from a free API service.
        """
        try:
            # Using ipapi.co as it's free and doesn't require API key
            response = requests.get(
                f"https://ipapi.co/{ip_address}/json/",
                timeout=5
            )
            
            if response.status_code == 200:
                data = response.json()
                country = data.get('country_name')
                city = data.get('city')
                return country, city
            else:
                logger.warning(f"Geolocation API returned status {response.status_code} for IP {ip_address}")
        except requests.RequestException as e:
            logger.error(f"Failed to fetch geolocation for {ip_address}: {e}")
        except Exception as e:
            logger.error(f"Unexpected error fetching geolocation: {e}")
        
        return None, None

    def is_private_ip(self, ip_address):
        """
        Check if an IP address is private/local.
        """
        private_ranges = [
            '127.',      # localhost
            '10.',       # private class A
            '172.16.',   # private class B (simplified check)
            '192.168.',  # private class C
            '::1',       # IPv6 localhost
            'fc00:',     # IPv6 private
        ]
        
        return any(ip_address.startswith(prefix) for prefix in private_ranges)
