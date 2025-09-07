"""
Django admin configuration for IP tracking models.
"""
from django.contrib import admin
from django.utils.html import format_html
from django.urls import reverse
from django.utils.safestring import mark_safe
from .models import RequestLog, BlockedIP, SuspiciousIP, IPGeolocationCache


@admin.register(RequestLog)
class RequestLogAdmin(admin.ModelAdmin):
    list_display = ('ip_address', 'path', 'method', 'country', 'city', 'timestamp')
    list_filter = ('method', 'country', 'timestamp')
    search_fields = ('ip_address', 'path', 'country', 'city')
    readonly_fields = ('timestamp',)
    date_hierarchy = 'timestamp'
    list_per_page = 50
    
    fieldsets = (
        ('Request Information', {
            'fields': ('ip_address', 'path', 'method', 'timestamp')
        }),
        ('Geolocation', {
            'fields': ('country', 'city')
        }),
        ('Additional Info', {
            'fields': ('user_agent',)
        }),
    )

    def has_add_permission(self, request):
        return False  # Prevent manual addition of logs


@admin.register(BlockedIP)
class BlockedIPAdmin(admin.ModelAdmin):
    list_display = ('ip_address', 'is_active', 'reason_short', 'blocked_by', 'blocked_at')
    list_filter = ('is_active', 'blocked_at', 'blocked_by')
    search_fields = ('ip_address', 'reason', 'blocked_by')
    readonly_fields = ('blocked_at',)
    date_hierarchy = 'blocked_at'
    
    fieldsets = (
        ('IP Information', {
            'fields': ('ip_address', 'is_active')
        }),
        ('Block Details', {
            'fields': ('reason', 'blocked_by', 'blocked_at')
        }),
    )
    
    actions = ['activate_blocks', 'deactivate_blocks']
    
    def reason_short(self, obj):
        if obj.reason and len(obj.reason) > 50:
            return obj.reason[:50] + '...'
        return obj.reason or 'No reason provided'
    reason_short.short_description = 'Reason'
    
    def activate_blocks(self, request, queryset):
        updated = queryset.update(is_active=True)
        self.message_user(request, f'{updated} IP blocks activated.')
    activate_blocks.short_description = 'Activate selected IP blocks'
    
    def deactivate_blocks(self, request, queryset):
        updated = queryset.update(is_active=False)
        self.message_user(request, f'{updated} IP blocks deactivated.')
    deactivate_blocks.short_description = 'Deactivate selected IP blocks'


@admin.register(SuspiciousIP)
class SuspiciousIPAdmin(admin.ModelAdmin):
    list_display = ('ip_address', 'reason', 'request_count', 'is_resolved', 'flagged_at', 'actions_column')
    list_filter = ('reason', 'is_resolved', 'flagged_at')
    search_fields = ('ip_address', 'details')
    readonly_fields = ('flagged_at',)
    date_hierarchy = 'flagged_at'
    
    fieldsets = (
        ('IP Information', {
            'fields': ('ip_address', 'reason', 'request_count')
        }),
        ('Detection Details', {
            'fields': ('details', 'flagged_at')
        }),
        ('Resolution', {
            'fields': ('is_resolved', 'resolved_at', 'resolved_by')
        }),
    )
    
    actions = ['mark_resolved', 'mark_unresolved', 'block_suspicious_ips']
    
    def actions_column(self, obj):
        if not obj.is_resolved:
            block_url = reverse('admin:ip_tracking_blockedip_add') + f'?ip_address={obj.ip_address}'
            return format_html(
                '<a href="{}" class="button">Block IP</a>',
                block_url
            )
        return '-'
    actions_column.short_description = 'Actions'
    
    def mark_resolved(self, request, queryset):
        from django.utils import timezone
        updated = queryset.update(
            is_resolved=True,
            resolved_at=timezone.now(),
            resolved_by=request.user.username
        )
        self.message_user(request, f'{updated} suspicious IPs marked as resolved.')
    mark_resolved.short_description = 'Mark selected as resolved'
    
    def mark_unresolved(self, request, queryset):
        updated = queryset.update(
            is_resolved=False,
            resolved_at=None,
            resolved_by=None
        )
        self.message_user(request, f'{updated} suspicious IPs marked as unresolved.')
    mark_unresolved.short_description = 'Mark selected as unresolved'
    
    def block_suspicious_ips(self, request, queryset):
        blocked_count = 0
        for suspicious_ip in queryset:
            blocked_ip, created = BlockedIP.objects.get_or_create(
                ip_address=suspicious_ip.ip_address,
                defaults={
                    'reason': f'Automatically blocked due to suspicious activity: {suspicious_ip.get_reason_display()}',
                    'blocked_by': request.user.username,
                    'is_active': True
                }
            )
            if created:
                blocked_count += 1
        
        self.message_user(request, f'{blocked_count} suspicious IPs have been blocked.')
    block_suspicious_ips.short_description = 'Block selected suspicious IPs'


@admin.register(IPGeolocationCache)
class IPGeolocationCacheAdmin(admin.ModelAdmin):
    list_display = ('ip_address', 'country', 'city', 'cached_at', 'expires_at', 'is_expired_display')
    list_filter = ('country', 'cached_at', 'expires_at')
    search_fields = ('ip_address', 'country', 'city')
    readonly_fields = ('cached_at', 'is_expired_display')
    
    def is_expired_display(self, obj):
        if obj.is_expired():
            return format_html('<span style="color: red;">Expired</span>')
        return format_html('<span style="color: green;">Valid</span>')
    is_expired_display.short_description = 'Status'
    
    actions = ['clear_expired_cache']
    
    def clear_expired_cache(self, request, queryset):
        from django.utils import timezone
        expired_count = queryset.filter(expires_at__lt=timezone.now()).delete()[0]
        self.message_user(request, f'{expired_count} expired cache entries cleared.')
    clear_expired_cache.short_description = 'Clear expired cache entries'


# Customize admin site
admin.site.site_header = 'IP Tracking Security Admin'
admin.site.site_title = 'IP Tracking Admin'
admin.site.index_title = 'Security Management Dashboard'
