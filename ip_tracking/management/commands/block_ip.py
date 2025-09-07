"""
Django management command to block IP addresses.
"""
from django.core.management.base import BaseCommand, CommandError
from django.core.validators import validate_ipv46_address
from django.core.exceptions import ValidationError
from ip_tracking.models import BlockedIP


class Command(BaseCommand):
    help = 'Block or unblock IP addresses'

    def add_arguments(self, parser):
        parser.add_argument(
            'ip_address',
            type=str,
            help='IP address to block or unblock'
        )
        parser.add_argument(
            '--reason',
            type=str,
            default='Manually blocked',
            help='Reason for blocking the IP address'
        )
        parser.add_argument(
            '--blocked-by',
            type=str,
            default='admin',
            help='Who blocked this IP address'
        )
        parser.add_argument(
            '--unblock',
            action='store_true',
            help='Unblock the IP address instead of blocking it'
        )
        parser.add_argument(
            '--list',
            action='store_true',
            help='List all blocked IP addresses'
        )

    def handle(self, *args, **options):
        if options['list']:
            self.list_blocked_ips()
            return

        ip_address = options['ip_address']
        
        # Validate IP address
        try:
            validate_ipv46_address(ip_address)
        except ValidationError:
            raise CommandError(f"'{ip_address}' is not a valid IP address.")

        if options['unblock']:
            self.unblock_ip(ip_address)
        else:
            self.block_ip(
                ip_address,
                options['reason'],
                options['blocked_by']
            )

    def block_ip(self, ip_address, reason, blocked_by):
        """Block an IP address."""
        try:
            blocked_ip, created = BlockedIP.objects.get_or_create(
                ip_address=ip_address,
                defaults={
                    'reason': reason,
                    'blocked_by': blocked_by,
                    'is_active': True
                }
            )
            
            if created:
                self.stdout.write(
                    self.style.SUCCESS(
                        f"Successfully blocked IP address: {ip_address}"
                    )
                )
            else:
                if blocked_ip.is_active:
                    self.stdout.write(
                        self.style.WARNING(
                            f"IP address {ip_address} is already blocked."
                        )
                    )
                else:
                    # Reactivate the blocked IP
                    blocked_ip.is_active = True
                    blocked_ip.reason = reason
                    blocked_ip.blocked_by = blocked_by
                    blocked_ip.save()
                    self.stdout.write(
                        self.style.SUCCESS(
                            f"Reactivated block for IP address: {ip_address}"
                        )
                    )
        except Exception as e:
            raise CommandError(f"Failed to block IP address: {e}")

    def unblock_ip(self, ip_address):
        """Unblock an IP address."""
        try:
            blocked_ip = BlockedIP.objects.get(
                ip_address=ip_address,
                is_active=True
            )
            blocked_ip.is_active = False
            blocked_ip.save()
            
            self.stdout.write(
                self.style.SUCCESS(
                    f"Successfully unblocked IP address: {ip_address}"
                )
            )
        except BlockedIP.DoesNotExist:
            self.stdout.write(
                self.style.WARNING(
                    f"IP address {ip_address} is not currently blocked."
                )
            )
        except Exception as e:
            raise CommandError(f"Failed to unblock IP address: {e}")

    def list_blocked_ips(self):
        """List all blocked IP addresses."""
        blocked_ips = BlockedIP.objects.filter(is_active=True).order_by('-blocked_at')
        
        if not blocked_ips:
            self.stdout.write("No IP addresses are currently blocked.")
            return

        self.stdout.write("\nCurrently blocked IP addresses:")
        self.stdout.write("-" * 80)
        
        for blocked_ip in blocked_ips:
            self.stdout.write(
                f"IP: {blocked_ip.ip_address:<15} | "
                f"Blocked: {blocked_ip.blocked_at.strftime('%Y-%m-%d %H:%M:%S')} | "
                f"By: {blocked_ip.blocked_by or 'Unknown'}"
            )
            if blocked_ip.reason:
                self.stdout.write(f"    Reason: {blocked_ip.reason}")
            self.stdout.write("")
