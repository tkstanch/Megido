from django.core.management.base import BaseCommand
from app_manager.models import AppConfiguration

APPS = [
    {'app_name': 'proxy', 'display_name': 'HTTP Proxy', 'description': 'HTTP interception and traffic analysis', 'icon': '🔄', 'category': 'interception', 'capabilities': 'intercept, analyze, modify', 'is_core': False},
    {'app_name': 'spider', 'display_name': 'Web Spider', 'description': 'Web crawling and content discovery', 'icon': '🕷️', 'category': 'discovery', 'capabilities': 'crawl, discover, map', 'is_core': False},
    {'app_name': 'scanner', 'display_name': 'Vulnerability Scanner', 'description': 'Automated vulnerability scanning', 'icon': '🔍', 'category': 'scanning', 'capabilities': 'scan, detect, report', 'is_core': False},
    {'app_name': 'repeater', 'display_name': 'Request Repeater', 'description': 'Manual request repeating and testing', 'icon': '🔁', 'category': 'testing', 'capabilities': 'repeat, modify, test', 'is_core': False},
    {'app_name': 'interceptor', 'display_name': 'Request Interceptor', 'description': 'Real-time request interception', 'icon': '✋', 'category': 'interception', 'capabilities': 'intercept, modify, forward', 'is_core': False},
    {'app_name': 'mapper', 'display_name': 'Attack Surface Mapper', 'description': 'Attack surface analysis and mapping', 'icon': '🗺️', 'category': 'analysis', 'capabilities': 'map, analyze, identify', 'is_core': False},
    {'app_name': 'bypasser', 'display_name': 'WAF Bypasser', 'description': 'WAF and filter bypassing techniques', 'icon': '🚧', 'category': 'evasion', 'capabilities': 'bypass, evade, probe', 'is_core': False},
    {'app_name': 'collaborator', 'display_name': 'Collaborator', 'description': 'Out-of-band interaction tracking', 'icon': '🤝', 'category': 'detection', 'capabilities': 'track, monitor, detect', 'is_core': False},
    {'app_name': 'decompiler', 'display_name': 'Extension Decompiler', 'description': 'Browser extension analysis', 'icon': '📦', 'category': 'analysis', 'capabilities': 'decompile, analyze, extract', 'is_core': False},
    {'app_name': 'malware_analyser', 'display_name': 'Malware Analyser', 'description': 'Malware analysis and detection', 'icon': '🦠', 'category': 'security', 'capabilities': 'scan, analyze, detect', 'is_core': False},
    {'app_name': 'response_analyser', 'display_name': 'Response Analyser', 'description': 'HTTP response vulnerability detection', 'icon': '📊', 'category': 'analysis', 'capabilities': 'analyze, detect, report', 'is_core': False},
    {'app_name': 'sql_attacker', 'display_name': 'SQL Attacker', 'description': 'SQL injection testing and exploitation', 'icon': '💉', 'category': 'exploitation', 'capabilities': 'inject, exploit, extract', 'is_core': False},
    {'app_name': 'data_tracer', 'display_name': 'Data Tracer', 'description': 'Network scanning and traffic analysis', 'icon': '📡', 'category': 'reconnaissance', 'capabilities': 'scan, trace, fingerprint', 'is_core': False},
    {'app_name': 'discover', 'display_name': 'OSINT Discover', 'description': 'OSINT gathering and reconnaissance', 'icon': '🎯', 'category': 'reconnaissance', 'capabilities': 'gather, search, enumerate', 'is_core': False},
    {'app_name': 'manipulator', 'display_name': 'Payload Manipulator', 'description': 'Payload crafting and manipulation', 'icon': '🔧', 'category': 'exploitation', 'capabilities': 'craft, encode, manipulate', 'is_core': False},
    {'app_name': 'forensics', 'display_name': 'Digital Forensics', 'description': 'Digital forensics dashboard', 'icon': '🔬', 'category': 'analysis', 'capabilities': 'analyze, extract, investigate', 'is_core': False},
    {'app_name': 'dashboard', 'display_name': 'Dashboard', 'description': 'Main dashboard overview', 'icon': '🏠', 'category': 'core', 'capabilities': 'overview, metrics', 'is_core': True},
    {'app_name': 'app_manager', 'display_name': 'App Manager', 'description': 'Control plane for enabling/disabling modules', 'icon': '🔌', 'category': 'admin', 'capabilities': 'manage, toggle, audit', 'is_core': True},
    {'app_name': 'notes', 'display_name': 'Notes Vault', 'description': 'Encrypted vault for payloads (AES-256)', 'icon': '📝', 'category': 'core', 'capabilities': 'encrypt, store, export', 'is_core': False},
]

class Command(BaseCommand):
    def handle(self, *args, **options):
        c=u=0
        for data in APPS:
            obj, created = AppConfiguration.objects.update_or_create(app_name=data['app_name'], defaults=data)
            if created: c+=1
            else: u+=1
            print(f"{'Created' if created else 'Updated'} {obj.display_name}")
        print(f"Done: {c} created, {u} updated, Total={AppConfiguration.objects.count()}")
