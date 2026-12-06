"""SSRF guard: validate a URL is public before we fetch it."""
import ipaddress
import socket
from urllib.parse import urlparse

class SSRFBlocked(Exception):
    pass

_BLOCKED_NETS = [
    ipaddress.ip_network('10.0.0.0/8'),
    ipaddress.ip_network('172.16.0.0/12'),
    ipaddress.ip_network('192.168.0.0/16'),
    ipaddress.ip_network('127.0.0.0/8'),
    ipaddress.ip_network('169.254.0.0/16'),  # cloud metadata
    ipaddress.ip_network('::1/128'),
    ipaddress.ip_network('fc00::/7'),
    ipaddress.ip_network('fe80::/10'),
]

def _ip_blocked(ip_str: str) -> bool:
    try:
        ip = ipaddress.ip_address(ip_str)
    except ValueError:
        return True
    if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved or ip.is_multicast:
        return True
    return any(ip in net for net in _BLOCKED_NETS)

def validate_public_url(url: str) -> str:
    """Raise SSRFBlocked if url is not a public http(s) URL. Returns normalized url."""
    if not url or not isinstance(url, str):
        raise SSRFBlocked("Empty URL")
    u = url.strip()
    if not u.startswith(('http://', 'https://')):
        u = 'https://' + u
    p = urlparse(u)
    if p.scheme not in ('http', 'https') or not p.hostname:
        raise SSRFBlocked(f"Invalid URL: {url}")
    if p.username or p.password:
        raise SSRFBlocked("URLs with embedded credentials are blocked")
    # Resolve DNS and check EVERY address (kills DNS rebinding)
    try:
        infos = socket.getaddrinfo(p.hostname, None)
    except socket.gaierror:
        raise SSRFBlocked(f"DNS resolution failed for {p.hostname}")
    if not infos:
        raise SSRFBlocked(f"No DNS records for {p.hostname}")
    for info in infos:
        if _ip_blocked(info[4][0]):
            raise SSRFBlocked(f"Target resolves to private/blocked IP: {p.hostname}")
    return u

def safe_get(url: str, timeout: int = 10, **kwargs):
    """requests.get with SSRF validation + redirect re-validation (max 3)."""
    import requests
    current = validate_public_url(url)
    for _ in range(4):  # initial + 3 redirects
        r = requests.get(current, timeout=timeout, allow_redirects=False, verify=True, **kwargs)
        if r.status_code in (301, 302, 303, 307, 308) and r.headers.get('Location'):
            current = validate_public_url(r.headers['Location'])
            continue
        return r
    raise SSRFBlocked("Too many redirects")
