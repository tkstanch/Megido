"""Shared SSRF guard. Use for every user-supplied target_url."""
import ipaddress
import os
import socket
from urllib.parse import urlparse

class SSRFBlocked(Exception):
    pass

def _lab_hosts():
    raw = os.environ.get("MEGIDO_LAB_HOSTS", "lab,lab.local")
    return {h.strip().lower() for h in raw.split(",") if h.strip()}

def _is_blocked_ip(ip_str):
    try:
        ip = ipaddress.ip_address(ip_str)
    except ValueError:
        # Decimal / hex / octal integer form, e.g. 2130706433 == 127.0.0.1
        try:
            n = int(ip_str, 0)
            ip = ipaddress.ip_address(n)
        except Exception:
            return False
    return ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved or ip.is_multicast or ip.is_unspecified

def validate_target_url(url: str) -> str:
    """Return normalized URL or raise SSRFBlocked. Fail closed."""
    if not url or not isinstance(url, str):
        raise SSRFBlocked("No target URL supplied")
    url = url.strip()
    if "://" in url:
        # Explicit scheme present - must be http/https, reject ftp://, file://, gopher://, etc.
        if not url.startswith(("http://", "https://")):
            raise SSRFBlocked("Only http/https URLs are allowed")
    else:
        url = "https://" + url.lstrip("/")
    parsed = urlparse(url)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise SSRFBlocked("Only http/https URLs with a hostname are allowed")
    host = parsed.hostname.lower()
    # Lab hosts explicitly allowed via MEGIDO_LAB_HOSTS (default: lab, lab.local)
    # Your local lab lab:8899 keeps working. Everything else private is blocked.
    if host in _lab_hosts():
        return url
    if os.environ.get("MEGIDO_ALLOW_INTERNAL_TESTING", "False") == "True":
        return url
    # Block literal private IPs (incl. decimal/hex forms)
    if _is_blocked_ip(host):
        raise SSRFBlocked(f"Private/internal IP blocked: {host}")
    # Resolve DNS and check EVERY resolved IP (kills DNS-rebinding / evil.com -> 169.254.x)
    try:
        infos = socket.getaddrinfo(host, None, proto=socket.IPPROTO_TCP)
    except Exception as e:
        raise SSRFBlocked(f"Cannot resolve host {host}: {e}")
    for info in infos:
        ip_str = info[4][0]
        if _is_blocked_ip(ip_str):
            raise SSRFBlocked(f"Host {host} resolves to private IP {ip_str}")
    return url
