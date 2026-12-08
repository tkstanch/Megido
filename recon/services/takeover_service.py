"""Subdomain takeover detection: CNAME -> dead service / fingerprint."""
import socket
import requests
try:
    import dns.resolver
    HAS_DNS = True
except ImportError:
    HAS_DNS = False

FINGERPRINTS = [
    ("GitHub Pages",  "github.io",            "There isn't a GitHub Pages site here"),
    ("Heroku",        "herokuapp.com",        "No such app"),
    ("AWS S3",        "s3.amazonaws.com",     "NoSuchBucket"),
    ("Azure",         "azurewebsites.net",    "Error 404"),
    ("Azure",         "cloudapp.azure.com",   "404"),
    ("Shopify",       "myshopify.com",        "Sorry, this shop is currently unavailable"),
    ("Netlify",       "netlify.app",          "Not Found"),
    ("Pantheon",      "pantheonsite.io",      "404"),
    ("Tumblr",        "tumblr.com",           "There's nothing here"),
    ("WordPress",     "wordpress.com",        "doesn't exist"),
    ("Fastly",        "fastly.net",          "Fastly error"),
    ("Zendesk",       "zendesk.com",         "Help Center Closed"),
    ("Bitbucket",     "bitbucket.io",         "Repository not found"),
    ("Surge",         "surge.sh",             "project not found"),
]

def _get_cname(subdomain):
    """Return CNAME target or '' - uses dnspython if available, else socket."""
    if HAS_DNS:
        try:
            answers = dns.resolver.resolve(subdomain, "CNAME")
            return str(answers[0].target).rstrip(".").lower()
        except Exception:
            return ""
    # fallback: socket can't give CNAME, return '' -> SAFE / no CNAME
    return ""

def _resolves(host):
    if HAS_DNS:
        try:
            dns.resolver.resolve(host, "A"); return True
        except Exception:
            return False
    try:
        socket.gethostbyname(host); return True
    except Exception:
        return False

def check_takeover(subdomain: str) -> dict:
    cname = _get_cname(subdomain)
    if not cname:
        return {"status": "SAFE", "cname": "", "service": "", "evidence": "No CNAME" if HAS_DNS else "No CNAME (dnspython missing, socket fallback)"}
    if not _resolves(cname):
        return {"status": "VULNERABLE", "cname": cname, "service": "Dangling CNAME",
                "evidence": f"CNAME {cname} does not resolve (NXDOMAIN)"}
    for service, suffix, fingerprint in FINGERPRINTS:
        if cname.endswith(suffix):
            try:
                r = requests.get(f"http://{subdomain}", timeout=5, allow_redirects=True)
                body = r.text or ""
                if fingerprint.lower() in body.lower() or r.status_code == 404:
                    return {"status": "VULNERABLE", "cname": cname, "service": service,
                            "evidence": f"HTTP {r.status_code} + fingerprint: {fingerprint!r}"}
                return {"status": "SAFE", "cname": cname, "service": service,
                        "evidence": f"HTTP {r.status_code}, fingerprint not present"}
            except Exception as e:
                return {"status": "CHECK", "cname": cname, "service": service,
                        "evidence": f"HTTP check failed: {e}"}
    return {"status": "SAFE", "cname": cname, "service": "", "evidence": "CNAME resolves, no known fingerprint"}
