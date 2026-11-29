"""
WAF Fingerprinting - Detect what you're testing against
Industry standard: WAFW00F style detection via headers + behavior
Safe: Only reads response headers/body for identification, no evasion
"""
import re

WAF_SIGNATURES = {
    'cloudflare': [r'cf-ray', r'__cfduid', r'cloudflare'],
    'aws_waf': [r'x-amzn-requestid', r'x-amz-id'],
    'akamai': [r'akamai', r'x-akamai'],
    'modsecurity': [r'mod_security', r'modsecurity'],
    'imperva': [r'x-iinfo', r'incapsula', r'imperva'],
    'sucuri': [r'x-sucuri', r'sucuri'],
    'f5_bigip': [r'x-waf-event', r'bigip'],
}

def identify_waf(headers, body=""):
    """Identify WAF from response headers and body. Returns list of probable WAFs."""
    combined = " ".join([f"{k}:{v}" for k,v in headers.items()]).lower() + " " + body.lower()
    found = []
    for waf, patterns in WAF_SIGNATURES.items():
        for pat in patterns:
            if re.search(pat, combined, re.I):
                found.append(waf)
                break
    return found if found else ["unknown"]

def get_waf_profile(waf_name):
    """Return testing profile - rate limits, expected behaviors (defensive info)"""
    profiles = {
        'cloudflare': {'rate_limit': 10, 'note': 'Respects Retry-After'},
        'aws_waf': {'rate_limit': 20, 'note': 'Check x-amzn-waf-action'},
        'unknown': {'rate_limit': 5, 'note': 'Conservative testing'},
    }
    return profiles.get(waf_name, profiles['unknown'])
