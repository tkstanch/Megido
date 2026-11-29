import re
FALSE_POSITIVE_KEYWORDS = [
    'access denied','forbidden','unauthorized','invalid api key',
    'permission denied','not authorized','cloudfront','akamai',
    'waf blocked','request blocked','you dont have permission',
    'invalid apikey','api key invalid','403 forbidden','401 unauthorized'
]

def is_false_positive_response(response_text, status_code, evidence=''):
    if status_code in [401,403,429]:
        # Only allow if response is large and contains real data, not just denied page
        if response_text and len(response_text) < 1000:
            return True
    if not response_text:
        return False
    low = response_text.lower()
    # If short response with denied/forbidden -> FP
    if len(low) < 1500 and any(k in low for k in FALSE_POSITIVE_KEYWORDS):
        # Exception: if payload executed (e.g., 49 for SSTI), it's real
        if '{7*7}' in evidence and '49' in response_text:
            return False
        return True
    return False

def is_real_ssti(response_text, payload):
    if not response_text or not payload:
        return False
    if '{7*7}' in payload:
        return '49' in response_text and '{7*7}' not in response_text
    if '{{7*7}}' in payload:
        return '49' in response_text
    return True
