"""
Request Structure Mutators - Industry research (WAFFLED 2025) shows 
90% of WAF gaps are parsing differences, not payload signatures.
These mutate HOW the request is sent, not WHAT is sent.
Safe: Standard HTTP content-type variations per RFC.
"""
from copy import deepcopy

MUTATIONS = [
    "urlencoded",
    "multipart",
    "json",
    "json_with_charset"
]

def mutate_request(base_request):
    """
    base_request: dict {method, url, param_name, param_value, headers}
    Yields mutated versions with same semantic meaning
    """
    param = base_request.get('param_name', 'test')
    value = base_request.get('param_value', '')
    
    # 1. application/x-www-form-urlencoded (baseline)
    yield {
        'name': 'urlencoded',
        'headers': {'Content-Type': 'application/x-www-form-urlencoded'},
        'body': f"{param}={value}",
        'method': 'POST'
    }
    
    # 2. multipart/form-data (same data, different parsing)
    boundary = "----MegidoBoundary123"
    yield {
        'name': 'multipart',
        'headers': {'Content-Type': f'multipart/form-data; boundary={boundary}'},
        'body': f"--{boundary}\r\nContent-Disposition: form-data; name=\"{param}\"\r\n\r\n{value}\r\n--{boundary}--",
        'method': 'POST'
    }
    
    # 3. application/json
    yield {
        'name': 'json',
        'headers': {'Content-Type': 'application/json'},
        'body': f'{{"{param}": "{value}"}}',
        'method': 'POST'
    }
