import requests
from requests.exceptions import ConnectionError, ReadTimeout, ChunkedEncodingError
from bypasser.bypass_engine import build_all_payloads
import time
import random

def scan_with_bypass(base_url, path, timeout=10):
    results = []
    target = base_url.rstrip('/') + '/' + path.lstrip('/')
    headers_base = {'User-Agent': 'Mozilla/5.0', 'Connection': 'close'}
    
    # First try normal with proper error handling
    try:
        r = requests.get(target, headers=headers_base, timeout=timeout, allow_redirects=False, verify=True)  # never disable TLS verify for non-lab targets
        if r.status_code not in [403,405,406]:
            return [{'url': target, 'status': r.status_code, 'bypassed': False, 'reason': 'direct ok'}]
    except (ConnectionError, ReadTimeout, ChunkedEncodingError) as e:
        results.append({'url': target, 'status': 0, 'bypassed': False, 'reason': f'connection reset - WAF active: {str(e)[:100]}', 'waf_detected': True})
    except Exception as e:
        results.append({'url': target, 'status': 0, 'bypassed': False, 'reason': f'error: {e}'})

    # Try bypass payloads with handling
    for p in build_all_payloads(path):
        try:
            url = base_url.rstrip('/') + '/' + p.get('path','').lstrip('/')
            headers = {**headers_base, **p.get('headers', {})}
            method = p.get('method','GET')
            
            # Small delay to avoid rate-limit reset
            time.sleep(random.uniform(0.3, 0.8))
            
            req = requests.request(method, url, headers=headers, timeout=timeout, allow_redirects=False, verify=True)
            is_bypassed = req.status_code not in [403,405,406,0]
            results.append({'url': url, 'status': req.status_code, 'bypassed': is_bypassed, 'reason': p['reason'], 'payload': p})
            if is_bypassed and req.status_code < 400:
                break
        except (ConnectionError, ReadTimeout, ChunkedEncodingError) as e:
            # This is WAF/IPS resetting - log it but don't crash
            results.append({'url': url, 'status': 0, 'bypassed': False, 'reason': p['reason'] + ' -> CONNECTION RESET (WAF/IPS blocked)', 'waf_reset': True, 'payload': p})
            continue
        except Exception as e:
            continue
    return results
