"""
Inject user-pasted payloads into weaknesses the scanner already found.

Confirmation is differential: every payload is compared against a
baseline request (original value) and a benign control canary, and
the evidence must reproduce on a second identical request before a
finding is created. Reflection alone is not enough for XSS: the
payload must come back with its special characters unencoded.
"""
import html
import logging
import re
import secrets
import time
from urllib.parse import parse_qs, urlencode, urlparse, urlunparse

import requests

from scanner.scan_plugins.base_scan_plugin import VulnerabilityFinding

logger = logging.getLogger(__name__)

ALIASES = {
    'sql_injection': 'sqli', 'advanced_sqli': 'sqli',
    'path_traversal': 'lfi', 'directory_traversal': 'lfi',
    'command_injection': 'rce', 'email_rce': 'rce',
    'crlf': 'crlf_injection', 'response_splitting': 'crlf_injection',
    'redirect': 'open_redirect',
}

ERROR_SIGNATURES = [
    r'SQL syntax.*MySQL', r'Warning.*\bmysql_', r'PostgreSQL.*ERROR',
    r'ORA-\d{5}', r'Microsoft.*ODBC.*SQL Server', r'SQLite.*error',
    r'root:.*:0:0:', r'\[boot loader\]', r'uid=\d+\(',
    r'java\.lang\.', r'Fatal error:', r'Traceback \(most recent call last\)',
]

MAX_PAYLOADS_PER_FINDING = 200
MAX_CONFIRMED_PER_FINDING = 3

def _payloads_for(finding_type, custom_payloads):
    key = ALIASES.get((finding_type or '').lower(), (finding_type or '').lower())
    payloads = list(custom_payloads.get(key, []))
    payloads += [p for p in custom_payloads.get('generic', []) if p not in payloads]
    return payloads[:MAX_PAYLOADS_PER_FINDING]

def _inject(url, parameter, payload):
    parsed = urlparse(url)
    params = parse_qs(parsed.query, keep_blank_values=True)
    params[parameter] = [payload]
    return urlunparse(parsed._replace(query=urlencode(params, doseq=True)))

class _Probe:
    """One HTTP response plus how long it took."""

    def __init__(self, response, elapsed):
        self.status = response.status_code
        self.body = response.text or ''
        self.headers = response.headers
        self.elapsed = elapsed

def _send(session, method, url, parameter, payload, timeout, verify_ssl):
    start = time.time()
    if method == 'POST':
        response = session.post(
            url, data={parameter: payload}, timeout=timeout,
            verify=verify_ssl, allow_redirects=False,
        )
    else:
        response = session.get(
            _inject(url, parameter, payload), timeout=timeout,
            verify=verify_ssl, allow_redirects=False,
        )
    return _Probe(response, time.time() - start)

def _evidence(payload, probe, baseline, control):
    """Return (evidence_text, confidence) or (None, 0). Differential only."""
    body, base_body, ctrl_body = probe.body, baseline.body, control.body

    # 1. Error / file / command signatures that only the payload produced
    for pattern in ERROR_SIGNATURES:
        match = re.search(pattern, body, re.I)
        if match and not re.search(pattern, base_body, re.I) \
                and not re.search(pattern, ctrl_body, re.I):
            return f'Payload produced signature absent from baseline/control: {match.group(0)[:200]}', 0.95

    # 2. Redirect to a payload-controlled location
    location = probe.headers.get('Location', '')
    base_location = baseline.headers.get('Location', '')
    if location and location != base_location and (
        payload in location
        or urlparse(location).netloc not in ('', urlparse(base_location).netloc)
        and any(token in location for token in ('evil', 'attacker', 'example.com', 'google.com'))
    ):
        return f'Payload controlled redirect Location: {location[:200]}', 0.95

    # 3. Template/math evaluation: 7*7 in payload, 49 in body, not in baseline
    math = re.search(r'(\d{1,3})\s*\*\s*(\d{1,3})', payload)
    if math:
        product = str(int(math.group(1)) * int(math.group(2)))
        if product in body and product not in base_body and payload not in body:
            return f'Expression {math.group(0)} evaluated to {product} in response', 0.95

    # 4. Unencoded reflection of special characters (real XSS context)
    if payload in body and payload not in base_body:
        specials = [c for c in '<>"\'`' if c in payload]
        encoded = html.escape(payload, quote=True)
        if specials and encoded not in body:
            return f'Payload reflected with {specials} unencoded: {payload[:200]}', 0.92
        if not specials:
            return None, 0.0  # plain text reflection proves nothing

    # 5. Time-based: much slower than both baseline and control
    slowest_reference = max(baseline.elapsed, control.elapsed)
    if probe.elapsed >= 4 and probe.elapsed >= slowest_reference * 3 + 2:
        return (f'Response delayed {probe.elapsed:.1f}s vs baseline '
                f'{baseline.elapsed:.1f}s / control {control.elapsed:.1f}s'), 0.85

    return None, 0.0

def run_custom_payload_confirmation(scan, findings, config=None):
    config = config or {}
    custom_payloads = getattr(scan, 'custom_payloads', None) or {}
    if not custom_payloads or not findings:
        return []

    timeout = max(int(config.get('timeout', 15)), 10)
    verify_ssl = config.get('verify_ssl', False)
    session = requests.Session()
    if isinstance(config.get('headers'), dict):
        session.headers.update(config['headers'])
    if isinstance(config.get('cookies'), dict):
        session.cookies.update(config['cookies'])

    confirmed, tried, tested_targets = [], set(), set()

    for finding in findings:
        parameter = getattr(finding, 'parameter', None)
        url = getattr(finding, 'url', None)
        if not parameter or not url:
            continue
        payloads = _payloads_for(finding.vulnerability_type, custom_payloads)
        if not payloads:
            continue

        target_key = (finding.vulnerability_type, url, parameter)
        if target_key in tested_targets:
            continue
        tested_targets.add(target_key)

        # GET if the parameter lives in the query string, else POST form
        method = 'GET' if parameter in parse_qs(urlparse(url).query) else 'POST'
        original = parse_qs(urlparse(url).query).get(parameter, ['1'])[0] or '1'
        canary = 'mgd' + secrets.token_hex(6)

        try:
            baseline = _send(session, method, url, parameter, original, timeout, verify_ssl)
            control = _send(session, method, url, parameter, canary, timeout, verify_ssl)
        except Exception as exc:
            logger.debug('Custom payload baseline failed %s: %s', url, exc)
            continue

        hits = 0
        for payload in payloads:
            if hits >= MAX_CONFIRMED_PER_FINDING:
                break
            test_url = _inject(url, parameter, payload) if method == 'GET' else url
            if (method, test_url, payload) in tried:
                continue
            tried.add((method, test_url, payload))
            try:
                probe = _send(session, method, url, parameter, payload, timeout + 10, verify_ssl)
                evidence, confidence = _evidence(payload, probe, baseline, control)
                if not evidence:
                    continue
                # Must reproduce on a second identical request
                probe2 = _send(session, method, url, parameter, payload, timeout + 10, verify_ssl)
                evidence2, confidence2 = _evidence(payload, probe2, baseline, control)
                if not evidence2:
                    logger.info('Custom payload evidence did not reproduce, dropped: %s', payload[:80])
                    continue
            except Exception as exc:
                logger.debug('Custom payload request failed %s: %s', test_url, exc)
                continue

            hits += 1
            confirmed.append(VulnerabilityFinding(
                vulnerability_type=finding.vulnerability_type,
                severity=finding.severity,
                url=test_url,
                description=(
                    f'Custom {finding.vulnerability_type} payload confirmed the '
                    f'weakness in parameter "{parameter}" originally found at {url}. '
                    f'Evidence reproduced on re-test against baseline and control canary.'
                ),
                evidence=evidence2,
                remediation=finding.remediation,
                parameter=parameter,
                confidence=max(confidence, confidence2),
                cwe_id=getattr(finding, 'cwe_id', None),
                verified=True,
                successful_payloads=[payload],
                repeater_requests=[{
                    'method': method, 'url': test_url,
                    'parameter': parameter, 'payload': payload,
                }],
            ))
            logger.info('Custom payload confirmed %s in %s (%s)',
                        finding.vulnerability_type, parameter, test_url)

    return confirmed
