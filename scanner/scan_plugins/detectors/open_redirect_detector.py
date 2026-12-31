"""
Open Redirect Detection Plugin

This plugin detects Open Redirect vulnerabilities where attackers can redirect users
to malicious external sites.

Detection mechanisms:
- HTTP 3xx Location header redirect
- Refresh response header (Refresh: 0; url=...)
- HTML meta refresh tag (<meta http-equiv="refresh" content="0;url=...">)
- JavaScript-based redirects (window.location, location.href, document.location,
  location.replace)

Payload coverage:
- Absolute URLs for external domains
- Scheme-relative URLs (//evil.com)
- URL-encoded variants (/%2F%2Fevil.com)
- Backslash separator (\\evil.com)
- Triple-slash (///evil.com)
- Userinfo-based trick (https://trusted.com@evil.com/)
- javascript: payloads

Parameter coverage:
- Existing URL query parameters
- Common redirect parameter names: next, url, target, redir, redirect, return,
  returnUrl, continue, dest, destination, callback
"""

import logging
import re
from typing import Dict, List, Any, Optional, Set, Tuple
from urllib.parse import parse_qs, urlparse, urlencode, quote

try:
    import requests
    HAS_REQUESTS = True
except ImportError:
    HAS_REQUESTS = False

from scanner.scan_plugins.base_scan_plugin import BaseScanPlugin, VulnerabilityFinding
from scanner.scan_plugins.vpoc import capture_request_response_evidence
from scanner.scan_plugins.baseline_request import fetch_baseline

logger = logging.getLogger(__name__)

# External test domain used across payloads
_TEST_HOST = 'evil.com'

# Common redirect parameter names to probe even when not present in the URL
_COMMON_REDIRECT_PARAMS = [
    'next', 'url', 'target', 'redir', 'redirect', 'return', 'returnUrl',
    'continue', 'dest', 'destination', 'callback',
]

# Payloads – each is a string that should cause a redirect to an external host
_REDIRECT_PAYLOADS = [
    f'http://{_TEST_HOST}',
    f'https://{_TEST_HOST}',
    f'//{_TEST_HOST}',
    f'/{_TEST_HOST}',
    f'/%2F%2F{_TEST_HOST}',
    f'\\\\{_TEST_HOST}',
    f'///{_TEST_HOST}',
    f'https://trusted.com@{_TEST_HOST}/',
    f'javascript:window.location=\'http://{_TEST_HOST}\'',
]

# Regex patterns for JavaScript-based redirects
_JS_REDIRECT_PATTERNS = [
    re.compile(r'window\.location\s*=\s*[\'"]([^\'"]+)[\'"]', re.IGNORECASE),
    re.compile(r'location\.href\s*=\s*[\'"]([^\'"]+)[\'"]', re.IGNORECASE),
    re.compile(r'document\.location\s*=\s*[\'"]([^\'"]+)[\'"]', re.IGNORECASE),
    re.compile(r'location\.replace\s*\(\s*[\'"]([^\'"]+)[\'"]', re.IGNORECASE),
    re.compile(r'location\.assign\s*\(\s*[\'"]([^\'"]+)[\'"]', re.IGNORECASE),
]

# Regex for HTML meta refresh
_META_REFRESH_PATTERN = re.compile(
    r'<meta[^>]+http-equiv\s*=\s*["\']refresh["\'][^>]+content\s*=\s*["\'][^"\']*url\s*=\s*([^\s"\'>]+)',
    re.IGNORECASE,
)
_META_REFRESH_PATTERN_ALT = re.compile(
    r'<meta[^>]+content\s*=\s*["\'][^"\']*url\s*=\s*([^\s"\'>]+)[^>]+http-equiv\s*=\s*["\']refresh["\']',
    re.IGNORECASE,
)

_REMEDIATION = (
    'Validate redirect URLs against a whitelist of allowed destinations. '
    'Prefer relative URLs for redirects. If absolute URLs are required, '
    'parse and verify that the host matches the application host. '
    'Implement redirect token validation for dynamic redirect destinations. '
    'Avoid reflecting user-supplied URLs directly into redirect sinks.'
)

# Parameter names that are never user-controlled navigation targets
_NON_NAVIGATION_PARAMS = {'__path__', '__debug__', '__trace__'}

# Known CDN / infrastructure domains whose redirect behaviour is expected
# (redirect to these is less likely to be a bounty-worthy open redirect)
_CDN_DOMAINS = {
    'cloudflare.com', 'cloudfront.net', 'akamai.com', 'akamaiedge.net',
    'fastly.net', 'fastlylb.net', 'edgesuite.net', 'edgekey.net',
    'amazonaws.com', 'azureedge.net', 'googleusercontent.com',
}


def _is_external_redirect(target: str, original_host: str) -> bool:
    """
    Return True when *target* resolves to a host that differs from *original_host*.

    Handles absolute, scheme-relative, and common bypass variants.
    """
    target = target.strip()

    # javascript: scheme is always considered an external/dangerous redirect
    if target.lower().startswith('javascript:'):
        return True

    # Triple-slash and backslash variants are always suspicious
    if target.startswith('///') or target.startswith('\\\\') or target.startswith('\\'):
        return True

    # Normalise scheme-relative URLs so urlparse can handle them
    if target.startswith('//'):
        target = 'https:' + target

    try:
        parsed = urlparse(target)
        target_host = parsed.hostname or ''
        if not target_host:
            return False
        # Userinfo-based trick: https://trusted.com@evil.com/
        # urlparse puts the *last* host in hostname, so this is handled naturally.
        return target_host.lower() != original_host.lower()
    except Exception:
        return False


class OpenRedirectDetectorPlugin(BaseScanPlugin):
    """Open Redirect vulnerability detection plugin."""

    @property
    def plugin_id(self) -> str:
        return 'open_redirect_detector'

    @property
    def name(self) -> str:
        return 'Open Redirect Vulnerability Detector'

    @property
    def description(self) -> str:
        return (
            'Detects Open Redirect vulnerabilities via Location headers, '
            'Refresh headers, HTML meta refresh, and JavaScript-based redirects'
        )

    @property
    def version(self) -> str:
        return '2.0.0'

    @property
    def vulnerability_types(self) -> List[str]:
        return ['open_redirect']

    def scan(self, url: str, config: Optional[Dict[str, Any]] = None) -> List[VulnerabilityFinding]:
        """Scan for Open Redirect vulnerabilities."""
        if not HAS_REQUESTS:
            logger.warning("requests library not available")
            return []

        config = config or self.get_default_config()
        findings: List[VulnerabilityFinding] = []

        try:
            verify_ssl = config.get('verify_ssl', False)
            timeout = config.get('timeout', 10)

            findings = self._test_open_redirect(url, verify_ssl, timeout)
            if not findings and config.get('test_pd_payloads', True):
                findings = self._test_pd_payloads(
                    url, verify_ssl, timeout,
                    limit=config.get('pd_payload_limit', 40))
            logger.info(f"Open Redirect scan of {url} found {len(findings)} vulnerability(ies)")

        except Exception as e:
            logger.error(f"Error during Open Redirect scan: {e}")


        # Adaptive learning: record failure if no findings
        if not findings and hasattr(self, '_adaptive_learner') and self._adaptive_learner:
            self.learn_from_failure(payload='', response=None, target_url=url)
        return findings

    def _test_open_redirect(self, url: str, verify_ssl: bool, timeout: int) -> List[VulnerabilityFinding]:
        """Test for open redirect vulnerabilities across all param names and payloads."""
        findings: List[VulnerabilityFinding] = []
        seen: Set[str] = set()  # deduplicate by (param, payload mechanism)

        try:
            parsed = urlparse(url)
            original_host = parsed.hostname or ''
            base_url = f"{parsed.scheme}://{parsed.netloc}{parsed.path}"
            existing_params = parse_qs(parsed.query)

            # Fetch a clean baseline to detect pre-existing redirects
            baseline_response = fetch_baseline(url, verify_ssl=verify_ssl, timeout=timeout)
            baseline_location = ''
            if baseline_response is not None and baseline_response.status_code in (301, 302, 303, 307, 308):
                baseline_location = baseline_response.headers.get('Location', '')

            # Build the full set of parameter names to probe
            param_names_to_test: List[str] = list(existing_params.keys())
            for common_param in _COMMON_REDIRECT_PARAMS:
                if common_param not in param_names_to_test:
                    param_names_to_test.append(common_param)

            for param_name in param_names_to_test:
                # Skip parameters that are never used for user-controlled navigation
                if param_name in _NON_NAVIGATION_PARAMS:
                    logger.debug(
                        "Skipping non-navigation parameter %r for open-redirect probe", param_name
                    )
                    continue

                for payload in _REDIRECT_PAYLOADS:
                    dedup_key = f"{param_name}::{payload}"
                    if dedup_key in seen:
                        continue

                    # Build test params: use existing values, override the target param
                    test_params = {k: v[0] for k, v in existing_params.items()}
                    test_params[param_name] = payload

                    try:
                        response = requests.get(
                            base_url,
                            params=test_params,
                            timeout=timeout,
                            verify=verify_ssl,
                            allow_redirects=False,
                        )
                    except Exception as e:
                        logger.debug(f"Error testing open redirect param={param_name}: {e}")
                        continue

                    # Skip if the server already redirected to this location without our payload
                    if (
                        baseline_location
                        and response.status_code in (301, 302, 303, 307, 308)
                        and response.headers.get('Location', '') == baseline_location
                    ):
                        logger.debug(
                            "Redirect to %r matches baseline – skipping (pre-existing redirect)",
                            baseline_location,
                        )
                        continue

                    finding = self._analyse_response(
                        response, url, param_name, payload, original_host
                    )
                    if finding:
                        seen.add(dedup_key)
                        findings.append(finding)

        except Exception as e:
            logger.error(f"Error in open redirect testing: {e}")

        return findings


    @staticmethod
    def _location_host(location: str) -> str:
        """Resolve a Location value the way a browser would, return its host.

        Handles backslash separators, embedded tabs/newlines, unicode dots,
        collapsed leading slashes and scheme-without-slashes (https:oast.me).
        Relative paths return '' so /oast.me is not mistaken for a host.
        """
        loc = location.strip().replace('\t', '').replace('\r', '').replace('\n', '')
        loc = loc.replace('\\', '/')
        for dot in ('\u3002', '\uff0e', '\uff61'):
            loc = loc.replace(dot, '.')
        m = re.match(r'^[a-zA-Z][a-zA-Z0-9+.-]*:/*([^/?#]+)', loc)
        if m:
            host = m.group(1)
        elif loc.startswith('//'):
            host = re.split(r'[/?#]', loc.lstrip('/'))[0]
        else:
            return ''
        host = host.rsplit('@', 1)[-1].split(':')[0]
        return host.lower().strip('.')

    def _test_pd_payloads(self, url, verify_ssl, timeout, limit=40):
        """Test nuclei-templates DAST open-redirect payloads (all target
        oast.me). Only runs when built-in payloads found nothing, and only
        against parameters already present in the URL to bound requests."""
        findings = []
        try:
            from scanner.plugins.pd_payloads import get_pd_payloads
        except ImportError:
            return findings
        payloads = get_pd_payloads('open_redirect')[:limit]
        if not payloads:
            return findings
        parsed = urlparse(url)
        existing = parse_qs(parsed.query)
        if not existing:
            return findings
        base_url = f"{parsed.scheme}://{parsed.netloc}{parsed.path}"
        for param_name in existing:
            if param_name in _NON_NAVIGATION_PARAMS:
                continue
            for payload in payloads:
                others = {k: v[0] for k, v in existing.items() if k != param_name}
                qs = urlencode(others)
                qs += ('&' if qs else '') + f"{param_name}={quote(payload, safe='%/._-:@')}"
                try:
                    response = requests.get(f"{base_url}?{qs}", timeout=timeout,
                                            verify=verify_ssl, allow_redirects=False)
                except Exception as e:
                    logger.debug(f"Error testing PD redirect payload: {e}")
                    continue
                if response.status_code not in (301, 302, 303, 307, 308):
                    continue
                location = response.headers.get('Location', '')
                host = self._location_host(location)
                if host == 'oast.me' or host.endswith('.oast.me'):
                    vpoc = capture_request_response_evidence(
                        response=response, plugin_name='open_redirect_detector',
                        payload=payload, confidence=0.9, target_url=url,
                        redirect_chain=[url, location],
                        reproduction_steps=(
                            f'1. Send a GET request to {url} with parameter '
                            f'"{param_name}" set to {payload!r}.\n'
                            f'2. Observe HTTP {response.status_code} with '
                            f'Location pointing to oast.me: {location}'))
                    findings.append(VulnerabilityFinding(
                        vulnerability_type='open_redirect', severity='medium',
                        url=url,
                        description=f'Open Redirect via Location header in parameter "{param_name}" (nuclei-templates payload)',
                        evidence=f'Payload: {payload!r} | Response status: {response.status_code} | Location: {location}',
                        remediation=_REMEDIATION, parameter=param_name,
                        confidence=0.9, cwe_id='CWE-601', vpoc=vpoc))
                    logger.info(f"Found open redirect via PD payload in {param_name}")
                    return findings
        return findings

    def _analyse_response(
        self,
        response: 'requests.Response',
        url: str,
        param_name: str,
        payload: str,
        original_host: str,
    ) -> Optional[VulnerabilityFinding]:
        """
        Inspect a response for any open redirect mechanism and return a finding
        if an external redirect is detected.

        Confidence is reduced when the redirect target is a known CDN or
        infrastructure domain because those redirects are often server-side
        load-balancer behaviour rather than an attacker-controllable vector.
        """
        _PLUGIN_NAME = 'open_redirect_detector'

        def _cdn_adjusted_confidence(target: str, base_confidence: float) -> Tuple[float, Optional[str]]:
            """Return (confidence, bounty_notes) adjusted for CDN targets."""
            try:
                parsed_target = urlparse(target if '://' in target else 'https:' + target)
                host = (parsed_target.hostname or '').lower()
            except Exception:
                host = ''
            for cdn in _CDN_DOMAINS:
                if host == cdn or host.endswith('.' + cdn):
                    return (
                        min(base_confidence, 0.5),
                        f'Redirect target ({host}) is a known CDN/infrastructure domain. '
                        'This may be expected load-balancer behaviour rather than a '
                        'user-controlled open redirect.',
                    )
            return base_confidence, None

        # 1. HTTP 3xx Location header
        if response.status_code in (301, 302, 303, 307, 308):
            location = response.headers.get('Location', '')
            if location and _is_external_redirect(location, original_host):
                confidence, cdn_note = _cdn_adjusted_confidence(location, 0.9)
                redirect_chain = [url, location]
                vpoc = capture_request_response_evidence(
                    response=response,
                    plugin_name=_PLUGIN_NAME,
                    payload=payload,
                    confidence=confidence,
                    target_url=url,
                    redirect_chain=redirect_chain,
                    reproduction_steps=(
                        f'1. Send a GET request to {url} with parameter '
                        f'"{param_name}" set to {payload!r}.\n'
                        f'2. Observe the HTTP {response.status_code} response '
                        f'with Location header pointing to an external host: {location}'
                    ),
                )
                return VulnerabilityFinding(
                    vulnerability_type='open_redirect',
                    severity='medium',
                    url=url,
                    description=f'Open Redirect via Location header in parameter "{param_name}"',
                    evidence=f'Payload: {payload!r} | Response status: {response.status_code} | Location: {location}',
                    remediation=_REMEDIATION,
                    parameter=param_name,
                    confidence=confidence,
                    cwe_id='CWE-601',
                    vpoc=vpoc,
                    bounty_notes=cdn_note,
                )

        body = response.text or ''

        # 2. Refresh response header (Refresh: 0; url=https://evil.com)
        refresh_header = response.headers.get('Refresh', '')
        if refresh_header:
            refresh_url = self._extract_refresh_url(refresh_header)
            if refresh_url and _is_external_redirect(refresh_url, original_host):
                confidence, cdn_note = _cdn_adjusted_confidence(refresh_url, 0.85)
                vpoc = capture_request_response_evidence(
                    response=response,
                    plugin_name=_PLUGIN_NAME,
                    payload=payload,
                    confidence=confidence,
                    target_url=url,
                    redirect_chain=[url, refresh_url],
                    reproduction_steps=(
                        f'1. Send a GET request to {url} with parameter '
                        f'"{param_name}" set to {payload!r}.\n'
                        f'2. Observe the Refresh response header redirecting to '
                        f'an external host: {refresh_url}'
                    ),
                )
                return VulnerabilityFinding(
                    vulnerability_type='open_redirect',
                    severity='medium',
                    url=url,
                    description=f'Open Redirect via Refresh header in parameter "{param_name}"',
                    evidence=f'Payload: {payload!r} | Refresh header: {refresh_header!r} | Redirect target: {refresh_url}',
                    remediation=_REMEDIATION,
                    parameter=param_name,
                    confidence=confidence,
                    cwe_id='CWE-601',
                    vpoc=vpoc,
                    bounty_notes=cdn_note,
                )

        # 3. HTML meta refresh
        meta_url = self._extract_meta_refresh_url(body)
        if meta_url and _is_external_redirect(meta_url, original_host):
            confidence, cdn_note = _cdn_adjusted_confidence(meta_url, 0.80)
            vpoc = capture_request_response_evidence(
                response=response,
                plugin_name=_PLUGIN_NAME,
                payload=payload,
                confidence=confidence,
                target_url=url,
                redirect_chain=[url, meta_url],
                reproduction_steps=(
                    f'1. Send a GET request to {url} with parameter '
                    f'"{param_name}" set to {payload!r}.\n'
                    f'2. Observe the HTML meta refresh tag redirecting to '
                    f'an external host: {meta_url}'
                ),
            )
            return VulnerabilityFinding(
                vulnerability_type='open_redirect',
                severity='medium',
                url=url,
                description=f'Open Redirect via HTML meta refresh in parameter "{param_name}"',
                evidence=f'Payload: {payload!r} | Meta refresh target: {meta_url}',
                remediation=_REMEDIATION,
                parameter=param_name,
                confidence=confidence,
                cwe_id='CWE-601',
                vpoc=vpoc,
                bounty_notes=cdn_note,
            )

        # 4. JavaScript-based redirects
        js_target = self._extract_js_redirect_url(body)
        if js_target and _is_external_redirect(js_target, original_host):
            confidence, cdn_note = _cdn_adjusted_confidence(js_target, 0.75)
            vpoc = capture_request_response_evidence(
                response=response,
                plugin_name=_PLUGIN_NAME,
                payload=payload,
                confidence=confidence,
                target_url=url,
                redirect_chain=[url, js_target],
                reproduction_steps=(
                    f'1. Send a GET request to {url} with parameter '
                    f'"{param_name}" set to {payload!r}.\n'
                    f'2. Observe the JavaScript redirect in the response body '
                    f'pointing to an external host: {js_target}'
                ),
            )
            return VulnerabilityFinding(
                vulnerability_type='open_redirect',
                severity='medium',
                url=url,
                description=f'Open Redirect via JavaScript redirect in parameter "{param_name}"',
                evidence=f'Payload: {payload!r} | JavaScript redirect target: {js_target}',
                remediation=_REMEDIATION,
                parameter=param_name,
                confidence=confidence,
                cwe_id='CWE-601',
                vpoc=vpoc,
                bounty_notes=cdn_note,
            )

        return None

    # ------------------------------------------------------------------
    # Extraction helpers
    # ------------------------------------------------------------------

    @staticmethod
    def _extract_refresh_url(header_value: str) -> Optional[str]:
        """
        Extract the URL from a Refresh header value such as
        ``0; url=https://evil.com`` or ``0;URL=https://evil.com``.
        """
        match = re.search(r'url\s*=\s*([^\s,;]+)', header_value, re.IGNORECASE)
        if match:
            return match.group(1).strip('\'"')
        return None

    @staticmethod
    def _extract_meta_refresh_url(body: str) -> Optional[str]:
        """Extract the redirect URL from an HTML meta refresh tag."""
        for pattern in (_META_REFRESH_PATTERN, _META_REFRESH_PATTERN_ALT):
            match = pattern.search(body)
            if match:
                return match.group(1).strip('\'"')
        return None

    @staticmethod
    def _extract_js_redirect_url(body: str) -> Optional[str]:
        """Extract the first JS-based redirect target found in *body*."""
        for pattern in _JS_REDIRECT_PATTERNS:
            match = pattern.search(body)
            if match:
                return match.group(1)
        return None

    def get_default_config(self) -> Dict[str, Any]:
        return {
            'verify_ssl': False,
            'timeout': 10,
        }
