"""
SSTI (Server-Side Template Injection) Detector Plugin

Detects template injection by injecting arithmetic expressions in the
syntax of common template engines and checking whether the server
evaluates them. Each syntax is tested with two different
multiplications; both must evaluate, and neither result may appear in
the baseline response, which rules out mere reflection.

CWE-1336 (Improper Neutralization of Special Elements Used in a
Template Engine)
"""

import logging
from html.parser import HTMLParser
from typing import Dict, List, Any, Optional, Tuple
from urllib.parse import urlparse, parse_qs, urljoin

try:
    import requests
    HAS_REQUESTS = True
except ImportError:
    HAS_REQUESTS = False

from scanner.scan_plugins.base_scan_plugin import BaseScanPlugin, VulnerabilityFinding
from scanner.scan_plugins.vpoc_mixin import VPoCDetectorMixin

logger = logging.getLogger(__name__)

# (engine family, template with {expr} placeholder)
_SYNTAXES: List[Tuple[str, str]] = [
    ('Jinja2/Twig/Nunjucks', '{{{{ {expr} }}}}'),
    ('Freemarker/EL/Velocity', '${{{expr}}}'),
    ('ERB/EJS', '<%= {expr} %>'),
    ('Ruby/Pug/Thymeleaf', '#{{{expr}}}'),
    ('Thymeleaf', '[[${{{expr}}}]]'),
    ('Razor', '@({expr})'),
    ('Smarty', '{{{expr}}}'),
    ('Mako', '${{{expr}}}'),
]

_OPERANDS = [(123, 456), (789, 321)]
_MARKER = 'mgd'

_SKIP_TYPES = {'hidden', 'submit', 'button', 'image', 'reset', 'file', 'password', 'checkbox', 'radio'}

class _FormParser(HTMLParser):
    """Collect forms with their fields: [{action, method, fields, testable}]."""

    def __init__(self):
        super().__init__()
        self.forms = []
        self._form = None

    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        if tag == 'form':
            self._form = {
                'action': attrs.get('action', ''),
                'method': (attrs.get('method') or 'get').lower(),
                'fields': {},
                'testable': [],
            }
        elif self._form is not None and tag in ('input', 'textarea', 'select'):
            name = attrs.get('name')
            if not name:
                return
            self._form['fields'][name] = attrs.get('value', 'test')
            if tag != 'input' or (attrs.get('type') or 'text').lower() not in _SKIP_TYPES:
                self._form['testable'].append(name)

    def handle_endtag(self, tag):
        if tag == 'form' and self._form is not None:
            if self._form['testable']:
                self.forms.append(self._form)
            self._form = None

_REMEDIATION = (
    "Never render user input as a template. Pass user data as template "
    "variables through the engine's context API, use a sandboxed/logic-less "
    "engine for untrusted content, and allowlist template names if users "
    "must select templates."
)

class SSTIDetectorPlugin(VPoCDetectorMixin, BaseScanPlugin):
    """Detects SSTI via paired arithmetic evaluation probes."""

    @property
    def plugin_id(self) -> str:
        return 'ssti_detector'

    @property
    def name(self) -> str:
        return 'SSTI Detector'

    @property
    def description(self) -> str:
        return (
            'Detects server-side template injection by injecting arithmetic '
            'expressions in common template syntaxes and verifying evaluation'
        )

    @property
    def version(self) -> str:
        return '1.0.0'

    @property
    def vulnerability_types(self) -> List[str]:
        return ['ssti']

    def scan(self, url: str, config: Optional[Dict[str, Any]] = None) -> List[VulnerabilityFinding]:
        if not HAS_REQUESTS:
            logger.warning("requests library not available - skipping SSTI scan")
            return []

        config = config or self.get_default_config()
        findings: List[VulnerabilityFinding] = []

        try:
            verify_ssl = config.get('verify_ssl', False)
            timeout = config.get('timeout', 10)

            parsed = urlparse(url)
            params = {k: v[0] for k, v in parse_qs(parsed.query).items()}
            base_url = f"{parsed.scheme}://{parsed.netloc}{parsed.path}"

            try:
                baseline = requests.get(url, timeout=timeout, verify=verify_ssl).text
            except Exception:
                baseline = ''

            for param in params:
                finding = self._test_param(
                    url, base_url, param, params, baseline, verify_ssl, timeout)
                if finding:
                    findings.append(finding)

            if config.get('test_forms', True) and baseline:
                findings.extend(self._test_forms(
                    url, baseline, verify_ssl, timeout,
                    int(config.get('max_forms', 5))))

        except Exception as exc:
            logger.error("Unexpected error during SSTI scan of %s: %s", url, exc)

        logger.info("SSTI scan of %s - %d finding(s)", url, len(findings))
        if not findings and hasattr(self, '_adaptive_learner') and self._adaptive_learner:
            self.learn_from_failure(payload='', response=None, target_url=url)
        return findings

    def _fetch(self, base_url, param, value, all_params, verify_ssl, timeout,
               method='GET'):
        test_params = dict(all_params)
        test_params[param] = value
        if method == 'POST':
            return requests.post(base_url, data=test_params,
                                 timeout=timeout, verify=verify_ssl)
        return requests.get(base_url, params=test_params,
                            timeout=timeout, verify=verify_ssl)

    def _test_forms(self, url, page_html, verify_ssl, timeout, max_forms):
        parser = _FormParser()
        try:
            parser.feed(page_html)
        except Exception:
            return []
        findings = []
        for form in parser.forms[:max_forms]:
            target = urljoin(url, form['action']) if form['action'] else url
            method = 'POST' if form['method'] == 'post' else 'GET'
            try:
                if method == 'POST':
                    baseline = requests.post(
                        target, data=form['fields'],
                        timeout=timeout, verify=verify_ssl).text
                else:
                    baseline = requests.get(
                        target, params=form['fields'],
                        timeout=timeout, verify=verify_ssl).text
            except Exception:
                baseline = ''
            for field in form['testable']:
                finding = self._test_param(
                    target, target, field, form['fields'], baseline,
                    verify_ssl, timeout, method=method)
                if finding:
                    findings.append(finding)
        return findings

    def _test_param(self, url, base_url, param, all_params, baseline,
                    verify_ssl, timeout, method='GET') -> Optional[VulnerabilityFinding]:
        seen_templates = set()
        for engine, template in _SYNTAXES:
            if template in seen_templates:
                continue
            seen_templates.add(template)
            payloads = []
            evaluated = True
            last_response = None
            for a, b in _OPERANDS:
                payload = _MARKER + template.format(expr=f'{a}*{b}') + _MARKER
                payloads.append(payload)
                expected = f'{_MARKER}{a * b}{_MARKER}'
                if expected in baseline:
                    evaluated = False
                    break
                try:
                    last_response = self._fetch(
                        base_url, param, payload, all_params, verify_ssl, timeout,
                        method=method)
                except Exception as exc:
                    logger.debug("SSTI probe failed (param=%s): %s", param, exc)
                    evaluated = False
                    break
                if expected not in last_response.text or payload in last_response.text:
                    evaluated = False
                    break
            if evaluated:
                finding = VulnerabilityFinding(
                    vulnerability_type='ssti',
                    severity='critical',
                    url=url,
                    description=(
                        f'Server-side template injection confirmed in {method} '
                        f'parameter "{param}" ({engine} syntax). Arithmetic expressions '
                        f'were evaluated by the template engine.'
                    ),
                    evidence=(
                        f'Method: {method} | Parameter: {param!r} | '
                        f'Engine syntax: {engine} | '
                        f'Payloads: {payloads!r} | '
                        f'Evaluated: {[a * b for a, b in _OPERANDS]}'
                    ),
                    remediation=_REMEDIATION,
                    parameter=param,
                    confidence=0.95,
                    cwe_id='CWE-1336',
                    verified=True,
                    successful_payloads=payloads,
                )
                self._attach_vpoc(finding, last_response, payloads[0], 0.95,
                                  reproduction_steps="1. Send request with arithmetic template payload in parameter\n2. Observe evaluated result in response")
                logger.info("Found SSTI in %s (%s)", param, engine)
                return finding
        return None

    def get_default_config(self) -> Dict[str, Any]:
        return {'verify_ssl': False, 'timeout': 10, 'test_forms': True, 'max_forms': 5}
