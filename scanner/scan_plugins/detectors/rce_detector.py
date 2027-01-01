"""
RCE (Remote Code Execution) Detection Plugin

This plugin detects Remote Code Execution vulnerabilities including:
- Command injection (OS command execution)
- Server-Side Template Injection (SSTI)
- Code evaluation vulnerabilities
- Expression language injection
"""

import logging
import re
import time
import uuid
from typing import Dict, List, Any, Optional
from urllib.parse import urljoin, parse_qs, urlparse, quote, urlencode

try:
    import requests
    HAS_REQUESTS = True
except ImportError:
    HAS_REQUESTS = False

try:
    from bs4 import BeautifulSoup
    HAS_BS4 = True
except ImportError:
    HAS_BS4 = False

from scanner.scan_plugins.base_scan_plugin import BaseScanPlugin, VulnerabilityFinding
from scanner.scan_plugins.vpoc_mixin import VPoCDetectorMixin


logger = logging.getLogger(__name__)


class RCEDetectorPlugin(VPoCDetectorMixin, BaseScanPlugin):
    """
    RCE vulnerability detection plugin.
    
    Detects Remote Code Execution vulnerabilities through:
    - Command injection testing (time-based and output-based)
    - Server-Side Template Injection (SSTI) detection
    - Expression language injection testing
    - Code execution pattern analysis
    """
    
    # Timing threshold for detecting time-based attacks (seconds)
    TIMING_THRESHOLD_SECONDS = 4.0  # Allow 1 second margin for 5-second sleep
    
    # Command injection payloads with time delays
    TIME_BASED_PAYLOADS = [
        "; sleep 5",
        "| sleep 5",
        "& sleep 5 &",
        "&& sleep 5",
        "; ping -c 5 127.0.0.1",
        "| ping -c 5 127.0.0.1",
        "`sleep 5`",
        "$(sleep 5)",
    ]
    
    # Command injection payloads with output
    OUTPUT_BASED_PAYLOADS = [
        "; whoami",
        "| whoami",
        "& whoami",
        "&& whoami",
        "; id",
        "| id", 
        "$(whoami)",
        "`whoami`",
        "; echo RCE_TEST_STRING",
        "| echo RCE_TEST_STRING",
        "$(echo RCE_TEST_STRING)",
    ]
    
    # Template injection payloads for various engines
    SSTI_PAYLOADS = [
        # Jinja2/Twig
        "{{7*7}}",
        "{{7*'7'}}",
        "{{config}}",
        "{{self}}",
        
        # Freemarker
        "${7*7}",
        "#{7*7}",
        
        # Velocity
        "#set($x=7*7)$x",
        
        # Thymeleaf
        "[[7*7]]",
        "[(7*7)]",
        
        # Smarty
        "{7*7}",
        "{$smarty.version}",
    ]
    
    # Expected outputs for SSTI detection
    SSTI_OUTPUTS = {
        "{{7*7}}": "49",
        "{{7*'7'}}": "7777777",
        "${7*7}": "49",
        "#{7*7}": "49",
        "{7*7}": "49",
        "[[7*7]]": "49",
        "[(7*7)]": "49",
    }
    
    # Expression language injection payloads
    EL_INJECTION_PAYLOADS = [
        "${7*7}",
        "#{7*7}",
        "${applicationScope}",
        "#{applicationScope}",
    ]
    
    @property
    def plugin_id(self) -> str:
        return 'rce_detector'
    
    @property
    def name(self) -> str:
        return 'RCE Vulnerability Detector'
    
    @property
    def description(self) -> str:
        return 'Detects Remote Code Execution (RCE) vulnerabilities including command injection, SSTI, and code evaluation'
    
    @property
    def version(self) -> str:
        return '2.0.0'
    
    @property
    def vulnerability_types(self) -> List[str]:
        return ['rce']
    
    def scan(self, url: str, config: Optional[Dict[str, Any]] = None) -> List[VulnerabilityFinding]:
        """
        Scan for RCE vulnerabilities.
        
        Args:
            url: Target URL to scan
            config: Configuration dictionary
        
        Returns:
            List of vulnerability findings
        """
        if not HAS_REQUESTS:
            logger.warning("requests library not available")
            return []
        
        config = config or self.get_default_config()
        findings = []
        
        try:
            verify_ssl = config.get('verify_ssl', False)
            timeout = config.get('timeout', 10)
            
            # Test for command injection
            if config.get('test_command_injection', True):
                cmd_findings = self._test_command_injection(url, verify_ssl, timeout)
                findings.extend(cmd_findings)
                if not cmd_findings and config.get('test_pd_payloads', True):
                    findings.extend(self._test_pd_payloads(
                        url, verify_ssl, timeout,
                        limit=config.get('pd_payload_limit', 60)))
            
            # Test for SSTI
            if config.get('test_template_injection', True):
                ssti_findings = self._test_ssti(url, verify_ssl, timeout)
                findings.extend(ssti_findings)
            
            # Test for expression language injection
            if config.get('test_el_injection', True):
                el_findings = self._test_el_injection(url, verify_ssl, timeout)
                findings.extend(el_findings)
            
            logger.info(f"RCE scan of {url} found {len(findings)} potential vulnerability(ies)")
            
        except requests.RequestException as e:
            logger.error(f"Error scanning {url} for RCE: {e}")
        except Exception as e:
            logger.error(f"Unexpected error during RCE scan of {url}: {e}")
        

        # Adaptive learning: record failure if no findings
        if not findings and hasattr(self, '_adaptive_learner') and self._adaptive_learner:
            self.learn_from_failure(payload='', response=None, target_url=url)
        return findings
    
    def _test_command_injection(self, url: str, verify_ssl: bool, timeout: int) -> List[VulnerabilityFinding]:
        """Marker-confirmed output phase, then control-confirmed timing phase."""
        findings = []
        try:
            parsed = urlparse(url)
            params = parse_qs(parsed.query)
            if not params:
                return findings
            base_url = f"{parsed.scheme}://{parsed.netloc}{parsed.path}"
            baseline = requests.get(url, timeout=timeout, verify=verify_ssl)
            baseline_text = baseline.text
            baseline_time = baseline.elapsed.total_seconds()
            id_sig = re.compile(r'uid=\d+\([^)]+\)\s+gid=\d+\(')

            def send(param, value, tmo=None):
                tp = params.copy(); tp[param] = [value]
                start = time.time()
                r = requests.get(base_url, params=tp, timeout=tmo or timeout, verify=verify_ssl)
                return r, time.time() - start

            confirmed = set()
            # Output phase: unique echo marker + strong id signature
            for param_name in params:
                marker = 'mgd' + uuid.uuid4().hex[:12]
                probes = [f'; echo {marker}', f'| echo {marker}',
                          f'&& echo {marker}', f'$(echo {marker})',
                          f'`echo {marker}`',
                          '; id', '| id', '&& id', '$(id)']
                for payload in probes:
                    try:
                        resp, _ = send(param_name, payload)
                    except Exception as e:
                        logger.debug(f"RCE output probe failed: {e}")
                        continue
                    text = resp.text
                    echo_hit = (marker in text and marker not in baseline_text
                                and f'echo {marker}' not in text)
                    id_hit = bool(id_sig.search(text)) and not id_sig.search(baseline_text)
                    if echo_hit or id_hit:
                        finding = VulnerabilityFinding(
                            vulnerability_type='rce', severity='critical', url=url,
                            description=f'Command injection confirmed in parameter "{param_name}"',
                            evidence=f'Payload: {payload!r} | Marker/signature in response, absent in baseline, payload not reflected',
                            remediation='Never execute user input as system commands. Use safe APIs, input validation, and whitelist allowed operations.',
                            parameter=param_name, confidence=0.95, cwe_id='CWE-78',
                            verified=True, successful_payloads=[payload])
                        self._attach_vpoc(finding, resp, payload, 0.95, reproduction_steps="1. Send request with command injection payload\n2. Observe marker/command output in response")
                        findings.append(finding)
                        confirmed.add(param_name)
                        logger.info(f"Found command injection in {param_name}")
                        break

            # Timing phase: delay must repeat, benign control must stay fast
            for param_name in params:
                if param_name in confirmed:
                    continue
                for payload in self.TIME_BASED_PAYLOADS:
                    try:
                        resp, elapsed = send(param_name, payload, timeout + 10)
                        if elapsed <= baseline_time + self.TIMING_THRESHOLD_SECONDS:
                            continue
                        _, control_time = send(param_name, 'mgdcontrol', timeout + 10)
                        if control_time > baseline_time + 2.0:
                            logger.debug("Timing control also slow, discarding")
                            break
                        resp2, elapsed2 = send(param_name, payload, timeout + 10)
                        if elapsed2 <= baseline_time + self.TIMING_THRESHOLD_SECONDS:
                            continue
                    except requests.Timeout:
                        logger.debug("RCE timing probe timed out, not evidence")
                        continue
                    except Exception as e:
                        logger.debug(f"RCE timing probe failed: {e}")
                        continue
                    finding = VulnerabilityFinding(
                        vulnerability_type='rce', severity='critical', url=url,
                        description=f'Time-based command injection confirmed in parameter "{param_name}"',
                        evidence=f'Payload: {payload} | Delays: {elapsed:.2f}s, {elapsed2:.2f}s | Baseline: {baseline_time:.2f}s | Control: {control_time:.2f}s',
                        remediation='Never execute user input as system commands. Use safe APIs, input validation, and whitelist allowed operations.',
                        parameter=param_name, confidence=0.9, cwe_id='CWE-78',
                        verified=True, successful_payloads=[payload])
                    self._attach_vpoc(finding, resp2, payload, 0.9, reproduction_steps="1. Send request with sleep payload\n2. Observe repeatable delay vs benign control")
                    findings.append(finding)
                    logger.info(f"Found time-based command injection in {param_name}")
                    break
        except Exception as e:
            logger.error(f"Error in command injection testing: {e}")
        return findings

    # Strong output signatures for PD payloads, keyed by what they execute.
    _PD_SIGNATURES = [
        r'uid=\d+\([^)]+\)\s+gid=\d+\(',
        r'root:[x*]:0:0:',
        r'\[fonts\]',
        r'Windows IP Configuration',
        r'Volume Serial Number is',
        r'Directory of [A-Za-z]:\\',
        r'Host Name:\s+\S+',
    ]

    def _test_pd_payloads(self, url, verify_ssl, timeout, limit=60):
        """Test nuclei-templates DAST RCE payloads (separator variants of
        id/passwd, SSI, XInclude, code-exec). Sleep/ping payloads are
        skipped: built-in timing phase covers them and each would add
        seconds per parameter. A finding needs a strong signature that
        is absent from the baseline response."""
        try:
            from scanner.plugins.pd_payloads import get_pd_payloads
        except ImportError:
            return []
        payloads = [p for p in get_pd_payloads('rce')
                    if 'sleep' not in p and 'ping' not in p][:limit]
        if not payloads:
            return []
        parsed = urlparse(url)
        params = parse_qs(parsed.query)
        if not params:
            return []
        base_url = f"{parsed.scheme}://{parsed.netloc}{parsed.path}"
        try:
            baseline = requests.get(url, timeout=timeout, verify=verify_ssl).text
        except Exception:
            baseline = ''
        patterns = [re.compile(p) for p in self._PD_SIGNATURES]
        for param_name in params:
            for payload in payloads:
                others = {k: v[0] for k, v in params.items() if k != param_name}
                qs = urlencode(others)
                qs += ('&' if qs else '') + f"{param_name}={quote(payload, safe='%+')}"
                try:
                    response = requests.get(f"{base_url}?{qs}", timeout=timeout,
                                            verify=verify_ssl)
                except Exception as e:
                    logger.debug(f"PD RCE payload failed: {e}")
                    continue
                for pat in patterns:
                    m = pat.search(response.text)
                    if m and not pat.search(baseline):
                        finding = VulnerabilityFinding(
                            vulnerability_type='rce', severity='critical', url=url,
                            description=f'Command execution via nuclei-templates payload in parameter "{param_name}"',
                            evidence=f'Payload: {payload!r} | Signature: {m.group(0)[:80]!r} (absent in baseline)',
                            remediation='Never execute user input as system commands. Use safe APIs, input validation, and whitelist allowed operations.',
                            parameter=param_name, confidence=0.95, cwe_id='CWE-78',
                            verified=True, successful_payloads=[payload])
                        self._attach_vpoc(finding, response, payload, 0.95, reproduction_steps="1. Send request with command injection payload\n2. Observe command output in response")
                        logger.info(f"Found RCE via PD payload in {param_name}")
                        return [finding]
        return []

    def _is_ssti_confirmed(self, baseline: str, resp_text: str, payload: str, expected: str) -> bool:
        # 1. Expected output must appear as standalone token, not 149/490/49xx
        if not re.search(r'(?<![0-9])' + re.escape(expected) + r'(?![0-9])', resp_text):
            return False
        # 2. Must NOT already be in baseline (proves it was caused by payload)
        if re.search(r'(?<![0-9])' + re.escape(expected) + r'(?![0-9])', baseline):
            return False
        # 3. Raw payload must NOT be echoed verbatim (if echoed, it was NOT evaluated)
        if payload in resp_text:
            return False
        return True

    def _test_ssti(self, url: str, verify_ssl: bool, timeout: int) -> List[VulnerabilityFinding]:
        """Test for SSTI with baseline + 2-payload confirmation to kill FPs."""
        findings = []
        try:
            parsed = urlparse(url)
            params = parse_qs(parsed.query)
            if not params:
                return findings
            base_url = f"{parsed.scheme}://{parsed.netloc}{parsed.path}"
            # Baseline: original request, no payload
            try:
                baseline = requests.get(base_url, params=params, timeout=timeout, verify=verify_ssl).text
            except Exception:
                baseline = ""
            for param_name in params.keys():
                # Confirmation pairs: ({{7*7}}->49) must pair with ({{7*'7'}}->7777777)
                # Same for ${7*7} / #{7*7} families - we require BOTH math + string-repeat
                pairs = [
                    ("{{7*7}}", "49", "{{7*'7'}}", "7777777"),
                    ("${7*7}", "49", "${8*8}", "64"),
                    ("#{7*7}", "49", "#{8*8}", "64"),
                    ("{7*7}", "49", "{8*8}", "64"),
                    ("[[7*7]]", "49", "[[8*8]]", "64"),
                    ("[(7*7)]", "49", "[(8*8)]", "64"),
                ]
                for payload, expected, confirm_payload, confirm_expected in pairs:
                    try:
                        tp = params.copy(); tp[param_name] = [payload]
                        r1 = requests.get(base_url, params=tp, timeout=timeout, verify=verify_ssl)
                        if not self._is_ssti_confirmed(baseline, r1.text, payload, expected):
                            continue
                        # Second request: string-repeat confirmation
                        tp2 = params.copy(); tp2[param_name] = [confirm_payload]
                        r2 = requests.get(base_url, params=tp2, timeout=timeout, verify=verify_ssl)
                        if not self._is_ssti_confirmed(baseline, r2.text, confirm_payload, confirm_expected):
                            continue
                        # BOTH confirmed -> real SSTI
                        finding = VulnerabilityFinding(
                            vulnerability_type='rce',
                            severity='critical',
                            url=url,
                            description=f'Server-Side Template Injection (SSTI) detected in parameter "{param_name}"',
                            evidence=f'Payload: {payload} -> {expected} AND {confirm_payload} -> {confirm_expected}, both absent in baseline, payload not echoed',
                            remediation='Use sandboxed template engines, disable dangerous functions, and validate all user input before template processing.',
                            parameter=param_name,
                            confidence=0.95, verified=True,
                            cwe_id='CWE-94'
                        )
                        self._attach_vpoc(finding, r1, payload, 0.95, reproduction_steps="1. Send request with template injection payload\n2. Observe template expression evaluated in response")
                        findings.append(finding)
                        logger.info(f"Found SSTI in {param_name}")
                        break
                    except Exception as e:
                        logger.debug(f"Error testing SSTI: {e}")
        except Exception as e:
            logger.error(f"Error in SSTI testing: {e}")
        return findings

    def _test_ssti_OLD_UNUSED(self, url: str, verify_ssl: bool, timeout: int) -> List[VulnerabilityFinding]:
        """OLD - kept for diff, do not call."""
        findings = []
        try:
            parsed = urlparse(url)
            params = parse_qs(parsed.query)
            if not params:
                return findings
            for param_name in params.keys():
                for payload, expected_output in self.SSTI_OUTPUTS.items():
                    test_params = params.copy()
                    test_params[param_name] = [payload]
                    try:
                        test_response = requests.get(
                            f"{parsed.scheme}://{parsed.netloc}{parsed.path}",
                            params=test_params,
                            timeout=timeout,
                            verify=verify_ssl
                        )
                        if expected_output in test_response.text:
                            finding = VulnerabilityFinding(
                                vulnerability_type='rce',
                                severity='critical',
                                url=url,
                                description=f'Server-Side Template Injection (SSTI) detected in parameter "{param_name}"',
                                evidence=f'Payload: {payload}, Expected: {expected_output}, Found in response',
                                remediation='Use sandboxed template engines, disable dangerous functions, and validate all user input before template processing.',
                                parameter=param_name,
                                confidence=0.95,
                                cwe_id='CWE-94'  # Code Injection
                            )
                            self._attach_vpoc(finding, test_response, payload, 0.95, reproduction_steps="1. Send request with template injection payload\n2. Observe template expression evaluated in response")
                            findings.append(finding)
                            logger.info(f"Found SSTI in {param_name}")
                            break
                    except Exception as e:
                        logger.debug(f"Error testing SSTI: {e}")
        
        except Exception as e:
            logger.error(f"Error in SSTI testing: {e}")
        
        return findings
    
    def _test_el_injection(self, url: str, verify_ssl: bool, timeout: int) -> List[VulnerabilityFinding]:
        """EL injection: two arithmetic probes, baseline-subtracted,
        payload not echoed. (Old check matched '\\b49\\b' or the word
        applicationScope, which the payload itself contains.)"""
        findings = []
        try:
            parsed = urlparse(url)
            params = parse_qs(parsed.query)
            if not params:
                return findings
            base_url = f"{parsed.scheme}://{parsed.netloc}{parsed.path}"
            try:
                baseline = requests.get(base_url, params=params,
                                        timeout=timeout, verify=verify_ssl).text
            except Exception:
                baseline = ''
            pairs = [("${7*7}", "49", "${8*8}", "64"),
                     ("#{7*7}", "49", "#{8*8}", "64")]
            for param_name in params:
                for payload, expected, cpayload, cexpected in pairs:
                    try:
                        tp = params.copy(); tp[param_name] = [payload]
                        r1 = requests.get(base_url, params=tp, timeout=timeout,
                                          verify=verify_ssl)
                        if not self._is_ssti_confirmed(baseline, r1.text, payload, expected):
                            continue
                        tp2 = params.copy(); tp2[param_name] = [cpayload]
                        r2 = requests.get(base_url, params=tp2, timeout=timeout,
                                          verify=verify_ssl)
                        if not self._is_ssti_confirmed(baseline, r2.text, cpayload, cexpected):
                            continue
                    except Exception as e:
                        logger.debug(f"Error testing EL injection: {e}")
                        continue
                    finding = VulnerabilityFinding(
                        vulnerability_type='rce', severity='high', url=url,
                        description=f'Expression Language injection confirmed in parameter "{param_name}"',
                        evidence=f'{payload} -> {expected} AND {cpayload} -> {cexpected}, absent in baseline, payload not echoed',
                        remediation='Sanitize all user input before EL evaluation, use safe EL resolvers, and avoid evaluating user-controlled expressions.',
                        parameter=param_name, confidence=0.9, verified=True,
                        cwe_id='CWE-94', successful_payloads=[payload, cpayload])
                    self._attach_vpoc(finding, r1, payload, 0.9, reproduction_steps="1. Send EL arithmetic payloads\n2. Observe both expressions evaluated")
                    findings.append(finding)
                    break
        except Exception as e:
            logger.error(f"Error in EL injection testing: {e}")
        return findings

    def get_default_config(self) -> Dict[str, Any]:
        """Return default configuration for RCE scanning."""
        return {
            'verify_ssl': False,
            'timeout': 10,
            'test_command_injection': True,
            'test_template_injection': True,
            'test_el_injection': True,
        }
