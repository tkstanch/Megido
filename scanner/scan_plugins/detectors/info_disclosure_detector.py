"""
Information Disclosure Detection Plugin

Enhanced plugin for detecting information leakage and sensitive data exposure.
Now captures real request/response data for repeater app integration.
"""

import logging
import re
from typing import Dict, List, Any, Optional

try:
    import requests
    HAS_REQUESTS = True
except ImportError:
    HAS_REQUESTS = False

from scanner.scan_plugins.base_scan_plugin import BaseScanPlugin, VulnerabilityFinding, create_repeater_request
from scanner.scan_plugins.vpoc_mixin import VPoCDetectorMixin


logger = logging.getLogger(__name__)


class InfoDisclosureDetectorPlugin(VPoCDetectorMixin, BaseScanPlugin):
    """Information Disclosure detection plugin."""
    
    # Patterns for sensitive information
    PATTERNS = {
        'api_key': r'(api[_-]?key|apikey)["\s:=]+([a-zA-Z0-9_-]{20,})',
        'aws_key': r'AKIA[0-9A-Z]{16}',
        'private_key': r'-----BEGIN (RSA |)PRIVATE KEY-----',
        'password': r'(password|passwd|pwd)["\']?\s*[:=]\s*["\']([^"\'\s]{6,})["\']',
        'database': r'(mysql://|postgres://|mongodb://)[^\s]+',
        'jwt': r'eyJ[a-zA-Z0-9_-]+\.eyJ[a-zA-Z0-9_-]+\.[a-zA-Z0-9_-]+',
        'credit_card': r'\b\d{4}[\s-]?\d{4}[\s-]?\d{4}[\s-]?\d{4}\b',
        'ssn': r'\b\d{3}-\d{2}-\d{4}\b',
        'email': r'[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}',
        'ip_address': r'\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b',
        'stack_trace': r'(Traceback \(most recent call last\)|at\s+[\w\.]+\([\w\.]+:\d+\)|File "[^"]+", line \d+)',
    }
    
    @property
    def plugin_id(self) -> str:
        return 'info_disclosure_detector'
    
    @property
    def name(self) -> str:
        return 'Information Disclosure Detector'
    
    @property
    def description(self) -> str:
        return 'Detects sensitive data exposure and information leakage'
    
    @property
    def version(self) -> str:
        return '2.0.0'
    
    @property
    def vulnerability_types(self) -> List[str]:
        return ['info_disclosure']
    
    def scan(self, url: str, config: Optional[Dict[str, Any]] = None) -> List[VulnerabilityFinding]:
        """Scan for information disclosure vulnerabilities with request/response capture."""
        if not HAS_REQUESTS:
            return []
        
        config = config or self.get_default_config()
        findings = []
        
        try:
            verify_ssl = config.get('verify_ssl', False)
            timeout = config.get('timeout', 10)
            
            response = requests.get(url, timeout=timeout, verify=verify_ssl)
            content = response.text + '\n' + str(response.headers)

            # Build detection-phase HTTP traffic once for all findings from this response
            detection_http_traffic = {
                'request': {
                    'method': 'GET',
                    'url': url,
                    'headers': {'User-Agent': 'Megido Scanner', 'Accept': '*/*'},
                    'body': '',
                },
                'response': {
                    'status_code': response.status_code,
                    'headers': dict(response.headers),
                    'body': response.text[:2000],
                },
            }
            
            # Track patterns found for verification (maps pattern name to matches)
            matched_patterns = {}
            
            for pattern_name, pattern in self.PATTERNS.items():
                matches = re.findall(pattern, content, re.IGNORECASE)
                if pattern_name == 'credit_card':
                    def _luhn(m):
                        d = [int(c) for c in re.sub(r'\D', '', str(m))]
                        return len(d) == 16 and sum(
                            x if i % 2 == len(d) % 2 else (2*x - 9 if 2*x > 9 else 2*x)
                            for i, x in enumerate(d)) % 10 == 0
                    matches = [m for m in matches if _luhn(m)]
                if pattern_name == 'password':
                    matches = [m for m in matches if str(m).lower() not in
                               ('password','changeme','********','your-password')]
                if matches:
                    matched_patterns[pattern_name] = matches
            
            # Create findings with enhanced data
            for pattern_name, matches in matched_patterns.items():
                # Determine if this is verified based on pattern type
                is_verified = self._is_pattern_verified(pattern_name, matches, response)
                
                # Extract sample matches for evidence (limit to first 3)
                sample_matches = matches[:3]
                evidence_details = f'Found {len(matches)} instance(s) of {pattern_name}. '
                evidence_details += 'Samples (redacted): ' + ', '.join(str(m)[:4] + '***' for m in sample_matches)
                
                # Create repeater request for manual verification
                repeater_req = create_repeater_request(
                    url=url,
                    method='GET',
                    headers={
                        'User-Agent': 'Megido Scanner',
                        'Accept': '*/*'
                    },
                    description=f'Request that disclosed {pattern_name}'
                )
                
                finding = VulnerabilityFinding(
                    vulnerability_type='info_disclosure',
                    severity=self._get_severity(pattern_name),
                    url=url,
                    description=f'Information disclosure: {pattern_name} detected',
                    evidence=evidence_details,
                    remediation='Remove sensitive data from responses, implement proper access controls.',
                    confidence=0.8,
                    cwe_id='CWE-200',
                    verified=is_verified,
                    successful_payloads=None,  # Detection, not exploitation
                    repeater_requests=[repeater_req],
                    http_traffic=detection_http_traffic,
                )
                self._attach_vpoc(finding, response, pattern_name, 0.8, reproduction_steps="1. Send GET request to target URL\n2. Observe sensitive data in response")
                findings.append(finding)
            
            logger.info(f"Info disclosure scan found {len(findings)} issue(s)")
            
        except Exception as e:
            logger.error(f"Error during info disclosure scan: {e}")
        

        # Adaptive learning: record failure if no findings
        if not findings and hasattr(self, '_adaptive_learner') and self._adaptive_learner:
            self.learn_from_failure(payload='', response=None, target_url=url)
        return findings
    
    def _is_pattern_verified(self, pattern_name: str, matches: List, response) -> bool:
        """
        Determine if a pattern match represents a verified vulnerability.
        
        Patterns like stack_trace, private_key, aws_key, password are high-confidence
        and considered verified. Generic patterns like email, ip_address need context.
        """
        # High-confidence patterns that indicate definite vulnerability
        verified_patterns = {
            'stack_trace', 'private_key', 'aws_key', 'password', 
            'private_key', 'aws_key', 'database', 'credit_card'
        }
        
        return pattern_name in verified_patterns
    
    def _get_severity(self, pattern_name: str) -> str:
        """Get severity level based on pattern type."""
        if pattern_name in {'private_key', 'aws_key', 'database', 'credit_card'}:
            return 'critical'
        if pattern_name in {'api_key', 'password', 'ssn'}:
            return 'high'
        if pattern_name in {'stack_trace'}:
            return 'medium'
        if pattern_name in {'jwt'}:
            return 'low'
        return 'info'  # email, ip_address: normally public
    
    def get_default_config(self) -> Dict[str, Any]:
        return {'verify_ssl': False, 'timeout': 10}
