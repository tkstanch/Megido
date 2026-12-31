"""
Tests for SSTIDetectorPlugin. Mocked HTTP, no network or database.
Run with: python -m unittest scanner.tests.test_ssti_detector
"""

import re
import sys
import unittest
from pathlib import Path
from unittest.mock import MagicMock, patch

sys.path.insert(0, str(Path(__file__).parent.parent.parent))

from scanner.scan_plugins.detectors.ssti_detector import SSTIDetectorPlugin

URL = 'http://example.com/greet?name=world'

def _response(text):
    resp = MagicMock()
    resp.text = text
    resp.status_code = 200
    resp.headers = {}
    return resp

def _jinja_server(base_url, params=None, **kwargs):
    value = params['name']
    evaluated = re.sub(r'\{\{\s*(\d+)\*(\d+)\s*\}\}',
                       lambda m: str(int(m.group(1)) * int(m.group(2))), value)
    return _response(f'Hello {evaluated}')

def _reflecting_server(base_url, params=None, **kwargs):
    return _response(f"Hello {params['name']}")

class SSTIDetectorTests(unittest.TestCase):
    def setUp(self):
        self.plugin = SSTIDetectorPlugin()

    def test_plugin_metadata(self):
        self.assertEqual(self.plugin.plugin_id, 'ssti_detector')
        self.assertEqual(self.plugin.vulnerability_types, ['ssti'])

    def test_detects_jinja_evaluation(self):
        with patch('scanner.scan_plugins.detectors.ssti_detector.requests.get',
                   side_effect=lambda url, params=None, **kw:
                   _jinja_server(url, params or {'name': 'world'})):
            findings = self.plugin.scan(URL, {'timeout': 5})
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].vulnerability_type, 'ssti')
        self.assertEqual(findings[0].parameter, 'name')
        self.assertTrue(findings[0].verified)
        self.assertIn('56088', findings[0].evidence)

    def test_reflection_is_not_a_finding(self):
        with patch('scanner.scan_plugins.detectors.ssti_detector.requests.get',
                   side_effect=lambda url, params=None, **kw:
                   _reflecting_server(url, params or {'name': 'world'})):
            findings = self.plugin.scan(URL, {'timeout': 5})
        self.assertEqual(findings, [])

    def test_no_parameters_no_findings(self):
        with patch('scanner.scan_plugins.detectors.ssti_detector.requests.get') as mock_get:
            findings = self.plugin.scan('http://example.com/greet', {'timeout': 5})
        self.assertEqual(findings, [])
        mock_get.assert_not_called()

if __name__ == '__main__':
    unittest.main()
