"""Regression tests: FP fixes verified against local vuln/safe fixtures."""
import html, re, sys, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).parent.parent.parent))
from scanner.scan_plugins.detectors.xss_scanner import XSSScannerPlugin
from scanner.scan_plugins.detectors.sensitive_data_scanner import SensitiveDataScannerPlugin

class TestXSSReflection(unittest.TestCase):
    def setUp(self): self.p = XSSScannerPlugin()
    def test_escaped_reflection_not_flagged(self):
        payload = '<script>alert("xssMARKER")</script>'
        body = f'<html><body>Results for {html.escape(payload)}</body></html>'
        reflected, ctx, conf = self.p._check_reflection(payload, 'xssMARKER', body)
        self.assertFalse(reflected)
    def test_raw_reflection_flagged_html_body(self):
        payload = '<script>alert("xssMARKER")</script>'
        body = f'<html><body>Results for {payload}</body></html>'
        reflected, ctx, conf = self.p._check_reflection(payload, 'xssMARKER', body)
        self.assertTrue(reflected); self.assertEqual(ctx, 'HTML body')
    def test_script_context_detected(self):
        body = '<script>var x="xssMARKER";</script>'
        self.assertEqual(XSSScannerPlugin._detect_context('xssMARKER', body), 'JavaScript')

class TestEnvSecret(unittest.TestCase):
    def test_unquoted_env_assignment_matches(self):
        pat = SensitiveDataScannerPlugin.PATTERNS['env_secret']['pattern']
        body = 'DB_PASSWORD=hunter2secret\nAPI_KEY=sk-live-1234567890abcdef\nDEBUG=true\n'
        self.assertEqual(len(re.findall(pat, body, re.M)), 2)

if __name__ == '__main__':
    unittest.main()
