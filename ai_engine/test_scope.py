import json, tempfile, pathlib
from django.test import SimpleTestCase
from .scope_router import get_scope_for_target as g
from .roe_engine import roe

class ScopeRouterTests(SimpleTestCase):
    def test_htb_cidr(self):
        self.assertEqual(g("10.129.5.5")[0]["program"], "HackTheBox")
        self.assertEqual(g("10.10.5.5")[0]["program"], "HackTheBox")
    def test_no_broad_10(self):
        self.assertIsNone(g("10.55.1.1")[0])
    def test_localhost_port_respected(self):
        self.assertEqual(g("http://localhost:3000")[0]["program"], "Juice Shop")
        self.assertIsNone(g("http://localhost:9999")[0])
    def test_unknown_public(self):
        self.assertIsNone(g("https://example.com")[0])

class RoePredicateTests(SimpleTestCase):
    def test_htb_lab_exact_host(self):
        self.assertTrue(roe.is_htb_lab("10.129.1.2"))
        self.assertTrue(roe.is_htb_lab("https://box.htb"))
        self.assertFalse(roe.is_htb_lab("https://htb.evil.com"))
        self.assertFalse(roe.is_htb_lab("https://evilhtb.com"))
    def test_roe_verified_no_substring(self):
        with tempfile.TemporaryDirectory() as d:
            f = pathlib.Path(d)/"roe.json"
            f.write_text(json.dumps({"targets": ["example.com"]}))
            old, roe.roe_file = roe.roe_file, f
            try:
                self.assertTrue(roe.is_roe_verified("https://example.com"))
                self.assertTrue(roe.is_roe_verified("https://sub.example.com"))
                self.assertFalse(roe.is_roe_verified("https://notexample.com"))
                self.assertFalse(roe.is_roe_verified("https://example.com.evil.com"))
            finally:
                roe.roe_file = old
