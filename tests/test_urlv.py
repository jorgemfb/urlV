import json
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from urlv.analyzer import WebsiteTrustAnalyzer
from urlv.checks import normalize_check_result
from urlv.render import export_html, export_json
from urlv.scoring import calculate_trust_score


class AnalyzerTests(unittest.TestCase):
    def test_normalizes_url_and_domain(self):
        analyzer = WebsiteTrustAnalyzer("www.example.com")

        self.assertEqual(analyzer.url, "https://www.example.com")
        self.assertEqual(analyzer.domain, "example.com")

    def test_whois_stderr_is_captured_as_warning(self):
        analyzer = WebsiteTrustAnalyzer("example.com")

        def noisy_whois(_domain):
            print("socket warning", file=sys.stderr)
            return SimpleNamespace(
                creation_date=None,
                expiration_date=None,
                registrar=None,
                country=None,
            )

        with patch("urlv.analyzer.whois.whois", noisy_whois):
            analyzer._check_domain_info()

        self.assertEqual(analyzer.results["domain"]["warning"], "socket warning")
        self.assertEqual(analyzer.results["domain"]["age_status"], "unknown")
        self.assertEqual(analyzer.max_score, 0)
        self.assertEqual(analyzer.skipped_checks[0]["check"], "domain_age")


class CheckResultTests(unittest.TestCase):
    def test_detected_blacklist_status(self):
        result = normalize_check_result("blacklists", {"urlhaus": {"listed": True}})

        self.assertEqual(result["check"], "blacklists")
        self.assertEqual(result["status"], "detected")

    def test_skipped_status(self):
        result = normalize_check_result("safe_browsing", {"skipped": True, "error": "No API key"})

        self.assertEqual(result["status"], "skipped")


class ScoringTests(unittest.TestCase):
    def test_critical_blacklist_forces_dangerous_verdict(self):
        score = calculate_trust_score(
            90,
            100,
            0,
            0,
            [],
            [{"source": "URLhaus", "severity": "critical"}],
        )

        self.assertEqual(score["rating"], "PELIGROSA")
        self.assertEqual(score["verdict"], "PELIGROSA")
        self.assertTrue(score["blacklisted"])

    def test_skipped_checks_are_reported(self):
        score = calculate_trust_score(
            50,
            100,
            0,
            0,
            [{"check": "safe_browsing", "reason": "No API key"}],
            [],
        )

        self.assertEqual(score["skipped_checks"][0]["check"], "safe_browsing")


class ExportTests(unittest.TestCase):
    def test_exports_json(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = export_json({"ok": True}, Path(tmp))

            self.assertEqual(json.loads(path.read_text(encoding="utf-8")), {"ok": True})

    def test_exports_html_without_jinja2(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = export_html({"url": "https://example.com"}, Path(tmp))
            text = path.read_text(encoding="utf-8")

            self.assertIn("<!doctype html>", text)
            self.assertIn("https://example.com", text)


if __name__ == "__main__":
    unittest.main()
