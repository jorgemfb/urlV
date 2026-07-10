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

    def test_content_without_suspicious_patterns_gets_positive_base(self):
        analyzer = WebsiteTrustAnalyzer("example.com")
        analyzer._fetch_url = lambda: SimpleNamespace(text="<html><body>Hello</body></html>")

        analyzer._check_content_analysis()

        self.assertGreaterEqual(analyzer.trust_score, 7)

    def test_content_with_phishing_terms_is_penalized(self):
        analyzer = WebsiteTrustAnalyzer("example.com")
        analyzer._fetch_url = lambda: SimpleNamespace(
            text="<html><body>urgent act now free money<input type='password'></body></html>"
        )

        analyzer._check_content_analysis()

        component = analyzer.score_components[-1]
        self.assertEqual(component.name, "content")
        self.assertEqual(component.status, "danger")
        self.assertLess(component.score, 5)

    def test_dkim_absence_does_not_reduce_dynamic_email_max(self):
        analyzer = WebsiteTrustAnalyzer("example.com")

        def fake_resolve(record_type, name=None):
            if record_type == "TXT" and name is None:
                return ['"v=spf1 include:_spf.example.com ~all"']
            if name == "_dmarc.example.com":
                return ['"v=DMARC1; p=none"']
            raise RuntimeError("missing")

        analyzer._resolve = fake_resolve
        analyzer._check_technical_indicators()

        component = analyzer.score_components[-1]
        self.assertEqual(component.name, "technical")
        self.assertEqual(component.score, 5)
        self.assertEqual(component.max, 8)

    def test_cookies_are_only_scored_when_present(self):
        analyzer = WebsiteTrustAnalyzer("example.com")
        analyzer._fetch_url = lambda: SimpleNamespace(headers={"Content-Security-Policy": "default-src 'self'"})

        analyzer._check_http_headers()

        component = analyzer.score_components[-1]
        self.assertEqual(component.name, "headers")
        self.assertEqual(component.max, 15)
        self.assertFalse(analyzer.results["headers"]["cookies_present"])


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

    def test_score_v2_keeps_legacy_fields_and_adds_breakdown(self):
        score = calculate_trust_score(
            8,
            10,
            0,
            0,
            [],
            [],
            [{"name": "content", "score": 8, "max": 10, "status": "ok", "reason": "ok"}],
        )

        self.assertEqual(score["score_version"], 2)
        self.assertEqual(score["score"], 8)
        self.assertEqual(score["max"], 10)
        self.assertEqual(score["score_breakdown"][0]["name"], "content")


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
