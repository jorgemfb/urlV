import json
import main as main_wrapper
import sqlite3
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from urlv import cli
from urlv.analyzer import WebsiteTrustAnalyzer
from urlv.analyzer import _escape_urlscan_query_value
from urlv.analyzer import _registrable_domain
from urlv.analyzer import _parse_hosts_domains
from urlv.checks import normalize_check_result
from urlv.ip_analyzer import IPTrustAnalyzer
from urlv.ip_analyzer import _summarize_local_audit
from urlv.render import export_html, export_json
from urlv.scoring import calculate_trust_score
from urlv.storage import save_ip_scan_conclusions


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

    def test_registrable_domain_handles_public_suffixes(self):
        self.assertEqual(_registrable_domain("login.example.co.uk"), "example.co.uk")
        self.assertEqual(_registrable_domain("www.example.com"), "example.com")

    def test_redirection_same_public_suffix_is_not_cross_domain(self):
        analyzer = WebsiteTrustAnalyzer("https://login.example.co.uk")
        analyzer._fetch_url = lambda: SimpleNamespace(
            history=[
                SimpleNamespace(url="https://login.example.co.uk", headers={"Location": "/step"}, status_code=302),
                SimpleNamespace(url="https://login.example.co.uk/step", headers={"Location": "https://app.example.co.uk"}, status_code=302),
            ],
            url="https://app.example.co.uk",
        )

        analyzer._check_redirections()

        component = analyzer.score_components[-1]
        self.assertEqual(component.score, 8)
        self.assertEqual(component.status, "ok")

    def test_redirection_cross_registrable_domain_is_warning(self):
        analyzer = WebsiteTrustAnalyzer("https://example.co.uk")
        analyzer._fetch_url = lambda: SimpleNamespace(
            history=[
                SimpleNamespace(url="https://example.co.uk", headers={"Location": "/step"}, status_code=302),
                SimpleNamespace(url="https://example.co.uk/step", headers={"Location": "https://example.com"}, status_code=302),
            ],
            url="https://example.com",
        )

        analyzer._check_redirections()

        component = analyzer.score_components[-1]
        self.assertEqual(component.score, 6)
        self.assertEqual(component.status, "warning")

    def test_redirection_https_to_http_is_danger(self):
        analyzer = WebsiteTrustAnalyzer("https://example.com")
        analyzer._fetch_url = lambda: SimpleNamespace(
            history=[SimpleNamespace(url="https://example.com", headers={"Location": "http://example.com"}, status_code=302)],
            url="http://example.com",
        )

        analyzer._check_redirections()

        component = analyzer.score_components[-1]
        self.assertEqual(component.score, 0)
        self.assertEqual(component.status, "danger")

    def test_offline_skips_remote_checks(self):
        analyzer = WebsiteTrustAnalyzer("example.com", offline=True)

        analyzer._check_phishing_api()
        result = analyzer._check_urlhaus()
        analyzer._check_shodan()

        self.assertTrue(analyzer.results["safe_browsing"]["skipped"])
        self.assertTrue(result["skipped"])
        self.assertTrue(analyzer.results["shodan"]["skipped"])
        self.assertEqual(analyzer.skipped_checks, [])

    def test_analyze_checks_virustotal_for_high_scores(self):
        analyzer = WebsiteTrustAnalyzer("example.com")
        called = {"virustotal": False}

        def good_check():
            analyzer._add_score(100, 100, name="fixture", status="ok", reason="ok")

        analyzer._check_ssl_certificate = good_check
        analyzer._check_domain_info = lambda: None
        analyzer._check_phishing_api = lambda: None
        analyzer._check_redirections = lambda: None
        analyzer._check_http_headers = lambda: None
        analyzer._check_content_analysis = lambda: None
        analyzer._check_reputation_indicators = lambda: None
        analyzer._check_technical_indicators = lambda: None
        analyzer._check_blacklists = lambda: None
        analyzer._check_shodan = lambda: None
        analyzer._check_censys = lambda: None
        analyzer._check_netlas = lambda: None
        analyzer._check_project_sonar = lambda: None

        def fake_virustotal():
            called["virustotal"] = True
            analyzer._set_result("virustotal", {"listed": False})

        analyzer._check_virustotal = fake_virustotal

        analyzer.analyze()

        self.assertTrue(called["virustotal"])
        self.assertEqual(analyzer.results["virustotal"]["listed"], False)

    def test_urlhaus_without_key_is_skipped(self):
        analyzer = WebsiteTrustAnalyzer("example.com")

        with patch.dict("urlv.analyzer.os.environ", {}, clear=True):
            result = analyzer._check_urlhaus()

        self.assertTrue(result["skipped"])
        self.assertEqual(result["error"], "No API key")
        self.assertEqual(analyzer.skipped_checks, [])

    def test_phishtank_disabled_is_not_reported_as_visible_omission(self):
        analyzer = WebsiteTrustAnalyzer("example.com")

        with patch.dict("urlv.analyzer.os.environ", {}, clear=True):
            result = analyzer._check_phishtank()

        self.assertTrue(result["skipped"])
        self.assertFalse(result["report_skipped"])
        self.assertEqual(analyzer.skipped_checks, [])

    def test_phishtank_enabled_failure_is_reported_as_visible_omission(self):
        analyzer = WebsiteTrustAnalyzer("example.com")

        def bad_post(*args, **kwargs):
            raise RuntimeError("service unavailable")

        with (
            patch.dict("urlv.analyzer.os.environ", {"PHISHTANK_ENABLED": "1"}, clear=True),
            patch("urlv.analyzer.requests.post", bad_post),
        ):
            result = analyzer._check_phishtank()

        self.assertTrue(result["skipped"])
        self.assertTrue(result["report_skipped"])
        self.assertEqual(analyzer.skipped_checks[0]["check"], "phishtank")

    def test_urlhaus_uses_auth_key_and_records_detection(self):
        analyzer = WebsiteTrustAnalyzer("example.com")
        seen = {}

        def fake_post(url, headers=None, data=None, timeout=None):
            seen["headers"] = headers
            seen["data"] = data
            return SimpleNamespace(
                json=lambda: {
                    "query_status": "ok",
                    "urlhaus_reference": "https://urlhaus.abuse.ch/url/123/",
                    "url_status": "online",
                    "threat": "malware_download",
                    "host": "example.com",
                    "tags": ["test"],
                    "blacklists": {"spamhaus_dbl": "abused_legit_malware", "surbl": "listed"},
                    "payloads": [{"response_sha256": "abc"}],
                }
            )

        with (
            patch.dict("urlv.analyzer.os.environ", {"URLHAUS_AUTH_KEY": "secret"}, clear=True),
            patch("urlv.analyzer.requests.post", fake_post),
        ):
            result = analyzer._check_urlhaus()

        self.assertEqual(seen["headers"], {"Auth-Key": "secret"})
        self.assertEqual(seen["data"], {"url": "https://example.com"})
        self.assertTrue(result["listed"])
        self.assertEqual(result["urlhaus_reference"], "https://urlhaus.abuse.ch/url/123/")
        self.assertEqual(result["payloads_count"], 1)
        self.assertEqual(result["blacklists"]["spamhaus_dbl"], "abused_legit_malware")
        self.assertEqual(analyzer.blacklist_hits[0]["source"], "URLhaus")

    def test_parse_hosts_domains_ignores_comments_and_localhost(self):
        hosts = """
        # comment
        127.0.0.1 localhost
        0.0.0.0 ads.example.com # inline comment
        0.0.0.0 tracker.example.net extra.example.org
        """

        self.assertEqual(
            _parse_hosts_domains(hosts),
            {"ads.example.com", "tracker.example.net", "extra.example.org"},
        )

    def test_stevenblack_hosts_detects_cached_domain_as_warning(self):
        analyzer = WebsiteTrustAnalyzer("ads.example.com")
        hosts = "0.0.0.0 ads.example.com\n"
        analyzer._read_text_cache = lambda name, _ttl: hosts

        result = analyzer._check_stevenblack_hosts()

        self.assertTrue(result["listed"])
        self.assertEqual(result["matched"], ["ads.example.com"])
        self.assertEqual(analyzer.blacklist_hits[0]["source"], "StevenBlack")
        self.assertEqual(analyzer.blacklist_hits[0]["severity"], "warning")

    def test_stevenblack_hosts_without_match_is_clean(self):
        analyzer = WebsiteTrustAnalyzer("example.com")
        analyzer._read_text_cache = lambda name, _ttl: "0.0.0.0 ads.example.com\n"

        result = analyzer._check_stevenblack_hosts()

        self.assertFalse(result["listed"])
        self.assertEqual(result["matched"], [])

    def test_spamhaus_dbl_disabled_is_skipped(self):
        analyzer = WebsiteTrustAnalyzer("example.com")

        with patch.dict("urlv.analyzer.os.environ", {}, clear=True):
            result = analyzer._check_spamhaus_dbl()

        self.assertTrue(result["skipped"])
        self.assertEqual(result["error"], "No habilitado")

    def test_spamhaus_dbl_detects_listing_as_warning(self):
        analyzer = WebsiteTrustAnalyzer("example.com")

        def fake_resolve(record_type, name=None):
            if record_type == "A" and name == "example.com.dbl.spamhaus.org":
                return ["127.0.1.2"]
            if record_type == "TXT":
                return ['"listed"']
            raise RuntimeError(name)

        analyzer._resolve = fake_resolve
        with patch.dict("urlv.analyzer.os.environ", {"SPAMHAUS_DBL_ENABLED": "1"}, clear=True):
            result = analyzer._check_spamhaus_dbl()

        self.assertTrue(result["listed"])
        self.assertEqual(result["query"], "example.com.dbl.spamhaus.org")
        self.assertEqual(analyzer.blacklist_hits[0]["source"], "Spamhaus DBL")
        self.assertEqual(analyzer.blacklist_hits[0]["severity"], "warning")

    def test_urlscan_without_key_is_skipped(self):
        analyzer = WebsiteTrustAnalyzer("example.com")

        with patch.dict("urlv.analyzer.os.environ", {}, clear=True):
            result = analyzer._check_urlscan_search()

        self.assertTrue(result["skipped"])
        self.assertEqual(result["error"], "No API key")

    def test_urlscan_query_value_is_escaped(self):
        self.assertEqual(_escape_urlscan_query_value("a+b.example.com"), "a\\+b.example.com")

    def test_urlscan_uses_api_key_and_records_malicious_result(self):
        analyzer = WebsiteTrustAnalyzer("example.com")
        seen = {}

        def fake_get(url, headers=None, params=None, timeout=None):
            seen["headers"] = headers
            seen["params"] = params
            return SimpleNamespace(
                raise_for_status=lambda: None,
                json=lambda: {
                    "total": 1,
                    "results": [
                        {
                            "_id": "scan-id",
                            "task": {
                                "url": "https://example.com",
                                "time": "2026-07-23T10:00:00.000Z",
                                "reportURL": "https://urlscan.io/result/scan-id/",
                            },
                            "page": {"domain": "example.com", "ip": "203.0.113.10"},
                            "verdicts": {
                                "urlscan": {"malicious": True},
                                "engines": {"malicious": False},
                                "community": {"malicious": False},
                            },
                            "score": 100,
                        }
                    ],
                },
            )

        with (
            patch.dict("urlv.analyzer.os.environ", {"URLSCAN_API_KEY": "secret"}, clear=True),
            patch("urlv.analyzer.requests.get", fake_get),
        ):
            result = analyzer._check_urlscan_search()

        self.assertEqual(seen["headers"], {"API-Key": "secret"})
        self.assertEqual(seen["params"]["size"], 10)
        self.assertIn("domain:example.com", seen["params"]["q"])
        self.assertTrue(result["listed"])
        self.assertEqual(result["malicious_count"], 1)
        self.assertEqual(result["first_result"]["id"], "scan-id")
        self.assertEqual(analyzer.blacklist_hits[0]["source"], "urlscan.io")
        self.assertEqual(analyzer.blacklist_hits[0]["severity"], "critical")

    def test_blacklists_include_stevenblack_and_spamhaus(self):
        analyzer = WebsiteTrustAnalyzer("example.com")
        analyzer._check_urlhaus = lambda: {"listed": False}
        analyzer._check_openphish = lambda: {"listed": False}
        analyzer._check_phishtank = lambda: {"listed": False}
        analyzer._check_stevenblack_hosts = lambda: {"listed": False}
        analyzer._check_spamhaus_dbl = lambda: {"listed": False}
        analyzer._check_urlscan_search = lambda: {"listed": False}

        analyzer._check_blacklists()

        self.assertIn("stevenblack_hosts", analyzer.results["blacklists"])
        self.assertIn("spamhaus_dbl", analyzer.results["blacklists"])
        self.assertIn("urlscan", analyzer.results["blacklists"])

    def test_warning_blacklist_hit_does_not_mark_component_danger(self):
        analyzer = WebsiteTrustAnalyzer("example.com")
        analyzer._check_urlhaus = lambda: {"listed": False}
        analyzer._check_openphish = lambda: {"listed": False}
        analyzer._check_phishtank = lambda: {"listed": False}

        def stevenblack_hit():
            analyzer._add_blacklist_hit("StevenBlack", "hosts", "listed", severity="warning")
            return {"listed": True}

        analyzer._check_stevenblack_hosts = stevenblack_hit
        analyzer._check_spamhaus_dbl = lambda: {"listed": False}
        analyzer._check_urlscan_search = lambda: {"listed": False}
        analyzer._check_blacklists()

        self.assertEqual(analyzer.score_components[-1].status, "warning")

    def test_censys_without_token_is_skipped(self):
        analyzer = WebsiteTrustAnalyzer("example.com")

        with patch.dict("urlv.analyzer.os.environ", {}, clear=True):
            analyzer._check_censys()

        self.assertTrue(analyzer.results["censys"]["skipped"])
        self.assertEqual(analyzer.results["censys"]["error"], "No API key")

    def test_censys_uses_bearer_token_and_records_host(self):
        analyzer = WebsiteTrustAnalyzer("example.com")
        analyzer._primary_ip = lambda: "203.0.113.10"
        seen = {}

        def fake_get(url, headers=None, timeout=None):
            seen["url"] = url
            seen["headers"] = headers
            return SimpleNamespace(
                status_code=200,
                raise_for_status=lambda: None,
                json=lambda: {
                    "result": {
                        "resource": {
                            "ip": "203.0.113.10",
                            "service_count": 1,
                            "services": [
                                {
                                    "port": 443,
                                    "protocol": "HTTP",
                                    "transport_protocol": "tcp",
                                    "scan_time": "2026-07-23T10:00:00Z",
                                    "vulnerabilities": ["CVE-TEST"],
                                }
                            ],
                            "location": {"country": "Spain"},
                            "autonomous_system": {"asn": 64500},
                        }
                    }
                },
            )

        with (
            patch.dict(
                "urlv.analyzer.os.environ",
                {"CENSYS_API_TOKEN": "token", "CENSYS_ORGANIZATION_ID": "org-id"},
                clear=True,
            ),
            patch("urlv.analyzer.requests.get", fake_get),
        ):
            analyzer._check_censys()

        self.assertEqual(seen["url"], "https://api.platform.censys.io/v3/global/asset/host/203.0.113.10")
        self.assertEqual(seen["headers"]["Authorization"], "Bearer token")
        self.assertEqual(seen["headers"]["X-Organization-ID"], "org-id")
        self.assertEqual(analyzer.results["censys"]["service_count"], 1)
        self.assertEqual(analyzer.results["censys"]["services"][0]["port"], 443)
        self.assertEqual(analyzer.results["censys"]["vulns"], ["CVE-TEST"])
        self.assertEqual(analyzer.blacklist_hits[0]["source"], "Censys")
        self.assertEqual(analyzer.score_components[-1].status, "warning")

    def test_netlas_without_key_is_skipped(self):
        analyzer = WebsiteTrustAnalyzer("example.com")

        with patch.dict("urlv.analyzer.os.environ", {}, clear=True):
            analyzer._check_netlas()

        self.assertTrue(analyzer.results["netlas"]["skipped"])
        self.assertEqual(analyzer.results["netlas"]["error"], "No API key")

    def test_netlas_uses_bearer_token_and_records_host(self):
        analyzer = WebsiteTrustAnalyzer("example.com")
        seen = {}

        def fake_get(url, headers=None, params=None, timeout=None):
            seen["url"] = url
            seen["headers"] = headers
            seen["params"] = params
            return SimpleNamespace(
                status_code=200,
                raise_for_status=lambda: None,
                json=lambda: {
                    "ip": "203.0.113.10",
                    "organization": "Example Org",
                    "domains_count": 2,
                    "ports": [
                        {"port": 443, "protocol": "http", "prot4": "tcp", "prot7": "https"},
                    ],
                    "software": [{"name": "nginx"}],
                    "ioc": [{"type": "malware"}],
                    "privacy": {"vpn": False},
                    "geo": {"country": "ES"},
                },
            )

        with (
            patch.dict("urlv.analyzer.os.environ", {"NETLAS_API_KEY": "netlas-token"}, clear=True),
            patch("urlv.analyzer.requests.get", fake_get),
        ):
            analyzer._check_netlas()

        self.assertEqual(seen["url"], "https://app.netlas.io/api/host/example.com/")
        self.assertEqual(seen["headers"], {"Authorization": "Bearer netlas-token"})
        self.assertIn("ports", seen["params"]["fields"])
        self.assertEqual(analyzer.results["netlas"]["ip"], "203.0.113.10")
        self.assertEqual(analyzer.results["netlas"]["ports_count"], 1)
        self.assertEqual(analyzer.results["netlas"]["ports"][0]["port"], 443)
        self.assertEqual(analyzer.results["netlas"]["software_count"], 1)
        self.assertEqual(analyzer.results["netlas"]["ioc_count"], 1)
        self.assertEqual(analyzer.blacklist_hits[0]["source"], "Netlas")
        self.assertEqual(analyzer.blacklist_hits[0]["severity"], "warning")
        self.assertEqual(analyzer.score_components[-1].status, "warning")

    def test_text_cache_rejects_unknown_name(self):
        analyzer = WebsiteTrustAnalyzer("example.com")

        with self.assertRaises(ValueError):
            analyzer._cache_path("../escape")


class ProjectSonarTests(unittest.TestCase):
    def test_project_sonar_sqlite_lookup(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            with sqlite3.connect(root / "sonar_data.sqlite") as conn:
                conn.execute("CREATE TABLE sonar_data(lookup_key TEXT, data TEXT)")
                conn.execute(
                    "INSERT INTO sonar_data(lookup_key, data) VALUES(?, ?)",
                    ("1.2.3.4", json.dumps({"ip": "1.2.3.4", "service": "https"})),
                )
            analyzer = WebsiteTrustAnalyzer("example.com")
            analyzer._primary_ip = lambda: "1.2.3.4"
            with patch("urlv.analyzer.PROJECT_ROOT", root):
                analyzer._check_project_sonar()

        self.assertEqual(analyzer.results["project_sonar"]["service"], "https")
        self.assertEqual(analyzer.score_components[-1].status, "ok")

    def test_project_sonar_jsonl_lookup(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "sonar_data.jsonl").write_text(
                json.dumps({"domain": "example.com", "port": 443}) + "\n",
                encoding="utf-8",
            )
            analyzer = WebsiteTrustAnalyzer("example.com")
            analyzer._primary_ip = lambda: None
            with patch("urlv.analyzer.PROJECT_ROOT", root):
                entry = analyzer._lookup_project_sonar_entry(None)

        self.assertEqual(entry["port"], 443)

    def test_project_sonar_json_lookup(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "sonar_data.json").write_text(
                json.dumps({"example.com": {"host": "example.com"}}),
                encoding="utf-8",
            )
            analyzer = WebsiteTrustAnalyzer("example.com")
            with patch("urlv.analyzer.PROJECT_ROOT", root):
                entry = analyzer._lookup_project_sonar_entry("1.2.3.4")

        self.assertEqual(entry["host"], "example.com")

    def test_project_sonar_missing_dataset_is_skipped(self):
        with tempfile.TemporaryDirectory() as tmp:
            analyzer = WebsiteTrustAnalyzer("example.com")
            analyzer._primary_ip = lambda: None
            with patch("urlv.analyzer.PROJECT_ROOT", Path(tmp)):
                analyzer._check_project_sonar()

        self.assertTrue(analyzer.results["project_sonar"]["skipped"])

    def test_project_sonar_large_json_is_skipped(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            with (root / "sonar_data.json").open("wb") as f:
                f.truncate(21 * 1024 * 1024)
            analyzer = WebsiteTrustAnalyzer("example.com")
            analyzer._primary_ip = lambda: None
            with patch("urlv.analyzer.PROJECT_ROOT", root):
                analyzer._check_project_sonar()

        self.assertTrue(analyzer.results["project_sonar"]["skipped"])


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

    def test_optional_negative_score_does_not_reduce_combined_base(self):
        score = calculate_trust_score(80, 100, -50, 20, [], [], [])

        self.assertEqual(score["optional_score"], 0)
        self.assertEqual(score["combined_score"], 80)
        self.assertEqual(score["combined_max"], 100)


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


class IPAnalyzerTests(unittest.TestCase):
    def test_rejects_invalid_ip(self):
        with self.assertRaises(ValueError):
            IPTrustAnalyzer("not-an-ip")

    def test_defaults_to_project_scan_directory(self):
        analyzer = IPTrustAnalyzer("8.8.8.8", offline=True)

        self.assertEqual(analyzer.logs_dir, Path(__file__).resolve().parent.parent / "scan")

    def test_classifies_search_bot_from_reverse_dns(self):
        analyzer = IPTrustAnalyzer("8.8.8.8", offline=True)
        analyzer.results["reverse_dns"] = {"hostname": "crawl-1.googlebot.com", "aliases": []}
        analyzer.results["geolocation"] = {"org": "Google LLC"}
        analyzer.results["shodan"] = {"ports": []}
        analyzer.results["censys"] = {"services": []}
        analyzer.results["netlas"] = {"ports": []}

        analyzer._classify_activity()

        self.assertEqual(analyzer.results["activity"]["actor_type"], "bot")
        self.assertEqual(analyzer.results["activity"]["activity_type"], "indexing_bot")

    def test_classifies_scanner_from_abuse_categories(self):
        analyzer = IPTrustAnalyzer("8.8.8.8", offline=True)
        analyzer.results["reverse_dns"] = {"hostname": None, "aliases": []}
        analyzer.results["geolocation"] = {}
        analyzer.results["abuseipdb"] = {"categories": ["port-scan"]}
        analyzer.results["shodan"] = {"ports": [22, 80], "vulns": []}
        analyzer.results["censys"] = {"services": []}
        analyzer.results["netlas"] = {"ports": []}

        analyzer._classify_activity()

        self.assertEqual(analyzer.results["activity"]["actor_type"], "bot_or_compromised_host")
        self.assertEqual(analyzer.results["activity"]["activity_type"], "scanner_or_attacker")

    def test_logs_analysis_drives_conclusions(self):
        with tempfile.TemporaryDirectory() as tmp:
            logs_dir = Path(tmp)
            log_file = logs_dir / "access.log"
            log_file.write_text(
                '203.0.113.10 - - [02/Aug/2026:08:30:00 +0200] "GET /wp-login.php HTTP/1.1" 404 12 "-" "sqlmap/1.8"\n',
                encoding="utf-8",
            )
            analyzer = IPTrustAnalyzer("203.0.113.10", offline=True, logs_dir=logs_dir)
            analyzer.analyze()

            self.assertEqual(analyzer.results["logs"]["matched_lines"], 1)
            self.assertIn("attack_path", analyzer.results["logs"]["signals"])
            self.assertEqual(analyzer.results["activity"]["activity_type"], "scanner_or_attacker")
            self.assertTrue(any(item["level"] == "danger" for item in analyzer.results["conclusions"]))
            self.assertIn("Accion sugerida", analyzer.results["scan_report"]["operational_summary"])
            self.assertIn("203.0.113.10", analyzer.results["scan_report"]["informational_summary"])
            self.assertFalse(log_file.exists())
            self.assertEqual(analyzer.results["logs"]["archive"]["files_archived"], 1)
            archived = list((logs_dir / "archive").rglob("access.log"))
            self.assertEqual(len(archived), 1)

    def test_skynet_dossier_produces_clear_betty_activity_conclusion(self):
        with tempfile.TemporaryDirectory() as tmp:
            scan_dir = Path(tmp)
            dossier = {
                "incidents": [
                    {
                        "attacker": {"ip": "203.0.113.10", "reputation": "unknown"},
                        "incident_id": "inc-1",
                        "score": 90,
                        "severity": "high",
                        "decision": {"action": "manual_review_required"},
                        "service": {
                            "container": "reverse-proxy",
                            "domain": "immich.cnyps.es",
                            "name": "immich.cnyps.es",
                        },
                        "events": [
                            {
                                "event_id": "evt-1",
                                "event_type": "http_probe",
                                "observed_at": "2026-08-02T08:30:00Z",
                                "source_kind": "nginx",
                                "network": {"local_port": 443, "remote_ip": "203.0.113.10", "protocol": "tcp"},
                                "suspicious_log_line": {
                                    "available": True,
                                    "line_number": 12,
                                    "line_redacted": '203.0.113.10 - - [02/Aug/2026:08:30:00 +0200] "GET /.env HTTP/1.1" 404 12 "-" "sqlmap/1.8"',
                                },
                            }
                        ],
                    }
                ]
            }
            (scan_dir / "skynet-suspicious-logs.json").write_text(json.dumps(dossier), encoding="utf-8")

            analyzer = IPTrustAnalyzer("203.0.113.10", offline=True, logs_dir=scan_dir)
            analyzer.analyze()

            betty_activity = analyzer.results["logs"]["betty_activity"]
            self.assertEqual(betty_activity["matched_events"], 1)
            self.assertIn("immich.cnyps.es", betty_activity["services"])
            activity_conclusion = next(
                item for item in analyzer.results["conclusions"] if item["title"] == "Actividad en BETTY"
            )
            self.assertIn("servicios afectados: immich.cnyps.es (1)", activity_conclusion["detail"])
            self.assertIn("rutas solicitadas: /.env (1)", activity_conclusion["detail"])
            self.assertIn("decision SKYNET: manual_review_required (1)", activity_conclusion["detail"])
            self.assertIn("En BETTY:", analyzer.results["scan_report"]["informational_summary"])

    def test_local_audit_summary_parses_tool_outputs(self):
        summary = _summarize_local_audit(
            {
                "dig_reverse": {"stdout": "dns.google.\n", "returncode": 0},
                "ping": {"stdout": "ok", "returncode": 0},
                "route": {"stdout": " 1?: [LOCALHOST]\n 1: router\n 2: dns.google\n", "returncode": 0},
                "nmap_top_ports": {
                    "stdout": "PORT   STATE SERVICE\n53/tcp open  domain\n443/tcp open  https\n",
                    "returncode": 0,
                },
            }
        )

        self.assertEqual(summary["reverse_dns"], ["dns.google"])
        self.assertTrue(summary["ping_reachable"])
        self.assertEqual(summary["route_hops"], 2)
        self.assertEqual(summary["open_ports"][0]["port"], 53)

    def test_archived_logs_are_not_scanned_again(self):
        with tempfile.TemporaryDirectory() as tmp:
            logs_dir = Path(tmp)
            archived_dir = logs_dir / "archive" / "20260802T083000Z"
            archived_dir.mkdir(parents=True)
            (archived_dir / "access.log").write_text(
                '203.0.113.10 - - [02/Aug/2026:08:30:00 +0200] "GET /.env HTTP/1.1" 404 12 "-" "nmap"\n',
                encoding="utf-8",
            )

            analyzer = IPTrustAnalyzer("203.0.113.10", offline=True, logs_dir=logs_dir)
            analyzer._analyze_logs()

            self.assertEqual(analyzer.results["logs"]["files_scanned"], 0)
            self.assertEqual(analyzer.results["logs"]["matched_lines"], 0)

    def test_ip_conclusions_are_saved_to_sqlite(self):
        with tempfile.TemporaryDirectory() as tmp:
            db_path = str(Path(tmp) / "trust.sqlite")
            results = {
                "ip": "203.0.113.10",
                "activity": {
                    "actor_type": "bot_or_compromised_host",
                    "activity_type": "scanner_or_attacker",
                    "confidence": "high",
                },
                "logs": {"logs_dir": str(Path(tmp) / "logs"), "matched_lines": 3},
                "local_audit": {"summary": {"headline": "2 puertos abiertos"}},
                "trust_score": {"rating": "PELIGROSA", "percentage": 12.5},
                "scan_report": {
                    "operational_summary": "bloquear",
                    "informational_summary": "tres eventos",
                },
                "conclusions": [{"level": "danger", "title": "Probable escaneo", "detail": "x"}],
            }

            save_ip_scan_conclusions(db_path, results)

            with sqlite3.connect(db_path) as conn:
                row = conn.execute(
                    "SELECT ip, rating, activity_type, matched_lines, betty_activity_summary, local_audit_summary, operational_summary, informational_summary, conclusions FROM ip_scan_conclusions"
                ).fetchone()

            self.assertEqual(row[0], "203.0.113.10")
            self.assertEqual(row[1], "PELIGROSA")
            self.assertEqual(row[2], "scanner_or_attacker")
            self.assertEqual(row[3], 3)
            self.assertEqual(row[4], "")
            self.assertIn("2 puertos abiertos", row[5])
            self.assertEqual(row[6], "bloquear")
            self.assertEqual(row[7], "tres eventos")
            self.assertIn("Probable escaneo", row[8])


class CliTests(unittest.TestCase):
    def test_positive_limit_validation(self):
        self.assertEqual(cli.positive_int("3"), 3)
        with self.assertRaises(cli.argparse.ArgumentTypeError):
            cli.positive_int("0")

    def test_safe_tips_does_not_require_url(self):
        with patch("urlv.cli.print_safe_tips") as tips:
            cli.main(["--safe-tips"])

        tips.assert_called_once()

    def test_empty_interactive_url_returns_cleanly(self):
        with patch("builtins.input", return_value=""):
            cli.main([])

    def test_query_cli_uses_database_path(self):
        with patch("urlv.cli.WebsiteTrustAnalyzer.query_database", return_value=[]) as query:
            cli.main(["--query", "--limit", "2"])

        query.assert_called_once()

    def test_scan_cli_uses_ip_analyzer(self):
        class FakeIPAnalyzer:
            def __init__(self, ip, **kwargs):
                self.ip = ip
                self.kwargs = kwargs

            def analyze(self):
                return {
                    "ip": self.ip,
                    "activity": {"actor_type": "unknown", "activity_type": "unknown"},
                    "trust_score": {
                        "score": 10,
                        "max": 10,
                        "percentage": 100,
                        "rating": "MUY CONFIABLE",
                        "skipped_checks": [],
                        "reputation_hits": [],
                    },
                }

        with (
            patch("urlv.cli.IPTrustAnalyzer", FakeIPAnalyzer),
            patch("urlv.cli.print_ip_summary") as summary,
            patch("urlv.cli.save_ip_scan_conclusions") as save_conclusions,
        ):
            cli.main(["--scan", "8.8.8.8", "--offline"])

        summary.assert_called_once()
        save_conclusions.assert_called_once()

    def test_scan_cli_defaults_to_scan_directory(self):
        captured = {}

        class FakeIPAnalyzer:
            def __init__(self, ip, **kwargs):
                captured.update(kwargs)
                self.ip = ip

            def analyze(self):
                return {
                    "ip": self.ip,
                    "activity": {"actor_type": "unknown", "activity_type": "unknown"},
                    "trust_score": {
                        "score": 10,
                        "max": 10,
                        "percentage": 100,
                        "rating": "MUY CONFIABLE",
                        "skipped_checks": [],
                        "reputation_hits": [],
                    },
                }

        with (
            patch("urlv.cli.IPTrustAnalyzer", FakeIPAnalyzer),
            patch("urlv.cli.print_ip_summary"),
            patch("urlv.cli.save_ip_scan_conclusions"),
        ):
            cli.main(["--scan", "8.8.8.8", "--offline"])

        self.assertEqual(captured["logs_dir"], str(cli.PROJECT_ROOT / "scan"))

    def test_scan_cli_accepts_scan_dir(self):
        captured = {}

        class FakeIPAnalyzer:
            def __init__(self, ip, **kwargs):
                captured.update(kwargs)
                self.ip = ip

            def analyze(self):
                return {
                    "ip": self.ip,
                    "activity": {"actor_type": "unknown", "activity_type": "unknown"},
                    "trust_score": {
                        "score": 10,
                        "max": 10,
                        "percentage": 100,
                        "rating": "MUY CONFIABLE",
                        "skipped_checks": [],
                        "reputation_hits": [],
                    },
                }

        with tempfile.TemporaryDirectory() as tmp:
            with (
                patch("urlv.cli.IPTrustAnalyzer", FakeIPAnalyzer),
                patch("urlv.cli.print_ip_summary"),
                patch("urlv.cli.save_ip_scan_conclusions"),
            ):
                cli.main(["--scan", "8.8.8.8", "--scan-dir", tmp, "--offline"])

            self.assertEqual(captured["logs_dir"], tmp)

    def test_export_json_cli_without_network(self):
        class FakeAnalyzer:
            domain = "example.com"

            def __init__(self, *args, **kwargs):
                self.kwargs = kwargs

            def analyze(self):
                return {
                    "trust_score": {
                        "score": 10,
                        "max": 10,
                        "percentage": 100,
                        "rating": "MUY CONFIABLE",
                        "skipped_checks": [],
                    }
                }

            def print_rich_summary(self):
                return None

            def save_to_database(self, db_path):
                return None

        with tempfile.TemporaryDirectory() as tmp:
            with patch("urlv.cli.WebsiteTrustAnalyzer", FakeAnalyzer):
                cli.main(["example.com", "--offline", "--output", "json", "--output-dir", tmp])
            path = Path(tmp) / "report.json"

            self.assertTrue(path.exists())
            self.assertEqual(json.loads(path.read_text(encoding="utf-8"))["trust_score"]["score"], 10)

    def test_main_wrapper_reexec_checks_virtualenv_prefix(self):
        with (
            patch("main.Path.exists", return_value=True),
            patch("main.sys.prefix", "/tmp/system-python"),
            patch("main.sys.argv", ["urlv", "--query"]),
            patch("main.os.execv") as execv,
        ):
            main_wrapper._reexec_with_project_venv()

        execv.assert_called_once()


if __name__ == "__main__":
    unittest.main()
