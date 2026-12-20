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
from urlv.web.common import _escape_urlscan_query_value
from urlv.web.common import _registrable_domain
from urlv.web.common import _parse_hosts_domains
from urlv.checks import normalize_check_result
from urlv.ip_analyzer import IPTrustAnalyzer
from urlv.ip.common import _summarize_local_audit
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

        with (
            patch("urlv.web.site.whois.whois", noisy_whois),
            patch.object(analyzer, "_rdap_creation_date", return_value=None),
        ):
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
            patch("requests.post", bad_post),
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
            patch("requests.post", fake_post),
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
            patch("requests.get", fake_get),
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
            patch("requests.get", fake_get),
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
            patch("requests.get", fake_get),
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
            analyzer = IPTrustAnalyzer("203.0.113.10", offline=True, logs_dir=logs_dir, archive_logs=True)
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


class SecurityRegressionTests(unittest.TestCase):
    def test_api_key_in_exception_text_is_redacted_everywhere(self):
        secret = "AIzaFAKEKEY1234567890"
        analyzer = WebsiteTrustAnalyzer("example.com", api_key=secret)
        leak = (
            "<HttpError 400 when requesting https://safebrowsing.googleapis.com/v4/"
            f"threatMatches:find?key={secret}&alt=json returned \"API key not valid\">"
        )
        with patch("urlv.web.feeds.requests.post", side_effect=RuntimeError(leak)):
            analyzer._check_phishing_api()
        analyzer._calculate_trust_score()

        dumped = json.dumps(analyzer.results, default=str)
        self.assertNotIn(secret, dumped)
        self.assertIn("[REDACTED]", analyzer.results["safe_browsing"]["error"])

    def test_env_secret_value_is_redacted_from_errors(self):
        from urlv.checks import redact_secrets

        with patch.dict("os.environ", {"SHODAN_API_KEY": "shodan-secret-value"}):
            text = redact_secrets("GET /shodan/host/1.2.3.4?key=shodan-secret-value failed")
        self.assertNotIn("shodan-secret-value", text)

    def test_analyzed_url_query_is_not_rewritten_outside_error_fields(self):
        from urlv.checks import redact_value

        value = redact_value({"final_url": "https://example.com/?key=abc", "error": "x?key=abc"})
        self.assertEqual(value["final_url"], "https://example.com/?key=abc")
        self.assertEqual(value["error"], "x?key=[REDACTED]")

    def test_ip_match_requires_whole_address(self):
        with tempfile.TemporaryDirectory() as tmp:
            logs_dir = Path(tmp)
            (logs_dir / "access.log").write_text(
                '11.2.3.45 - - [09/Aug/2026:10:00:00 +0000] "GET /wp-login.php HTTP/1.1" 404 1 "-" "sqlmap"\n'
                '1.2.3.40 - - [09/Aug/2026:10:00:01 +0000] "GET /.env HTTP/1.1" 404 1 "-" "x"\n'
                '1.2.3.4.5 odd token\n'
                'client=1.2.3.4, port=1.2.3.4:443. Seen 1.2.3.4.\n',
                encoding="utf-8",
            )
            analyzer = IPTrustAnalyzer("1.2.3.4", offline=True, logs_dir=logs_dir)
            with patch("urlv.ip.sources.socket.gethostbyaddr", side_effect=OSError("no ptr")):
                analyzer.analyze()

            self.assertEqual(analyzer.results["logs"]["matched_lines"], 1)
            self.assertNotEqual(analyzer.results["activity"]["activity_type"], "scanner_or_attacker")

    def test_ipv6_match_requires_whole_address(self):
        analyzer = IPTrustAnalyzer("2001:db8::1", offline=True)
        self.assertTrue(analyzer._mentions_ip("from [2001:DB8::1]:443 ok"))
        self.assertFalse(analyzer._mentions_ip("from 2001:db8::1f ok"))
        self.assertFalse(analyzer._mentions_ip("from a2001:db8::1 ok"))

    def test_logs_are_left_in_place_by_default(self):
        with tempfile.TemporaryDirectory() as tmp:
            logs_dir = Path(tmp)
            log_file = logs_dir / "access.log"
            log_file.write_text("203.0.113.10 hello\n", encoding="utf-8")
            analyzer = IPTrustAnalyzer("203.0.113.10", offline=True, logs_dir=logs_dir)
            with patch("urlv.ip.sources.socket.gethostbyaddr", side_effect=OSError("no ptr")):
                analyzer.analyze()

            self.assertTrue(log_file.exists())
            self.assertNotIn("archive", analyzer.results["logs"])
            self.assertFalse((logs_dir / "archive").exists())

    def test_truncated_log_is_not_archived(self):
        with tempfile.TemporaryDirectory() as tmp:
            logs_dir = Path(tmp)
            log_file = logs_dir / "access.log"
            log_file.write_text("x\n" * 5, encoding="utf-8")
            analyzer = IPTrustAnalyzer("203.0.113.10", offline=True, logs_dir=logs_dir, archive_logs=True)
            with (
                patch("urlv.ip.logs.MAX_LOG_LINES_PER_FILE", 2),
                patch("urlv.ip.sources.socket.gethostbyaddr", side_effect=OSError("no ptr")),
            ):
                analyzer.analyze()

            self.assertTrue(log_file.exists())
            self.assertEqual(analyzer.results["logs"]["archive"]["files_archived"], 0)

    def test_url_summary_survives_markup_in_untrusted_text(self):
        from urlv import render

        results = {
            "trust_score": {
                "percentage": 80,
                "rating": "X",
                "blacklist_hits": [{"source": "s", "category": "c", "detail": "[/bold]", "severity": "warning"}],
                "score_breakdown": [{"name": "ssl", "status": "error", "score": 0, "max": 25, "reason": "[/x] boom"}],
            },
            "ssl": {"has_ssl": False, "error": "bad [/red] cert"},
            "domain": {"domain_age_days": 400, "registrar": "Evil [/b] Registrar", "country": "US"},
            "redirections": {"redirect_chain": [], "total_redirects": 1, "final_url": "https://evil.com/[/red]"},
        }
        with render.console.capture() as capture:
            render.print_rich_summary("evil.com[/x]", "https://evil.com/[/x]", results, show_breakdown=True)

        self.assertIn("https://evil.com/[/red]", capture.get().replace("\n", ""))

    def test_ip_summary_survives_markup_in_log_lines(self):
        from urlv import render

        with tempfile.TemporaryDirectory() as tmp:
            logs_dir = Path(tmp)
            (logs_dir / "access.log").write_text(
                '203.0.113.10 - - [09/Aug/2026:10:00:01 +0000] "GET /[/x] HTTP/1.1" 200 1 "-" "[/red]agent"\n',
                encoding="utf-8",
            )
            analyzer = IPTrustAnalyzer("203.0.113.10", offline=True, logs_dir=logs_dir)
            with patch("urlv.ip.sources.socket.gethostbyaddr", side_effect=OSError("no ptr")):
                results = analyzer.analyze()
            with render.console.capture() as capture:
                render.print_ip_summary(results, show_breakdown=True)

        self.assertIn("/[/x]", capture.get())

    def test_scan_cli_saves_before_rendering_and_archive_is_opt_in(self):
        calls = []
        captured = {}

        class FakeIPAnalyzer:
            def __init__(self, ip, **kwargs):
                captured.update(kwargs)

            def analyze(self):
                return {"ip": "8.8.8.8"}

        with (
            patch("urlv.cli.IPTrustAnalyzer", FakeIPAnalyzer),
            patch("urlv.cli.print_ip_summary", side_effect=lambda *a, **k: calls.append("render")),
            patch("urlv.cli.save_ip_scan_conclusions", side_effect=lambda *a, **k: calls.append("save")),
        ):
            cli.main(["--scan", "8.8.8.8", "--offline"])
            self.assertFalse(captured["archive_logs"])
            cli.main(["--scan", "8.8.8.8", "--offline", "--archive"])
            self.assertTrue(captured["archive_logs"])

        self.assertEqual(calls[:2], ["save", "render"])


class MediumFindingsRegressionTests(unittest.TestCase):
    def test_port_credentials_and_scheme_case_are_normalized(self):
        with_port = WebsiteTrustAnalyzer("example.com:8443")
        self.assertEqual(with_port.domain, "example.com")
        self.assertEqual(with_port.tls_port, 8443)

        with_creds = WebsiteTrustAnalyzer("https://user:secret@www.Example.com/x?a=1")
        self.assertEqual(with_creds.domain, "example.com")
        self.assertEqual(with_creds.hostname, "www.example.com")
        self.assertEqual(with_creds.url, "https://www.example.com/x?a=1")

        upper = WebsiteTrustAnalyzer("HTTP://Example.com")
        self.assertEqual(upper.url, "http://example.com")
        self.assertEqual(upper.tls_port, 443)

        with self.assertRaises(ValueError):
            WebsiteTrustAnalyzer("https:///nohost")

    def test_cli_reports_invalid_url_cleanly(self):
        with patch("urlv.cli.console.print") as printed:
            cli.main(["https:///nohost", "--offline"])
        self.assertIn("URL no válida", printed.call_args[0][0])

    def test_body_read_is_capped_by_size(self):
        from urlv.web.common import _read_limited_body

        class Raw:
            def read1(self, amt, decode_content=True):
                return b"x" * amt

        closed = []
        response = SimpleNamespace(raw=Raw(), close=lambda: closed.append(True))
        body, truncated = _read_limited_body(response, max_bytes=100_000)

        self.assertEqual(len(body), 100_000)
        self.assertTrue(truncated)
        self.assertTrue(closed)

    def test_body_read_stops_at_deadline(self):
        from urlv.web.common import _read_limited_body

        class DripRaw:
            calls = 0

            def read1(self, amt, decode_content=True):
                DripRaw.calls += 1
                return b"x"

        response = SimpleNamespace(raw=DripRaw(), close=lambda: None)
        body, truncated = _read_limited_body(response, deadline_seconds=-1)

        self.assertTrue(truncated)
        self.assertEqual(DripRaw.calls, 1)

    def test_thread_capture_does_not_swallow_other_threads(self):
        import io
        import threading
        from urlv.web.common import _capture_thread_output

        real_stdout = io.StringIO()
        with patch("sys.stdout", real_stdout):
            with _capture_thread_output() as (captured, _err):
                print("mine")
                other = threading.Thread(target=lambda: print("theirs"))
                other.start()
                other.join()

        self.assertEqual(captured.getvalue(), "mine\n")
        self.assertEqual(real_stdout.getvalue(), "theirs\n")

    def test_reputation_checks_include_final_redirect_url(self):
        analyzer = WebsiteTrustAnalyzer("short.example/abc")
        analyzer._http_response = SimpleNamespace(url="https://login.phish-site.com/steal")
        posted = []

        def fake_post(url, headers=None, data=None, timeout=None):
            posted.append(data["url"])
            listed = data["url"] == "https://login.phish-site.com/steal"
            return SimpleNamespace(json=lambda: {"query_status": "ok" if listed else "no_results", "threat": "x"})

        with (
            patch.dict("urlv.analyzer.os.environ", {"URLHAUS_AUTH_KEY": "secret"}, clear=True),
            patch("urlv.analyzer.requests.post", fake_post),
        ):
            result = analyzer._check_urlhaus()

        self.assertEqual(posted, ["https://short.example/abc", "https://login.phish-site.com/steal"])
        self.assertTrue(result["listed"])
        self.assertIn("https://login.phish-site.com/steal", analyzer._url_variants())
        self.assertIn("phish-site.com", analyzer._reputation_hosts())

    def test_analyze_runs_virustotal_inside_the_pool_once(self):
        analyzer = WebsiteTrustAnalyzer("example.com", offline=True)
        calls = []
        for name in (
            "_check_ssl_certificate", "_check_domain_info", "_check_phishing_api", "_check_redirections",
            "_check_http_headers", "_check_content_analysis", "_check_reputation_indicators",
            "_check_technical_indicators", "_check_blacklists", "_check_shodan", "_check_censys",
            "_check_netlas", "_check_project_sonar",
        ):
            setattr(analyzer, name, lambda: None)
        analyzer._check_virustotal = lambda: calls.append("vt")

        analyzer.analyze()

        self.assertEqual(calls, ["vt"])

    def _offline_ip(self, tmp, **kwargs):
        analyzer = IPTrustAnalyzer("8.8.8.8", logs_dir=Path(tmp), **kwargs)
        return analyzer

    def test_active_probes_are_opt_in(self):
        ran = []

        def fake_run(command, *, timeout=15):
            ran.append(Path(command[0]).name)
            return {"command": command, "returncode": 0, "stdout": "", "stderr": "", "skipped": False}

        with tempfile.TemporaryDirectory() as tmp:
            for active, expected in ((False, {"whois", "dig"}), (True, {"whois", "dig", "ping", "tracepath", "nmap"})):
                ran.clear()
                analyzer = IPTrustAnalyzer("8.8.8.8", logs_dir=Path(tmp), active_audit=active)
                with (
                    patch("urlv.ip.local_audit.shutil.which", side_effect=lambda name: f"/usr/bin/{name}"),
                    patch("urlv.ip.local_audit._run_command", fake_run),
                ):
                    analyzer._run_local_audit()
                self.assertEqual(set(ran), expected)
                self.assertEqual(analyzer.results["local_audit"]["active"], active)

    def test_ip_without_reputation_source_is_never_rated_trustworthy(self):
        geo = SimpleNamespace(json=lambda: {"status": "success", "country": "X"}, raise_for_status=lambda: None)
        seen = {}

        def fake_get(url, params=None, timeout=None, **kwargs):
            seen["url"] = url
            return geo

        with tempfile.TemporaryDirectory() as tmp:
            analyzer = IPTrustAnalyzer("8.8.8.8", logs_dir=Path(tmp) / "none")
            with (
                patch("urlv.ip.sources.socket.gethostbyaddr", side_effect=OSError("no ptr")),
                patch("urlv.ip.sources.requests.get", fake_get),
                patch("urlv.ip.local_audit.shutil.which", return_value=None),
                patch.dict("urlv.ip.sources.os.environ", {}, clear=True),
            ):
                results = analyzer.analyze()

        score = results["trust_score"]
        self.assertEqual(score["rating"], "NO CONCLUYENTE")
        breakdown = {item["name"]: item for item in score["score_breakdown"]}
        self.assertEqual(breakdown["reputation"]["max"], 0)
        self.assertEqual([item["name"] for item in score["score_breakdown"]][:3], ["address", "identity", "geolocation"])
        self.assertTrue(seen["url"].startswith("http://ip-api.com/"))
        self.assertFalse(results["geolocation"]["authenticated_transport"])

    def test_geolocation_uses_https_when_key_is_set(self):
        seen = {}

        def fake_get(url, params=None, timeout=None, **kwargs):
            seen["url"], seen["params"] = url, params
            return SimpleNamespace(json=lambda: {"status": "success"}, raise_for_status=lambda: None)

        analyzer = IPTrustAnalyzer("8.8.8.8")
        with (
            patch("urlv.ip.sources.requests.get", fake_get),
            patch.dict("urlv.ip.sources.os.environ", {"IP_API_KEY": "geo-key-123"}, clear=True),
        ):
            analyzer._check_geolocation()

        self.assertTrue(seen["url"].startswith("https://pro.ip-api.com/"))
        self.assertEqual(seen["params"]["key"], "geo-key-123")
        self.assertTrue(analyzer.results["geolocation"]["authenticated_transport"])

    def test_dossier_without_the_ip_is_not_rescanned_line_by_line(self):
        dossier = {"incidents": [{"incident_id": "i1", "attacker": {"ip": "198.51.100.7"}, "events": []}],
                   "note": "mentions 203.0.113.10 outside any incident"}
        with tempfile.TemporaryDirectory() as tmp:
            logs_dir = Path(tmp)
            (logs_dir / "skynet-suspicious-logs.json").write_text(json.dumps(dossier, indent=2), encoding="utf-8")
            analyzer = IPTrustAnalyzer("203.0.113.10", offline=True, logs_dir=logs_dir)
            analyzer._analyze_logs()

        self.assertEqual(analyzer.results["logs"]["files_scanned"], 1)
        self.assertEqual(analyzer.results["logs"]["total_lines_scanned"], 0)
        self.assertEqual(analyzer.results["logs"]["matched_lines"], 0)

    def test_data_dir_honours_urlv_home(self):
        from urlv.paths import data_dir

        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "state"
            with patch.dict("os.environ", {"URLV_HOME": str(target)}):
                self.assertEqual(data_dir(), target)
                self.assertTrue(target.is_dir())


class LowFindingsRegressionTests(unittest.TestCase):
    def test_whois_list_fields_do_not_break_the_report(self):
        from urlv import render

        analyzer = WebsiteTrustAnalyzer("example.com")
        whois_result = SimpleNamespace(
            creation_date=[__import__("datetime").date(2001, 1, 1)],
            expiration_date=None,
            registrar=["Registrar A", "Registrar B"],
            country=["us", "GB"],
        )
        with patch("urlv.web.site.whois.whois", lambda _d: whois_result):
            analyzer._check_domain_info()

        self.assertEqual(analyzer.results["domain"]["country"], "us")
        self.assertEqual(analyzer.results["domain"]["registrar"], "Registrar A")
        self.assertGreater(analyzer.results["domain"]["domain_age_days"], 365)
        with render.console.capture():
            render.print_rich_summary("example.com", "https://example.com", {"domain": {"domain_age_days": 400, "country": ["US"]}})

    def test_malformed_dossier_does_not_abort_scan(self):
        dossier = {
            "incidents": [
                {"incident_id": "bad", "attacker": "203.0.113.10", "events": "nope", "score": None},
                {
                    "incident_id": "ok",
                    "attacker": {"ip": "203.0.113.10"},
                    "score": "high",
                    "decision": "block",
                    "events": [{"network": "x", "suspicious_log_line": {"line_number": "12", "line_redacted": None}}, 7],
                },
            ]
        }
        with tempfile.TemporaryDirectory() as tmp:
            logs_dir = Path(tmp)
            (logs_dir / "skynet-suspicious-logs.json").write_text(json.dumps(dossier), encoding="utf-8")
            analyzer = IPTrustAnalyzer("203.0.113.10", offline=True, logs_dir=logs_dir)
            analyzer._analyze_logs()

        self.assertEqual(analyzer.results["logs"]["betty_activity"]["matched_events"], 1)

    def test_cookie_flags_are_parsed_per_cookie(self):
        from urlv.web.common import _cookie_flags

        self.assertEqual(
            _cookie_flags(["theme=secure-httponly-samesite; Path=/"]),
            {"httponly": False, "secure": False, "samesite": False},
        )
        self.assertEqual(
            _cookie_flags(["sid=1; Secure; HttpOnly; SameSite=Lax", "csrf=2; Secure; SameSite=Lax"]),
            {"httponly": True, "secure": True, "samesite": True},
        )
        self.assertFalse(_cookie_flags(["sid=1; Secure; HttpOnly", "track=2; HttpOnly"])["secure"])

    def test_invalid_certificate_is_a_finding_not_a_tool_error(self):
        import ssl as ssl_module

        analyzer = WebsiteTrustAnalyzer("example.com")
        error = ssl_module.SSLCertVerificationError(1, "certificate verify failed")
        error.verify_message = "certificate has expired"
        with (
            patch("urlv.web.site.socket.create_connection", side_effect=error),
            patch("urlv.analyzer.log_error_to_database") as logged,
        ):
            analyzer._check_ssl_certificate()

        self.assertTrue(analyzer.results["ssl"]["certificate_invalid"])
        self.assertIn("certificate has expired", analyzer.results["ssl"]["error"])
        self.assertEqual(analyzer.score_components[-1].status, "danger")
        logged.assert_not_called()

    def test_subdomain_uses_parent_zone_for_dns_policies(self):
        analyzer = WebsiteTrustAnalyzer("blog.example.co.uk")
        asked = []

        def fake_resolve(record_type, name=None):
            asked.append((record_type, name))
            if (record_type, name) == ("DNSKEY", "example.co.uk"):
                return ["257 3 13 key"]
            if (record_type, name) == ("TXT", "example.co.uk"):
                return ['"v=spf1 -all"']
            if (record_type, name) == ("TXT", "_dmarc.example.co.uk"):
                return ['"v=DMARC1; p=reject"']
            raise RuntimeError("missing")

        analyzer._resolve = fake_resolve
        analyzer._check_technical_indicators()
        analyzer._check_reputation_indicators()

        tech = analyzer.results["technical"]
        self.assertTrue(tech["dnssec"])
        self.assertTrue(tech["spf"])
        self.assertTrue(tech["dmarc"])
        self.assertEqual(analyzer.results["reputation"]["subdomain_count"], 1)

    def test_spamhaus_error_code_is_not_reported_as_clean(self):
        analyzer = WebsiteTrustAnalyzer("example.com")
        analyzer._resolve = lambda record_type, name=None: ["127.255.255.254"]
        with patch.dict("urlv.analyzer.os.environ", {"SPAMHAUS_DBL_ENABLED": "1"}, clear=True):
            result = analyzer._check_spamhaus_dbl()

        self.assertTrue(result["skipped"])
        self.assertTrue(result["report_skipped"])
        self.assertEqual(analyzer.blacklist_hits, [])

    def _classify_bot(self, hostname, forward_confirmed):
        analyzer = IPTrustAnalyzer("66.249.66.1", offline=True)
        analyzer.results["reverse_dns"] = {"hostname": hostname, "aliases": [], "forward_confirmed": forward_confirmed}
        analyzer._classify_activity()
        return analyzer.results["activity"]

    def test_search_bot_requires_operator_domain_and_forward_dns(self):
        verified = self._classify_bot("crawl-66-249-66-1.googlebot.com", True)
        self.assertEqual(verified["confidence"], "high")
        self.assertIn("verificado", verified["signals"][0])

        for hostname, confirmed in (("googlebot.evil.example", True), ("crawl-1.googlebot.com", False)):
            forged = self._classify_bot(hostname, confirmed)
            self.assertEqual(forged["activity_type"], "indexing_bot")
            self.assertEqual(forged["confidence"], "low")
            self.assertIn("sin verificar", forged["signals"][0])

    def test_forward_confirmation_compares_addresses(self):
        analyzer = IPTrustAnalyzer("8.8.8.8", offline=True)
        with patch("urlv.ip.sources.socket.getaddrinfo", return_value=[(2, 1, 6, "", ("8.8.8.8", 0))]):
            self.assertTrue(analyzer._forward_confirms("dns.google"))
        with patch("urlv.ip.sources.socket.getaddrinfo", return_value=[(2, 1, 6, "", ("1.1.1.1", 0))]):
            self.assertFalse(analyzer._forward_confirms("dns.google"))
        with patch("urlv.ip.sources.socket.getaddrinfo", side_effect=OSError("nxdomain")):
            self.assertFalse(analyzer._forward_confirms("dns.google"))

    def test_attack_traffic_in_own_logs_is_never_inconclusive(self):
        with tempfile.TemporaryDirectory() as tmp:
            logs_dir = Path(tmp)
            (logs_dir / "access.log").write_text(
                '203.0.113.10 - - [02/Aug/2026:08:30:00 +0200] "GET /wp-login.php HTTP/1.1" 404 12 "-" "sqlmap/1.8"\n',
                encoding="utf-8",
            )
            analyzer = IPTrustAnalyzer("203.0.113.10", offline=True, logs_dir=logs_dir)
            with patch("urlv.ip.sources.socket.gethostbyaddr", side_effect=OSError("no ptr")):
                results = analyzer.analyze()

        self.assertEqual(results["trust_score"]["rating"], "NO CONFIABLE")

    def test_cli_exit_codes(self):
        def fake_analyzer(rating, blacklisted):
            class Fake:
                def __init__(self, *args, **kwargs):
                    pass

                def analyze(self):
                    return {"trust_score": {"rating": rating, "blacklisted": blacklisted}}

                def print_rich_summary(self):
                    return None

                def save_to_database(self, db_path):
                    return None

            return Fake

        with patch("urlv.cli.WebsiteTrustAnalyzer", fake_analyzer("MUY CONFIABLE", False)):
            self.assertEqual(cli.main(["example.com", "--offline"]), 0)
        with patch("urlv.cli.WebsiteTrustAnalyzer", fake_analyzer("PELIGROSA", True)):
            self.assertEqual(cli.main(["example.com", "--offline"]), 3)
        with patch("urlv.cli.console.print"):
            self.assertEqual(cli.main(["--scan", "not-an-ip"]), 2)
            with patch("builtins.input", side_effect=EOFError):
                self.assertEqual(cli.main([]), 2)

    def test_version_has_a_single_source(self):
        import urlv

        pyproject = (Path(__file__).resolve().parent.parent / "pyproject.toml").read_text(encoding="utf-8")
        self.assertIn('version = {attr = "urlv.__version__"}', pyproject)
        self.assertNotIn('\nversion = "', pyproject)
        self.assertIn(urlv.__version__, cli.build_parser().description)

    def test_database_handles_are_closed_and_indexed(self):
        from urlv.storage import query_database, save_results

        with tempfile.TemporaryDirectory() as tmp:
            db_path = str(Path(tmp) / "t.db")
            save_results(db_path, "https://example.com", "example.com", {"trust_score": {"score": 1, "max": 2}})
            rows = query_database(db_path, "example", 5)
            with sqlite3.connect(db_path) as conn:
                indexes = {row[1] for row in conn.execute("PRAGMA index_list(trust_analysis)")}
                raw = conn.execute("SELECT raw_data FROM trust_analysis").fetchone()[0]
            conn.close()

        self.assertEqual(len(rows), 1)
        self.assertIn("idx_trust_analysis_domain", indexes)
        self.assertNotIn("\n", raw)
        self.assertEqual(json.loads(raw)["trust_score"]["score"], 1)


if __name__ == "__main__":
    unittest.main()


class AccuracyAndSpeedTests(unittest.TestCase):
    def _reputation(self, url):
        analyzer = WebsiteTrustAnalyzer(url)
        analyzer._check_reputation_indicators()
        return analyzer.results["reputation"], analyzer.score_components[-1]

    def test_reputation_never_fetches_the_public_suffix_list(self):
        # tldextract.extract() downloads the suffix list; the check must use
        # the offline extractor instead.
        with patch("tldextract.extract", side_effect=AssertionError("network")):
            rep, _ = self._reputation("a.example.co.uk")
        self.assertEqual(rep["subdomain_count"], 1)

    def test_brand_in_subdomain_of_other_domain_is_flagged(self):
        rep, component = self._reputation("paypal.com.secure-check.xyz")
        self.assertIn("paypal", rep["brand_impersonation"])
        self.assertTrue(rep["suspicious_tld"])
        self.assertEqual(component.status, "danger")

    def test_brand_glued_to_lure_word_is_flagged(self):
        rep, _ = self._reputation("santander-verify.com")
        self.assertEqual(rep["brand_impersonation"], ["santander"])
        self.assertEqual(rep["phishing_words"], ["verify"])

    def test_legitimate_brand_hosts_are_not_flagged(self):
        for url in ("login.paypal.com", "google-analytics.com", "mail.google.com", "www.bbva.es"):
            rep, component = self._reputation(url)
            self.assertEqual(rep["brand_impersonation"], [], url)
            self.assertEqual(component.status, "ok", url)

    def test_punycode_and_ip_hosts_are_penalized(self):
        rep, component = self._reputation("xn--pypal-4ve.com")
        self.assertTrue(rep["punycode"])
        self.assertLess(component.score, 10)
        rep, component = self._reputation("http://192.0.2.10/login")
        self.assertTrue(rep["is_ip"])
        self.assertLess(component.score, 8)

    def test_password_form_posting_to_another_domain_is_danger(self):
        analyzer = WebsiteTrustAnalyzer("example.com")
        analyzer._fetch_url = lambda: SimpleNamespace(
            url="https://example.com/login",
            text="<form action='https://collector.evil.test/p.php'><input type='password'></form>"
            "<p>privacy terms contact</p>",
        )
        analyzer._check_content_analysis()

        component = analyzer.score_components[-1]
        self.assertEqual(component.status, "danger")
        self.assertLessEqual(component.score, 2)
        self.assertIn("collector.evil.test", analyzer.results["content"]["credential_form_risks"][0])

    def test_same_site_password_form_is_fine(self):
        analyzer = WebsiteTrustAnalyzer("example.com")
        analyzer._fetch_url = lambda: SimpleNamespace(
            url="https://www.example.com/login",
            text="<form action='/session'><input type='password'></form><p>click here for the prize</p>",
        )
        analyzer._check_content_analysis()

        self.assertEqual(analyzer.results["content"]["credential_form_risks"], [])
        self.assertEqual(analyzer.score_components[-1].status, "ok")

    def test_spanish_phishing_phrases_are_detected(self):
        analyzer = WebsiteTrustAnalyzer("example.com")
        analyzer._fetch_url = lambda: SimpleNamespace(
            text="<p>Su cuenta ha sido suspendida. Verifique su cuenta hoy.</p>"
        )
        analyzer._check_content_analysis()

        self.assertEqual(len(analyzer.results["content"]["suspicious_patterns"]), 2)
        self.assertEqual(analyzer.score_components[-1].status, "warning")

    def test_whois_uses_oldest_creation_date(self):
        import datetime as dt

        analyzer = WebsiteTrustAnalyzer("example.com")
        result = SimpleNamespace(
            creation_date=[dt.datetime(2024, 1, 1), dt.datetime(1999, 5, 1)],
            expiration_date=None, registrar=None, country=None,
        )
        with patch("urlv.web.site.whois.whois", lambda _d: result):
            analyzer._check_domain_info()
        self.assertTrue(analyzer.results["domain"]["creation_date"].startswith("1999-05-01"))

    def test_rdap_fills_in_when_whois_fails(self):
        import datetime as dt

        analyzer = WebsiteTrustAnalyzer("example.dev")

        def broken_whois(_d):
            raise ConnectionError("port 43 blocked")

        with (
            patch("urlv.web.site.whois.whois", broken_whois),
            patch.object(analyzer, "_rdap_creation_date", return_value=dt.datetime(2010, 1, 1)),
        ):
            analyzer._check_domain_info()

        self.assertEqual(analyzer.results["domain"]["age_source"], "rdap")
        self.assertEqual(analyzer.score_components[-1].score, 20)

    def test_rdap_reads_registration_event(self):
        analyzer = WebsiteTrustAnalyzer("blog.example.dev")
        bootstrap = json.dumps({"services": [[["dev"], ["https://rdap.example/"]]]})
        response = SimpleNamespace(status_code=200, json=lambda: {"events": [
            {"eventAction": "last changed", "eventDate": "2024-01-01T00:00:00Z"},
            {"eventAction": "registration", "eventDate": "2012-03-04T00:00:00Z"},
        ]})
        with (
            patch.object(analyzer, "_read_text_cache", return_value=bootstrap),
            patch("urlv.web.site.requests.get", return_value=response) as get,
        ):
            created = analyzer._rdap_creation_date()

        self.assertEqual(created.year, 2012)
        self.assertEqual(get.call_args[0][0], "https://rdap.example/domain/example.dev")

    def test_rdap_is_skipped_offline(self):
        analyzer = WebsiteTrustAnalyzer("example.dev", offline=True)
        with patch("urlv.web.site.requests.get") as get:
            self.assertIsNone(analyzer._rdap_creation_date())
        get.assert_not_called()

    def test_safe_browsing_uses_rest_with_key_in_header(self):
        analyzer = WebsiteTrustAnalyzer("example.com", api_key="k-123")
        analyzer._http_response = SimpleNamespace(url="https://example.com")
        response = SimpleNamespace(
            raise_for_status=lambda: None,
            json=lambda: {"matches": [{"threatType": "SOCIAL_ENGINEERING"}]},
        )
        with patch("urlv.web.feeds.requests.post", return_value=response) as post:
            analyzer._check_phishing_api()

        self.assertEqual(post.call_args.kwargs["headers"], {"X-Goog-Api-Key": "k-123"})
        self.assertNotIn("k-123", post.call_args[0][0])
        self.assertTrue(analyzer.results["safe_browsing"]["threats_detected"])
        self.assertEqual(analyzer.blacklist_hits[0]["detail"], "SOCIAL_ENGINEERING")

    def test_base_href_is_used_for_relative_form_actions(self):
        analyzer = WebsiteTrustAnalyzer("example.com")
        analyzer._fetch_url = lambda: SimpleNamespace(
            url="https://example.com/login",
            text="<base href='https://collector.evil.test/'><form action='/collect'><input type='password'></form>",
        )
        analyzer._check_content_analysis()
        self.assertEqual(analyzer.score_components[-1].status, "danger")

    def test_unicode_hostname_counts_as_idn(self):
        rep, _ = self._reputation("https://p\u0430ypal.com")
        self.assertTrue(rep["punycode"])

    def test_submit_button_formaction_is_checked(self):
        analyzer = WebsiteTrustAnalyzer("example.com")
        analyzer._fetch_url = lambda: SimpleNamespace(
            url="https://example.com/login",
            text="<form action='/session'><input type='password'>"
            "<button formaction='https://collector.evil.test/'>Entrar</button></form>",
        )
        analyzer._check_content_analysis()
        self.assertIn("collector.evil.test", analyzer.results["content"]["credential_form_risks"][0])

    def test_actualice_sus_datos_is_detected(self):
        analyzer = WebsiteTrustAnalyzer("example.com")
        analyzer._fetch_url = lambda: SimpleNamespace(text="<p>Actualice sus datos bancarios</p>")
        analyzer._check_content_analysis()
        self.assertEqual(len(analyzer.results["content"]["suspicious_patterns"]), 1)

    def test_whois_and_rdap_failure_is_unknown_age_not_zero(self):
        analyzer = WebsiteTrustAnalyzer("example.com")

        def broken_whois(_d):
            raise ConnectionError("port 43 blocked")

        with (
            patch("urlv.web.site.whois.whois", broken_whois),
            patch.object(analyzer, "_rdap_creation_date", return_value=None),
        ):
            analyzer._check_domain_info()

        self.assertEqual(analyzer.results["domain"]["age_status"], "unknown")
        self.assertEqual(analyzer.max_score, 0)

    def test_summary_shows_new_reputation_and_credential_signals(self):
        from urlv import render

        results = {
            "reputation": {"length": 20, "subdomain_count": 1, "brand_impersonation": ["paypal"]},
            "content": {"content_length": 10, "credential_form_risks": ["Formulario de contraseña envía a otro dominio (x.test)"]},
        }
        with render.console.capture() as cap:
            render.print_rich_summary("evil.com", "https://evil.com", results)
        out = cap.get()
        self.assertIn("paypal", out)
        self.assertIn("Peligro", out)
