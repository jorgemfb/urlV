# -*- coding: utf-8 -*-
"""
Trust Analyzer core.
"""

import base64
import contextlib
import io
import json
import os
import re
import socket
import sqlite3
import ssl
import threading
import time
import traceback
import warnings
from datetime import datetime, date
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path
from urllib.parse import urlparse

import dns.resolver
import googleapiclient.discovery
import requests
import shodan
import tldextract
import whois
from bs4 import BeautifulSoup
from dateutil import parser as dateparser
from rich.console import Console

from urlv.checks import normalize_check_result
from urlv.scoring import ScoreComponent, calculate_trust_score
from urlv.storage import default_db_path, log_error_to_database, query_database, save_results
from urlv import __version__, render

warnings.filterwarnings("ignore", category=UserWarning)
console = Console()
PROJECT_ROOT = Path(__file__).resolve().parent.parent
TEXT_CACHE_FILES = {
    "openphish_feed": "openphish_feed.txt",
    "stevenblack_hosts": "stevenblack_hosts.txt",
}
HTTP_TIMEOUT = (5, 10)
FEED_TIMEOUT = (5, 15)
STEVENBLACK_HOSTS_URL = "https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts"
SPAMHAUS_DBL_ZONE = "dbl.spamhaus.org"
URLSCAN_SEARCH_URL = "https://urlscan.io/api/v1/search/"
CENSYS_HOST_URL = "https://api.platform.censys.io/v3/global/asset/host/{ip}"
NETLAS_HOST_URL = "https://app.netlas.io/api/host/{host}/"
ENABLED_VALUES = {"1", "true", "TRUE", "yes", "YES"}


def _registrable_domain(hostname):
    extracted = tldextract.extract(hostname.lower().strip("."))
    if extracted.domain and extracted.suffix:
        return f"{extracted.domain}.{extracted.suffix}"
    return hostname.lower().strip(".")


def _hostname_candidates(hostname):
    host = hostname.lower().strip(".")
    candidates = [host]
    registrable = _registrable_domain(host)
    if registrable and registrable not in candidates:
        candidates.append(registrable)
    return candidates


def _parse_hosts_domains(text):
    domains = set()
    for raw_line in text.splitlines():
        line = raw_line.split("#", 1)[0].strip()
        if not line:
            continue
        parts = line.split()
        if len(parts) < 2:
            continue
        for host in parts[1:]:
            normalized = host.lower().strip(".")
            if normalized and normalized not in {"localhost", "localhost.localdomain", "local", "broadcasthost"}:
                domains.add(normalized)
    return domains


def _escape_urlscan_query_value(value):
    escaped = []
    for char in value:
        if char in r'+-=&&||><!(){}[]^"~*?:\/':
            escaped.append(f"\\{char}")
        else:
            escaped.append(char)
    return "".join(escaped)


def _summarize_urlscan_result(item):
    task = item.get("task", {})
    page = item.get("page", {})
    verdicts = item.get("verdicts", {})
    return {
        "id": item.get("_id"),
        "url": task.get("url"),
        "time": task.get("time"),
        "result": task.get("reportURL") or item.get("result"),
        "domain": page.get("domain"),
        "ip": page.get("ip"),
        "country": page.get("country"),
        "verdicts": {
            "urlscan": verdicts.get("urlscan", {}),
            "engines": verdicts.get("engines", {}),
            "community": verdicts.get("community", {}),
        },
        "score": item.get("score"),
    }


def _summarize_censys_service(service):
    return {
        "port": service.get("port"),
        "protocol": service.get("protocol"),
        "transport_protocol": service.get("transport_protocol"),
        "scan_time": service.get("scan_time"),
        "service_name": service.get("service_name"),
    }


def _summarize_netlas_port(port):
    return {
        "port": port.get("port"),
        "protocol": port.get("protocol"),
        "transport_protocol": port.get("prot4"),
        "application_protocol": port.get("prot7"),
    }


class WebsiteTrustAnalyzer:
    # ---------------- ERROR LOG ----------------

    def log_error(self, method, error):
        entry = {
            "timestamp": datetime.now().isoformat(),
            "url": self.url,
            "method": method,
            "error_message": str(error),
            "trace": traceback.format_exc(),
        }
        log_error_to_database(default_db_path(PROJECT_ROOT), entry)
        if getattr(self, "verbose", False):
            console.print(f"[red]❌ Error {method}: {error}[/red]")

    def __init__(self, url, api_key=None, verbose=False, force_virustotal=False, offline=False):
        if not url.startswith(("http://", "https://")):
            self.url = f"https://{url}"
        else:
            self.url = url
        parsed = urlparse(self.url)
        domain = parsed.netloc.lower()
        if domain.startswith("www."):
            domain = domain[4:]
        self.domain = domain
        self.google_api_key = api_key or os.getenv("GOOGLE_SAFE_BROWSING_API_KEY")
        self.verbose = verbose
        self.force_virustotal = force_virustotal
        self.offline = offline
        self.results = {}
        self.trust_score = 0
        self.max_score = 0
        self.optional_score = 0
        self.optional_max_score = 0
        self.skipped_checks = []
        self.blacklist_hits = []
        self.score_components = []
        self._state_lock = threading.Lock()
        self._http_lock = threading.Lock()
        self._http_response = None
        self._http_error = None
        self._dns_lock = threading.Lock()
        self._dns_cache = {}
        self._resolver = dns.resolver.Resolver(configure=True)
        self._resolver.timeout = 3
        self._resolver.lifetime = 6

    def _set_result(self, key, value):
        with self._state_lock:
            self.results[key] = normalize_check_result(key, value)

    def _add_score(self, score=0, max_score=0, category="core", name=None, status="ok", reason=""):
        with self._state_lock:
            if category == "optional":
                self.optional_score += score
                self.optional_max_score += max_score
            else:
                self.trust_score += score
                self.max_score += max_score
            if name:
                self.score_components.append(
                    ScoreComponent(name, score, max_score, status, reason, category)
                )

    def _mark_skipped(self, check, reason, report=False):
        if not report:
            return
        with self._state_lock:
            self.skipped_checks.append({"check": check, "reason": reason})

    def _log(self, message):
        if self.verbose:
            print(message)

    def _add_blacklist_hit(self, source, category, detail, severity="critical"):
        hit = {
            "source": source,
            "category": category,
            "detail": detail,
            "severity": severity,
        }
        with self._state_lock:
            if hit not in self.blacklist_hits:
                self.blacklist_hits.append(hit)

    def _url_variants(self):
        variants = {self.url}
        variants.add(self.url.rstrip("/"))
        variants.add(self.url.rstrip("/") + "/")
        return {v for v in variants if v}

    def _cache_path(self, name):
        if name not in TEXT_CACHE_FILES:
            raise ValueError(f"Cache no permitida: {name}")
        cache_dir = PROJECT_ROOT / ".cache"
        cache_dir.mkdir(parents=True, exist_ok=True)
        return cache_dir / TEXT_CACHE_FILES[name]

    def _read_text_cache(self, name, ttl_seconds):
        try:
            path = self._cache_path(name)
        except OSError:
            return None
        if not path.exists():
            return None
        if time.time() - path.stat().st_mtime > ttl_seconds:
            return None
        try:
            return path.read_text(encoding="utf-8")
        except OSError:
            return None

    def _write_text_cache(self, name, text):
        try:
            path = self._cache_path(name)
            tmp_path = path.with_suffix(path.suffix + ".tmp")
            tmp_path.write_text(text, encoding="utf-8")
            tmp_path.replace(path)
        except OSError as e:
            self._log(f"⚠️ Cache no escrita: {e}")

    def _fetch_url(self):
        with self._http_lock:
            if self._http_response is not None:
                return self._http_response
            if self._http_error is not None:
                raise self._http_error
            try:
                session = requests.Session()
                session.headers.update({"User-Agent": f"urlV/{__version__}"})
                self._http_response = session.get(
                    self.url,
                    timeout=HTTP_TIMEOUT,
                    allow_redirects=True,
                    verify=True,
                )
                return self._http_response
            except Exception as e:
                self._http_error = e
                raise

    def _resolve(self, record_type, name=None):
        target = name or self.domain
        cache_key = (target, record_type)
        with self._dns_lock:
            if cache_key in self._dns_cache:
                cached = self._dns_cache[cache_key]
                if isinstance(cached, Exception):
                    raise cached
                return cached
        try:
            records = [str(r) for r in self._resolver.resolve(target, record_type)]
        except Exception as e:
            with self._dns_lock:
                self._dns_cache[cache_key] = e
            raise
        with self._dns_lock:
            self._dns_cache[cache_key] = records
        return records

    def _primary_ip(self):
        return self._resolve("A")[0]

    def _lookup_project_sonar_entry(self, ip):
        script_dir = str(PROJECT_ROOT)
        keys = [k for k in (ip, self.domain) if k]

        sqlite_file = os.path.join(script_dir, "sonar_data.sqlite")
        if os.path.exists(sqlite_file):
            with sqlite3.connect(sqlite_file) as conn:
                cur = conn.cursor()
                for key in keys:
                    cur.execute("SELECT data FROM sonar_data WHERE lookup_key = ? LIMIT 1", (key,))
                    row = cur.fetchone()
                    if row:
                        return json.loads(row[0])
            return None

        jsonl_file = os.path.join(script_dir, "sonar_data.jsonl")
        if os.path.exists(jsonl_file):
            with open(jsonl_file, encoding="utf-8") as f:
                for line in f:
                    try:
                        entry = json.loads(line)
                    except json.JSONDecodeError:
                        continue
                    entry_keys = {
                        str(entry.get("ip", "")),
                        str(entry.get("domain", "")),
                        str(entry.get("host", "")),
                    }
                    if any(key in entry_keys for key in keys):
                        return entry
            return None

        json_file = os.path.join(script_dir, "sonar_data.json")
        if not os.path.exists(json_file):
            raise FileNotFoundError("Dataset local ausente")
        if os.path.getsize(json_file) > 20 * 1024 * 1024:
            raise MemoryError(
                "sonar_data.json demasiado grande; usa sonar_data.jsonl o sonar_data.sqlite"
            )
        with open(json_file, encoding="utf-8") as f:
            data = json.load(f)
        for key in keys:
            if key in data:
                return data[key]
        return None

    def _check_urlhaus(self):
        if self.offline:
            return self._skip_remote_check("urlhaus", "Modo offline")
        key = os.getenv("URLHAUS_AUTH_KEY")
        if not key:
            return self._skip_remote_check("urlhaus", "No API key")
        try:
            r = requests.post(
                "https://urlhaus-api.abuse.ch/v1/url/",
                headers={"Auth-Key": key},
                data={"url": self.url},
                timeout=HTTP_TIMEOUT,
            )
            data = r.json()
            listed = data.get("query_status") == "ok"
            result = {
                "listed": listed,
                "query_status": data.get("query_status"),
                "urlhaus_reference": data.get("urlhaus_reference"),
                "url_status": data.get("url_status"),
                "threat": data.get("threat"),
                "host": data.get("host"),
                "tags": data.get("tags", []),
                "blacklists": data.get("blacklists", {}),
                "payloads_count": len(data.get("payloads") or []),
            }
            if listed:
                detail = data.get("threat") or data.get("url_status") or "URL listada"
                self._add_blacklist_hit("URLhaus", "malware", detail)
            return result
        except Exception as e:
            self._mark_skipped("urlhaus", str(e), report=True)
            return {"error": str(e), "skipped": True, "report_skipped": True}

    def _check_openphish(self):
        if self.offline:
            return self._skip_remote_check("openphish", "Modo offline")
        feed_url = "https://openphish.com/feed.txt"
        try:
            feed = self._read_text_cache("openphish_feed", 6 * 60 * 60)
            if feed is None:
                r = requests.get(feed_url, timeout=FEED_TIMEOUT)
                r.raise_for_status()
                feed = r.text
                self._write_text_cache("openphish_feed", feed)
            feed_urls = {line.strip() for line in feed.splitlines() if line.strip()}
            listed = bool(self._url_variants() & feed_urls)
            if listed:
                self._add_blacklist_hit("OpenPhish", "phishing", "URL presente en feed gratuito")
            return {"listed": listed, "feed_entries": len(feed_urls)}
        except Exception as e:
            self._mark_skipped("openphish", str(e), report=True)
            return {"error": str(e), "skipped": True, "report_skipped": True}

    def _check_phishtank(self):
        if self.offline:
            return self._skip_remote_check("phishtank", "Modo offline")
        if os.getenv("PHISHTANK_ENABLED") not in ENABLED_VALUES:
            return self._skip_remote_check("phishtank", "No habilitado")
        try:
            r = requests.post(
                "https://checkurl.phishtank.com/checkurl/",
                data={"url": self.url, "format": "json"},
                headers={"User-Agent": f"urlV/{__version__}"},
                timeout=HTTP_TIMEOUT,
            )
            data = r.json()
            results = data.get("results", {})
            in_database = bool(results.get("in_database"))
            verified = results.get("verified") in (True, "true", "True", "yes", "1")
            valid = results.get("valid") in (True, "true", "True", "yes", "1")
            listed = in_database and verified and valid
            if listed:
                detail = results.get("phish_detail_page") or "Phishing verificado"
                self._add_blacklist_hit("PhishTank", "phishing", detail)
            return {
                "listed": listed,
                "in_database": in_database,
                "verified": verified,
                "valid": valid,
                "phish_id": results.get("phish_id"),
            }
        except Exception as e:
            self._mark_skipped("phishtank", str(e), report=True)
            return {"error": str(e), "skipped": True, "report_skipped": True}

    def _check_stevenblack_hosts(self):
        if self.offline:
            return self._skip_remote_check("stevenblack_hosts", "Modo offline")
        try:
            hosts = self._read_text_cache("stevenblack_hosts", 24 * 60 * 60)
            if hosts is None:
                r = requests.get(STEVENBLACK_HOSTS_URL, timeout=FEED_TIMEOUT)
                r.raise_for_status()
                hosts = r.text
                self._write_text_cache("stevenblack_hosts", hosts)
            listed_domains = _parse_hosts_domains(hosts)
            matches = [host for host in _hostname_candidates(self.domain) if host in listed_domains]
            listed = bool(matches)
            if listed:
                self._add_blacklist_hit(
                    "StevenBlack",
                    "hosts",
                    f"Dominio presente en hosts: {matches[0]}",
                    severity="warning",
                )
            return {
                "listed": listed,
                "matched": matches,
                "domains_count": len(listed_domains),
                "source": STEVENBLACK_HOSTS_URL,
            }
        except Exception as e:
            self._mark_skipped("stevenblack_hosts", str(e), report=True)
            return {"error": str(e), "skipped": True, "report_skipped": True}

    def _check_spamhaus_dbl(self):
        if self.offline:
            return self._skip_remote_check("spamhaus_dbl", "Modo offline")
        if os.getenv("SPAMHAUS_DBL_ENABLED") not in ENABLED_VALUES:
            return self._skip_remote_check("spamhaus_dbl", "No habilitado")
        queries = [f"{host}.{SPAMHAUS_DBL_ZONE}" for host in _hostname_candidates(self.domain)]
        for query in queries:
            try:
                records = self._resolve("A", query)
                listed = any(record.startswith("127.0.") for record in records)
                if listed:
                    txt_records = []
                    try:
                        txt_records = self._resolve("TXT", query)
                    except Exception:
                        pass
                    self._add_blacklist_hit(
                        "Spamhaus DBL",
                        "domain-reputation",
                        ", ".join(records),
                        severity="warning",
                    )
                    return {
                        "listed": True,
                        "query": query,
                        "records": records,
                        "txt": txt_records,
                    }
            except dns.resolver.NXDOMAIN:
                continue
            except dns.resolver.NoAnswer:
                continue
            except Exception as e:
                self._mark_skipped("spamhaus_dbl", str(e), report=True)
                return {"error": str(e), "skipped": True, "report_skipped": True}
        return {"listed": False, "queries": queries}

    def _check_urlscan_search(self):
        if self.offline:
            return self._skip_remote_check("urlscan", "Modo offline")
        key = os.getenv("URLSCAN_API_KEY")
        if not key:
            return self._skip_remote_check("urlscan", "No API key")
        query = f"domain:{_escape_urlscan_query_value(self.domain)} AND date:>now-30d"
        try:
            r = requests.get(
                URLSCAN_SEARCH_URL,
                headers={"API-Key": key},
                params={"q": query, "size": 10},
                timeout=HTTP_TIMEOUT,
            )
            r.raise_for_status()
            data = r.json()
            results = data.get("results", [])
            malicious = []
            suspicious = []
            for item in results:
                verdicts = item.get("verdicts", {})
                urlscan_verdict = verdicts.get("urlscan", {})
                engines_verdict = verdicts.get("engines", {})
                community_verdict = verdicts.get("community", {})
                if urlscan_verdict.get("malicious") or engines_verdict.get("malicious"):
                    malicious.append(item)
                elif community_verdict.get("malicious") or item.get("score", 0) >= 50:
                    suspicious.append(item)
            listed = bool(malicious or suspicious)
            if malicious:
                self._add_blacklist_hit(
                    "urlscan.io",
                    "scan-verdict",
                    f"{len(malicious)} resultado(s) maliciosos en 30 días",
                    severity="critical",
                )
            elif suspicious:
                self._add_blacklist_hit(
                    "urlscan.io",
                    "scan-verdict",
                    f"{len(suspicious)} resultado(s) sospechosos en 30 días",
                    severity="warning",
                )
            return {
                "listed": listed,
                "query": query,
                "total": data.get("total"),
                "results_count": len(results),
                "malicious_count": len(malicious),
                "suspicious_count": len(suspicious),
                "first_result": _summarize_urlscan_result(results[0]) if results else None,
            }
        except Exception as e:
            self._mark_skipped("urlscan", str(e), report=True)
            return {"error": str(e), "skipped": True, "report_skipped": True}

    def _check_blacklists(self):
        self._log("🚫 Blacklists...")
        results = {
            "urlhaus": self._check_urlhaus(),
            "openphish": self._check_openphish(),
            "phishtank": self._check_phishtank(),
            "stevenblack_hosts": self._check_stevenblack_hosts(),
            "spamhaus_dbl": self._check_spamhaus_dbl(),
            "urlscan": self._check_urlscan_search(),
        }
        self._set_result("blacklists", results)
        detected = any(
            isinstance(result, dict) and result.get("listed")
            for result in results.values()
        )
        skipped = [
            name for name, result in results.items()
            if isinstance(result, dict) and result.get("report_skipped")
        ]
        critical_detected = any(hit.get("severity") == "critical" for hit in self.blacklist_hits)
        status = (
            "danger" if critical_detected
            else "warning" if detected
            else "skipped" if len(skipped) == len(results)
            else "ok"
        )
        reason = "Coincidencia en blacklist" if detected else "Sin coincidencias en fuentes consultadas"
        if skipped and not detected:
            reason += f"; no concluyentes: {', '.join(skipped)}"
        self._add_score(0, 0, category="optional", name="blacklists", status=status, reason=reason)

    def _check_virustotal(self):
        if self.offline:
            self._skip_remote_check("virustotal", "Modo offline")
            return
        key = os.getenv("VIRUSTOTAL_API_KEY")
        if not key:
            self._mark_skipped("virustotal", "No API key")
            return
        try:
            url_id = base64.urlsafe_b64encode(self.url.encode()).decode().strip("=")
            r = requests.get(
                f"https://www.virustotal.com/api/v3/urls/{url_id}",
                headers={"x-apikey": key},
                timeout=HTTP_TIMEOUT,
            )
            if r.status_code == 404:
                self._set_result("virustotal", {"listed": False, "status": "not_found"})
                self._add_score(0, 0, category="optional", name="virustotal", status="not_found", reason="URL no encontrada")
                return
            r.raise_for_status()
            data = r.json()
            stats = (
                data.get("data", {})
                .get("attributes", {})
                .get("last_analysis_stats", {})
            )
            malicious = int(stats.get("malicious", 0) or 0)
            suspicious = int(stats.get("suspicious", 0) or 0)
            listed = malicious > 0 or suspicious >= 3
            result = {
                "listed": listed,
                "malicious": malicious,
                "suspicious": suspicious,
                "harmless": stats.get("harmless", 0),
                "undetected": stats.get("undetected", 0),
            }
            if listed:
                severity = "critical" if malicious > 0 else "warning"
                self._add_blacklist_hit(
                    "VirusTotal",
                    "multi-engine",
                    f"{malicious} motores maliciosos, {suspicious} sospechosos",
                    severity=severity,
                )
            self._set_result("virustotal", result)
            status = "danger" if malicious > 0 else "warning" if suspicious >= 3 else "ok"
            reason = f"{malicious} motores maliciosos, {suspicious} sospechosos"
            self._add_score(0, 0, category="optional", name="virustotal", status=status, reason=reason)
        except Exception as e:
            self._mark_skipped("virustotal", str(e), report=True)
            self._set_result("virustotal", {"error": str(e), "skipped": True, "report_skipped": True})
            self._add_score(0, 0, category="optional", name="virustotal", status="skipped", reason=str(e))

    def _skip_remote_check(self, check, reason, report=False):
        self._mark_skipped(check, reason, report=report)
        return {"error": reason, "skipped": True, "report_skipped": report}

    # ---------------- ANALYZE ----------------

    def analyze(self):
        console.print(f"🔍 Analizando: [cyan]{self.url}[/cyan]")
        if self.verbose:
            console.print("=" * 70)
        checks = [
            self._check_ssl_certificate,
            self._check_domain_info,
            self._check_phishing_api,
            self._check_redirections,
            self._check_http_headers,
            self._check_content_analysis,
            self._check_reputation_indicators,
            self._check_technical_indicators,
            self._check_blacklists,
            self._check_shodan,
            self._check_censys,
            self._check_netlas,
            self._check_project_sonar,
        ]
        with ThreadPoolExecutor(max_workers=8) as ex:
            futures = {ex.submit(c): c.__name__ for c in checks}
            for f in as_completed(futures):
                try:
                    f.result()
                except Exception as e:
                    self.log_error(futures[f], e)
        self._calculate_trust_score()
        if not self.offline:
            self._check_virustotal()
            self._calculate_trust_score()
        return self.results

    # ---------------- SSL ----------------

    def _check_ssl_certificate(self):
        self._log("🔒 Verificando SSL...")
        try:
            ctx = ssl.create_default_context()
            with socket.create_connection((self.domain, 443), timeout=10) as sock:
                with ctx.wrap_socket(sock, server_hostname=self.domain) as ssock:
                    cert = ssock.getpeercert()
            not_after = datetime.strptime(cert["notAfter"], "%b %d %H:%M:%S %Y %Z")
            days = (not_after - datetime.now()).days
            info = {
                "has_ssl": True,
                "issuer": dict(x[0] for x in cert.get("issuer", [])),
                "days_until_expiry": days,
                "is_valid": days > 0,
                "expires_soon": days < 30,
            }
            sc = 25
            if not info["is_valid"]:
                sc -= 15
            if info["expires_soon"]:
                sc -= 5
            self._set_result("ssl", info)
            status = "ok" if info["is_valid"] and not info["expires_soon"] else "warning"
            reason = "Certificado TLS válido" if status == "ok" else "Certificado expirado o próximo a expirar"
            self._add_score(max(sc, 0), 25, name="ssl", status=status, reason=reason)
            self._log(f"✅ SSL válido (expira en {days} días)")
        except Exception as e:
            self.log_error("_check_ssl_certificate", e)
            self._set_result("ssl", {"has_ssl": False, "error": str(e)})
            self._add_score(0, 25, name="ssl", status="error", reason=str(e))

    # ---------------- WHOIS ----------------

    def _check_domain_info(self):
        self._log("🌐 WHOIS...")
        try:
            whois_stdout = io.StringIO()
            whois_stderr = io.StringIO()
            with contextlib.redirect_stdout(whois_stdout), contextlib.redirect_stderr(whois_stderr):
                d = whois.whois(self.domain)
            whois_warning = (whois_stderr.getvalue() or whois_stdout.getvalue()).strip()
            creation = None
            if isinstance(d.creation_date, list):
                creation = d.creation_date[0]
            elif isinstance(d.creation_date, (datetime, date)):
                creation = d.creation_date
            elif isinstance(d.creation_date, str):
                try:
                    creation = dateparser.parse(d.creation_date)
                except:
                    pass
            exp = None
            if isinstance(d.expiration_date, list):
                exp = d.expiration_date[0]
            elif isinstance(d.expiration_date, (datetime, date)):
                exp = d.expiration_date
            elif isinstance(d.expiration_date, str):
                try:
                    exp = dateparser.parse(d.expiration_date)
                except:
                    pass
            if creation and isinstance(creation, datetime) and creation.tzinfo:
                now = datetime.now(creation.tzinfo)
            else:
                now = datetime.now()
            age = (now - creation).days if creation else None
            info = {
                "domain": self.domain,
                "registrar": getattr(d, "registrar", None),
                "creation_date": str(creation),
                "expiration_date": str(exp),
                "domain_age_days": age,
                "country": getattr(d, "country", None),
            }
            if whois_warning:
                info["warning"] = whois_warning
            sc = 0
            if age is None:
                reason = whois_warning or "WHOIS no devolvió fecha de creación"
                info["age_status"] = "unknown"
                self._mark_skipped("domain_age", reason, report=True)
                self._set_result("domain", info)
                self._add_score(0, 0, name="domain_age", status="skipped", reason=reason)
                self._log("⚠️ WHOIS sin fecha de creación")
                return
            if age > 365:
                sc += 20
            elif age > 90:
                sc += 12
            elif age > 30:
                sc += 6
            self._set_result("domain", info)
            status = "ok" if sc >= 12 else "warning" if sc else "weak"
            self._add_score(sc, 20, name="domain_age", status=status, reason=f"Dominio con {age} días")
            self._log(f"✅ Dominio edad {age} días")
        except Exception as e:
            self.log_error("_check_domain_info", e)
            self._set_result("domain", {"error": str(e)})
            self._add_score(0, 20, name="domain_age", status="error", reason=str(e))

    # ---------------- SAFE BROWSING ----------------

    def _check_phishing_api(self):
        self._log("🛡️ Google Safe Browsing...")
        if self.offline:
            self._set_result("safe_browsing", self._skip_remote_check("safe_browsing", "Modo offline"))
            return
        if not self.google_api_key:
            self._set_result("safe_browsing", {"error": "No API key", "skipped": True})
            self._mark_skipped("safe_browsing", "No API key")
            return
        try:
            cli = googleapiclient.discovery.build(
                "safebrowsing",
                "v4",
                developerKey=self.google_api_key,
                cache_discovery=False,
            )
            body = {
                "client": {"clientId": "trust-analyzer", "clientVersion": __version__},
                "threatInfo": {
                    "threatTypes": [
                        "MALWARE",
                        "SOCIAL_ENGINEERING",
                        "UNWANTED_SOFTWARE",
                        "POTENTIALLY_HARMFUL_APPLICATION",
                    ],
                    "platformTypes": ["ANY_PLATFORM"],
                    "threatEntryTypes": ["URL"],
                    "threatEntries": [{"url": self.url}],
                },
            }
            resp = cli.threatMatches().find(body=body).execute()
            if "matches" in resp:
                self._set_result("safe_browsing", {
                    "threats_detected": True,
                    "details": resp,
                })
                threat_types = [
                    m.get("threatType", "threat") for m in resp.get("matches", [])
                ]
                self._add_blacklist_hit(
                    "Google Safe Browsing",
                    "malware/phishing",
                    ", ".join(threat_types) or "Amenaza detectada",
                )
                self._add_score(0, 0, category="optional", name="safe_browsing", status="danger", reason="Amenaza detectada")
                self._log("🚨 Amenaza detectada en Safe Browsing")
            else:
                self._set_result("safe_browsing", {"threats_detected": False})
                self._add_score(0, 0, category="optional", name="safe_browsing", status="ok", reason="Sin coincidencias")
                self._log("✅ Limpio en Safe Browsing")
        except Exception as e:
            self._mark_skipped("safe_browsing", str(e), report=True)
            self._set_result("safe_browsing", {"error": str(e), "skipped": True, "report_skipped": True})
            self._add_score(0, 0, category="optional", name="safe_browsing", status="skipped", reason=str(e))

    # ---------------- REDIRECCIONES ----------------

    def _check_redirections(self):
        self._log("🔄 Redirecciones...")
        try:
            r = self._fetch_url()
            chain = [
                {
                    "step": i + 1,
                    "from_url": h.url,
                    "to_url": h.headers.get("Location"),
                    "status_code": h.status_code,
                }
                for i, h in enumerate(r.history)
            ]
            for red in chain:
                self._log(f"   {red['from_url']} → {red['to_url']} ({red['status_code']})")
            self._set_result("redirections", {
                "total_redirects": len(r.history),
                "redirect_chain": chain,
                "final_url": r.url,
            })
            sc = 8
            original = urlparse(self.url)
            final = urlparse(r.url)
            degraded_https = original.scheme == "https" and final.scheme == "http"
            opaque_cross_domain = (
                original.hostname
                and final.hostname
                and _registrable_domain(original.hostname) != _registrable_domain(final.hostname)
            )
            if degraded_https:
                sc = 0
            elif len(r.history) > 5:
                sc = 0
            elif len(r.history) > 2:
                sc = 5
            elif opaque_cross_domain and len(r.history) > 1:
                sc = 6
            reason = "Redirecciones normales"
            if degraded_https:
                reason = "Redirección degrada HTTPS a HTTP"
            elif len(r.history) > 5:
                reason = "Cadena de redirecciones excesiva"
            elif opaque_cross_domain and len(r.history) > 1:
                reason = "Redirección entre dominios distintos"
            status = "ok" if sc == 8 else "warning" if sc else "danger"
            self._add_score(sc, 8, name="redirections", status=status, reason=reason)
        except Exception as e:
            self.log_error("_check_redirections", e)
            self._set_result("redirections", {"error": str(e)})
            self._add_score(0, 8, name="redirections", status="error", reason=str(e))

    # ---------------- HEADERS ----------------

    def _check_http_headers(self):
        self._log("🛡️ Headers...")
        try:
            r = self._fetch_url()
            headers = {k.lower(): v for k, v in r.headers.items()}
            csp = headers.get("content-security-policy")
            frame_protection = headers.get("x-frame-options") or (
                csp if csp and "frame-ancestors" in csp.lower() else None
            )
            sec = {
                h: headers.get(h)
                for h in [
                    "strict-transport-security",
                    "content-security-policy",
                    "x-frame-options",
                    "x-content-type-options",
                    "referrer-policy",
                    "permissions-policy",
                ]
            }
            sec["frame-protection"] = frame_protection
            cookies = headers.get("set-cookie", "").lower()
            flags = {
                "httponly": "httponly" in cookies,
                "secure": "secure" in cookies,
                "samesite": "samesite" in cookies,
            }
            self._log(f"   Headers: {sec}")
            self._log(f"   Cookie flags: {flags}")
            header_weights = {
                "strict-transport-security": 3,
                "content-security-policy": 4,
                "frame-protection": 3,
                "x-content-type-options": 2,
                "referrer-policy": 2,
                "permissions-policy": 1,
            }
            sc = sum(weight for h, weight in header_weights.items() if sec.get(h))
            max_sc = 15
            cookie_score = 0
            cookie_max = 0
            if cookies:
                cookie_max = 5
                cookie_score = sum(1 for v in flags.values() if v)
                if flags.get("secure") and flags.get("httponly"):
                    cookie_score += 1
                if all(flags.values()):
                    cookie_score += 1
                cookie_score = min(cookie_score, cookie_max)
                sc += cookie_score
                max_sc += cookie_max
            self._set_result("headers", {
                "security_headers": sec,
                "cookie_flags": flags,
                "cookies_present": bool(cookies),
                "cookie_score": cookie_score,
                "cookie_max": cookie_max,
            })
            status = "ok" if sc >= max_sc * 0.75 else "warning" if sc else "weak"
            self._add_score(sc, max_sc, name="headers", status=status, reason=f"{sc}/{max_sc} controles HTTP aplicables")
        except Exception as e:
            self.log_error("_check_http_headers", e)
            self._set_result("headers", {"error": str(e)})
            self._add_score(0, 15, name="headers", status="error", reason=str(e))

    # ---------------- CONTENIDO ----------------

    def _check_content_analysis(self):
        self._log("📄 Contenido...")
        try:
            r = self._fetch_url()
            txt = r.text[:500000]
            soup = BeautifulSoup(txt, "html.parser")
            visible_text = soup.get_text(" ", strip=True)
            visible_lower = visible_text.lower()
            susp = [
                p
                for p in ["urgent act now", "click here", "free money", "prize"]
                if re.search(p, visible_text, re.I)
            ]
            trust = [
                w
                for w in ["privacy", "terms", "contact", "about", "support"]
                if w in visible_lower
            ]
            forms = soup.find_all("form")
            pw = [
                inp for inp in soup.find_all("input")
                if str(inp.get("type", "")).lower() == "password"
            ]
            self._log(f"   Trust elems: {trust} | Suspicious: {susp}")
            self._set_result("content", {
                "trust_elements": trust,
                "suspicious_patterns": susp,
                "forms_count": len(forms),
                "password_inputs": len(pw),
                "content_length": len(txt),
            })
            sc = 7 if not susp else 2
            sc += min(len(trust), 3)
            if pw and susp:
                sc -= 4
            else:
                sc -= len(susp) * 3
            sc = max(0, min(sc, 10))
            status = "ok" if not susp else "danger" if pw else "warning"
            reason = "Contenido cargado sin patrones sospechosos" if not susp else "Patrones sospechosos detectados"
            self._add_score(sc, 10, name="content", status=status, reason=reason)
        except Exception as e:
            self.log_error("_check_content_analysis", e)
            self._set_result("content", {"error": str(e)})
            self._add_score(0, 10, name="content", status="error", reason=str(e))

    # ---------------- REPUTACIÓN ----------------

    def _check_reputation_indicators(self):
        self._log("🎯 Reputación...")
        rep = {
            "length": len(self.domain),
            "has_numbers": bool(re.search(r"\d", self.domain)),
            "has_hyphen": "-" in self.domain,
            "subdomain_count": len(self.domain.split(".")) - 2,
            "suspicious_tld": any(
                self.domain.endswith(t) for t in [".tk", ".ml", ".ga", ".cf"]
            ),
        }
        self._log(f"   {rep}")
        sc = 10
        penalties = []
        if rep["suspicious_tld"]:
            sc -= 8
            penalties.append("TLD de alto abuso")
        if rep["length"] > 45:
            sc -= 3
            penalties.append("dominio muy largo")
        if rep["subdomain_count"] > 3:
            sc -= 3
            penalties.append("muchos subdominios")
        if rep["has_numbers"] and rep["has_hyphen"]:
            sc -= 2
            penalties.append("números y guiones combinados")
        self._set_result("reputation", rep)
        sc = max(sc, 0)
        status = "ok" if sc >= 8 else "warning" if sc else "danger"
        reason = ", ".join(penalties) if penalties else "Sin señales reputacionales negativas fuertes"
        self._add_score(sc, 10, name="reputation", status=status, reason=reason)

    # ---------------- TECHNICAL ----------------

    def _check_technical_indicators(self):
        self._log("⚙️ Técnicos...")
        tech = {}
        try:
            try:
                self._resolve("DNSKEY")
                tech["dnssec"] = True
            except:
                tech["dnssec"] = False
            try:
                tech["spf"] = [
                    str(r)
                    for r in self._resolve("TXT")
                    if "v=spf" in str(r)
                ]
            except:
                tech["spf"] = []
            dkim = []
            for sel in ["default", "mail", "google"]:
                try:
                    self._resolve("TXT", f"{sel}._domainkey.{self.domain}")
                    dkim.append(sel)
                except:
                    pass
            tech["dkim"] = dkim
            try:
                tech["dmarc"] = [
                    str(r) for r in self._resolve("TXT", f"_dmarc.{self.domain}")
                ]
            except:
                tech["dmarc"] = []
            self._log(f"   {tech}")
            sc = 0
            if tech["dnssec"]:
                sc += 3
            if tech["spf"]:
                sc += 2
            if tech["dmarc"]:
                sc += 3
            self._set_result("technical", tech)
            max_sc = 3
            if tech["spf"] or tech["dmarc"]:
                max_sc += 5
            status = "ok" if max_sc and sc >= max_sc * 0.7 else "warning" if sc else "weak"
            self._add_score(sc, max_sc, name="technical", status=status, reason="DNSSEC y políticas de correo evaluadas; DKIM es informativo")
        except Exception as e:
            self.log_error("_check_technical_indicators", e)
            self._set_result("technical", {"error": str(e)})
            self._add_score(0, 3, name="technical", status="error", reason=str(e))

    # ---------------- SHODAN / SONAR ----------------

    def _check_shodan(self):
        self._log("🕵️ Shodan...")
        if self.offline:
            self._set_result("shodan", self._skip_remote_check("shodan", "Modo offline"))
            return
        k = os.getenv("SHODAN_API_KEY")
        if not k:
            self._set_result("shodan", {"error": "No API key", "skipped": True})
            self._mark_skipped("shodan", "No API key")
            return
        try:
            api = shodan.Shodan(k)
            ip = self._primary_ip()
            h = api.host(ip)
            info = {
                "org": h.get("org"),
                "os": h.get("os"),
                "ports": h.get("ports"),
                "vulns": list(h.get("vulns", {}).keys()),
            }
            self._set_result("shodan", info)
            self._log(f"   {info}")
            if info["vulns"]:
                self._add_blacklist_hit(
                    "Shodan",
                    "exposure",
                    "Vulnerabilidades publicadas",
                    severity="warning",
                )
            self._add_score(0, 0, category="optional", name="shodan", status="danger" if info["vulns"] else "ok", reason="Vulnerabilidades publicadas" if info["vulns"] else "Sin vulnerabilidades publicadas")
        except Exception as e:
            self._mark_skipped("shodan", str(e), report=True)
            self._set_result("shodan", {"error": str(e), "skipped": True, "report_skipped": True})
            self._add_score(0, 0, category="optional", name="shodan", status="skipped", reason=str(e))

    def _check_censys(self):
        self._log("🧭 Censys...")
        if self.offline:
            self._set_result("censys", self._skip_remote_check("censys", "Modo offline"))
            return
        token = os.getenv("CENSYS_API_TOKEN")
        if not token:
            self._set_result("censys", {"error": "No API key", "skipped": True})
            self._mark_skipped("censys", "No API key")
            return
        try:
            ip = self._primary_ip()
            headers = {
                "Authorization": f"Bearer {token}",
                "Accept": "application/vnd.censys.api.v3.host.v1+json",
            }
            organization_id = os.getenv("CENSYS_ORGANIZATION_ID")
            if organization_id:
                headers["X-Organization-ID"] = organization_id
            r = requests.get(
                CENSYS_HOST_URL.format(ip=ip),
                headers=headers,
                timeout=HTTP_TIMEOUT,
            )
            if r.status_code == 404:
                self._set_result("censys", {"ip": ip, "found": False})
                self._add_score(0, 0, category="optional", name="censys", status="not_found", reason="Host no encontrado")
                return
            r.raise_for_status()
            data = r.json()
            resource = data.get("result", {}).get("resource", {})
            services = resource.get("services") or []
            vulns = []
            for service in services:
                service_vulns = service.get("vulnerabilities") or service.get("vulns") or []
                if isinstance(service_vulns, dict):
                    vulns.extend(service_vulns.keys())
                elif isinstance(service_vulns, list):
                    vulns.extend(str(item) for item in service_vulns)
            info = {
                "ip": resource.get("ip") or ip,
                "found": True,
                "service_count": resource.get("service_count", len(services)),
                "services": [_summarize_censys_service(service) for service in services[:10]],
                "location": resource.get("location", {}),
                "autonomous_system": resource.get("autonomous_system", {}),
                "vulns": sorted(set(vulns)),
            }
            self._set_result("censys", info)
            self._log(f"   {info}")
            if info["vulns"]:
                self._add_blacklist_hit(
                    "Censys",
                    "exposure",
                    "Vulnerabilidades publicadas",
                    severity="warning",
                )
            self._add_score(0, 0, category="optional", name="censys", status="warning" if info["vulns"] else "ok", reason="Vulnerabilidades publicadas" if info["vulns"] else "Información externa consultada")
        except Exception as e:
            self._mark_skipped("censys", str(e), report=True)
            self._set_result("censys", {"error": str(e), "skipped": True, "report_skipped": True})
            self._add_score(0, 0, category="optional", name="censys", status="skipped", reason=str(e))

    def _check_netlas(self):
        self._log("🌐 Netlas...")
        if self.offline:
            self._set_result("netlas", self._skip_remote_check("netlas", "Modo offline"))
            return
        key = os.getenv("NETLAS_API_KEY")
        if not key:
            self._set_result("netlas", {"error": "No API key", "skipped": True})
            self._mark_skipped("netlas", "No API key")
            return
        try:
            r = requests.get(
                NETLAS_HOST_URL.format(host=self.domain),
                headers={"Authorization": f"Bearer {key}"},
                params={
                    "fields": "ip,ports,software,ioc,organization,domains_count,privacy,geo",
                    "source_type": "include",
                },
                timeout=HTTP_TIMEOUT,
            )
            if r.status_code == 404:
                self._set_result("netlas", {"host": self.domain, "found": False})
                self._add_score(0, 0, category="optional", name="netlas", status="not_found", reason="Host no encontrado")
                return
            if r.status_code in (402, 429):
                reason = r.text or f"HTTP {r.status_code}"
                self._set_result("netlas", {"error": reason, "skipped": True, "report_skipped": True})
                self._mark_skipped("netlas", reason, report=True)
                self._add_score(0, 0, category="optional", name="netlas", status="skipped", reason=reason)
                return
            r.raise_for_status()
            data = r.json()
            ports = data.get("ports") or []
            software = data.get("software") or []
            ioc = data.get("ioc") or []
            info = {
                "host": self.domain,
                "found": True,
                "ip": data.get("ip"),
                "organization": data.get("organization"),
                "domains_count": data.get("domains_count"),
                "ports_count": len(ports),
                "ports": [_summarize_netlas_port(port) for port in ports[:10]],
                "software_count": len(software),
                "ioc_count": len(ioc),
                "privacy": data.get("privacy", {}),
                "geo": data.get("geo", {}),
            }
            self._set_result("netlas", info)
            self._log(f"   {info}")
            if ioc:
                self._add_blacklist_hit(
                    "Netlas",
                    "ioc",
                    f"{len(ioc)} indicador(es) en Netlas",
                    severity="warning",
                )
            status = "warning" if ioc else "ok"
            reason = "Indicadores en Netlas" if ioc else "Información externa consultada"
            self._add_score(0, 0, category="optional", name="netlas", status=status, reason=reason)
        except Exception as e:
            self._mark_skipped("netlas", str(e), report=True)
            self._set_result("netlas", {"error": str(e), "skipped": True, "report_skipped": True})
            self._add_score(0, 0, category="optional", name="netlas", status="skipped", reason=str(e))

    def _check_project_sonar(self):
        self._log("🔬 Project Sonar...")
        try:
            ip = None
            try:
                ip = self._primary_ip()
            except:
                pass
            entry = self._lookup_project_sonar_entry(ip)
            if not entry:
                self._set_result("project_sonar", {"found": False})
                self._add_score(0, 0, category="optional", name="project_sonar", status="not_found", reason="Sin coincidencias locales")
                return
            self._set_result("project_sonar", entry)
            self._log(f"   {entry}")
            self._add_score(0, 0, category="optional", name="project_sonar", status="ok", reason="Coincidencia local")
        except FileNotFoundError as e:
            self._set_result("project_sonar", {"error": str(e), "skipped": True})
            self._mark_skipped("project_sonar", str(e))
        except MemoryError as e:
            self._set_result("project_sonar", {"error": str(e), "skipped": True, "report_skipped": True})
            self._mark_skipped("project_sonar", str(e), report=True)
        except Exception as e:
            self._set_result("project_sonar", {"error": str(e), "skipped": True, "report_skipped": True})
            self._mark_skipped("project_sonar", str(e), report=True)
            self._add_score(0, 0, category="optional", name="project_sonar", status="skipped", reason=str(e))

    # --------------------- SCORE -----------------------

    def _calculate_trust_score(self):
        score = calculate_trust_score(
            self.trust_score,
            self.max_score,
            self.optional_score,
            self.optional_max_score,
            self.skipped_checks,
            self.blacklist_hits,
            self.score_components,
        )
        self._set_result("trust_score", score)

    # ---------------- RICH SUMMARY ----------------

    def _score_bar(self, percentage, width=28):
        return render.score_bar(percentage, width)

    def _short_error(self, error, limit=78):
        return render.short_error(error, limit)

    def print_rich_summary(self):
        render.print_rich_summary(self.domain, self.url, self.results, show_breakdown=self.verbose)

    # ---------------- Guardar en DB ----------------

    def save_to_database(self, db_path: str):
        """Guarda los resultados actuales en la base de datos SQLite"""
        try:
            save_results(db_path, self.url, self.domain, self.results)
        except Exception as e:
            self.log_error("save_to_database", e)
            if self.verbose:
                console.print(f"[red]❌ No se pudo guardar el análisis:[/red] {e}")

    # ---------------- Consultar DB ----------------

    @staticmethod
    def query_database(db_path: str, domain: str = None, limit: int = 10):
        """Consultar análisis previos desde la base de datos SQLite"""
        return query_database(db_path, domain, limit)
