"""
Trust Analyzer core.
"""

import json
import os
import re
import sqlite3
import threading
import time
import traceback
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime
from urllib.parse import urlsplit, urlunsplit

import dns.resolver
import requests
from rich.markup import escape

from urlv import render
from urlv.checks import normalize_check_result, redact_secrets, redact_value
from urlv.paths import data_dir
from urlv.scoring import ScoreComponent, calculate_trust_score
from urlv.storage import (
    default_db_path,
    log_error_to_database,
    query_database,
    save_results,
)
from urlv.web.common import (
    HTTP_TIMEOUT,
    HTTP_USER_AGENT,
    MAX_REDIRECTS,
    TEXT_CACHE_FILES,
    _host_from_url,
    _hostname_candidates,
    _read_limited_body,
    console,
)
from urlv.web.feeds import FeedChecksMixin
from urlv.web.infra import InfraChecksMixin
from urlv.web.site import SiteChecksMixin

PROJECT_ROOT = data_dir()


class WebsiteTrustAnalyzer(FeedChecksMixin, SiteChecksMixin, InfraChecksMixin):
    # ---------------- ERROR LOG ----------------

    def log_error(self, method, error):
        entry = {
            "timestamp": datetime.now().isoformat(),
            "url": self.url,
            "method": method,
            "error_message": self._redact(error),
            "trace": self._redact(traceback.format_exc()),
        }
        log_error_to_database(default_db_path(PROJECT_ROOT), entry)
        if getattr(self, "verbose", False):
            console.print(f"[red]❌ Error {method}: {escape(self._redact(error))}[/red]")

    def _redact(self, text):
        return redact_secrets(text, (getattr(self, "google_api_key", None),))

    def __init__(self, url, api_key=None, verbose=False, force_virustotal=False, offline=False):
        url = url.strip()
        if not re.match(r"(?i)^https?://", url):
            url = f"https://{url}"
        parsed = urlsplit(url)
        hostname = (parsed.hostname or "").lower().rstrip(".")
        if not hostname:
            raise ValueError(f"URL sin host válido: {url}")
        port = parsed.port  # raises ValueError on a malformed port
        scheme = parsed.scheme.lower()
        # Rebuild the URL without userinfo: credentials must never reach the
        # database, the reports or third-party APIs.
        netloc = f"[{hostname}]" if ":" in hostname else hostname
        if port:
            netloc += f":{port}"
        self.url = urlunsplit((scheme, netloc, parsed.path, parsed.query, parsed.fragment))
        self.hostname = hostname
        self.tls_port = port if (port and scheme == "https") else 443
        self.domain = hostname[4:] if hostname.startswith("www.") else hostname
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
        value = redact_value(value, (self.google_api_key,))
        with self._state_lock:
            self.results[key] = normalize_check_result(key, value)

    def _add_score(self, score=0, max_score=0, category="core", name=None, status="ok", reason=""):
        reason = self._redact(reason)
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
            self.skipped_checks.append({"check": check, "reason": self._redact(reason)})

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

    def _reputation_urls(self):
        """Original URL plus the final URL after redirects, once it is known.

        Only peeks at the cached response; analyze() makes sure the page has
        been fetched before the reputation checks run.
        """
        urls = [self.url]
        final = getattr(self._http_response, "url", None)
        if isinstance(final, str) and final and final.rstrip("/") != self.url.rstrip("/"):
            urls.append(final)
        return urls

    def _reputation_hosts(self):
        hosts = _hostname_candidates(self.domain)
        for url in self._reputation_urls()[1:]:
            final_host = _host_from_url(url)
            if final_host:
                for candidate in _hostname_candidates(final_host):
                    if candidate not in hosts:
                        hosts.append(candidate)
        return hosts

    def _url_variants(self):
        variants = set()
        for url in self._reputation_urls():
            variants.add(url)
            variants.add(url.rstrip("/"))
            variants.add(url.rstrip("/") + "/")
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
                session.max_redirects = MAX_REDIRECTS
                session.headers.update({"User-Agent": HTTP_USER_AGENT})
                response = session.get(
                    self.url,
                    timeout=HTTP_TIMEOUT,
                    allow_redirects=True,
                    verify=True,
                    stream=True,
                )
                body, truncated = _read_limited_body(response)
                # Hand the capped body to requests so .text/.content keep working.
                response._content = body
                response._content_consumed = True
                response.body_truncated = truncated
                self._http_response = response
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









    def _skip_remote_check(self, check, reason, report=False):
        self._mark_skipped(check, reason, report=report)
        return {"error": reason, "skipped": True, "report_skipped": report}

    # ---------------- ANALYZE ----------------

    def analyze(self):
        console.print(f"🔍 Analizando: [cyan]{escape(self.url)}[/cyan]")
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
            self._check_virustotal,
        ]
        # These also look up the final URL after redirects, so they wait for
        # the page fetch (shared and cached) before running.
        needs_final_url = {"_check_phishing_api", "_check_blacklists", "_check_virustotal"}

        def after_fetch(check):
            try:
                self._fetch_url()
            except Exception:
                pass
            check()

        with ThreadPoolExecutor(max_workers=len(checks)) as ex:
            futures = {}
            for c in checks:
                name = getattr(c, "__name__", "check")
                if name in needs_final_url:
                    futures[ex.submit(after_fetch, c)] = name
                else:
                    futures[ex.submit(c)] = name
            for f in as_completed(futures):
                try:
                    f.result()
                except Exception as e:
                    self.log_error(futures[f], e)
        self._calculate_trust_score()
        return self.results

    # ---------------- SSL ----------------


    # ---------------- WHOIS ----------------


    # ---------------- SAFE BROWSING ----------------


    # ---------------- REDIRECCIONES ----------------


    # ---------------- HEADERS ----------------


    # ---------------- CONTENIDO ----------------


    # ---------------- REPUTACIÓN ----------------


    # ---------------- TECHNICAL ----------------


    # ---------------- SHODAN / SONAR ----------------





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
                console.print(f"[red]❌ No se pudo guardar el análisis:[/red] {escape(str(e))}")

    # ---------------- Consultar DB ----------------

    @staticmethod
    def query_database(db_path: str, domain: str = None, limit: int = 10):
        """Consultar análisis previos desde la base de datos SQLite"""
        return query_database(db_path, domain, limit)
