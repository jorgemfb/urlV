"""
Trust Analyzer core.
"""

import json
import os
import sqlite3
import threading
import time
import traceback
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime
from pathlib import Path
from urllib.parse import urlparse

import dns.resolver
import requests

from urlv import __version__, render
from urlv.checks import normalize_check_result
from urlv.scoring import ScoreComponent, calculate_trust_score
from urlv.storage import (
    default_db_path,
    log_error_to_database,
    query_database,
    save_results,
)
from urlv.web.common import (
    HTTP_TIMEOUT,
    TEXT_CACHE_FILES,
    console,
)
from urlv.web.feeds import FeedChecksMixin
from urlv.web.infra import InfraChecksMixin
from urlv.web.site import SiteChecksMixin

PROJECT_ROOT = Path(__file__).resolve().parent.parent


class WebsiteTrustAnalyzer(FeedChecksMixin, SiteChecksMixin, InfraChecksMixin):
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
                console.print(f"[red]❌ No se pudo guardar el análisis:[/red] {e}")

    # ---------------- Consultar DB ----------------

    @staticmethod
    def query_database(db_path: str, domain: str = None, limit: int = 10):
        """Consultar análisis previos desde la base de datos SQLite"""
        return query_database(db_path, domain, limit)
