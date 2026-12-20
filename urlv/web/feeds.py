"""Listas negras, feeds de phishing y APIs de reputación de URL."""


import base64
import os
from concurrent.futures import ThreadPoolExecutor

import dns.resolver
import requests

from urlv import __version__
from urlv.web.common import (
    ENABLED_VALUES,
    FEED_TIMEOUT,
    HTTP_TIMEOUT,
    SAFE_BROWSING_URL,
    SPAMHAUS_DBL_ZONE,
    STEVENBLACK_HOSTS_URL,
    URLSCAN_SEARCH_URL,
    _escape_urlscan_query_value,
    _parse_hosts_domains,
    _summarize_urlscan_result,
)


class FeedChecksMixin:
    def _check_urlhaus(self):
        if self.offline:
            return self._skip_remote_check("urlhaus", "Modo offline")
        key = os.getenv("URLHAUS_AUTH_KEY")
        if not key:
            return self._skip_remote_check("urlhaus", "No API key")
        try:
            data = {}
            listed = False
            for candidate_url in self._reputation_urls():
                r = requests.post(
                    "https://urlhaus-api.abuse.ch/v1/url/",
                    headers={"Auth-Key": key},
                    data={"url": candidate_url},
                    timeout=HTTP_TIMEOUT,
                )
                candidate_data = r.json()
                if candidate_data.get("query_status") == "ok":
                    data, listed = candidate_data, True
                    break
                data = data or candidate_data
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
            truthy = (True, "true", "True", "yes", "1")
            for candidate_url in self._reputation_urls():
                r = requests.post(
                    "https://checkurl.phishtank.com/checkurl/",
                    data={"url": candidate_url, "format": "json"},
                    headers={"User-Agent": "urlV/phishtank-check"},
                    timeout=HTTP_TIMEOUT,
                )
                data = r.json()
                results = data.get("results", {})
                in_database = bool(results.get("in_database"))
                verified = results.get("verified") in truthy
                valid = results.get("valid") in truthy
                listed = in_database and verified and valid
                if listed:
                    break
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
            matches = [host for host in self._reputation_hosts() if host in listed_domains]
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
        queries = [f"{host}.{SPAMHAUS_DBL_ZONE}" for host in self._reputation_hosts()]
        for query in queries:
            try:
                records = self._resolve("A", query)
                refused = [record for record in records if record.startswith("127.255.255.")]
                if refused:
                    # Spamhaus error codes (public/open resolver, rate limit):
                    # the query was not answered, so this is not a clean result.
                    reason = f"Spamhaus rechazó la consulta ({refused[0]}); usa un resolver propio"
                    self._mark_skipped("spamhaus_dbl", reason, report=True)
                    return {"error": reason, "skipped": True, "report_skipped": True}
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
        sources = {
            "urlhaus": self._check_urlhaus,
            "openphish": self._check_openphish,
            "phishtank": self._check_phishtank,
            "stevenblack_hosts": self._check_stevenblack_hosts,
            "spamhaus_dbl": self._check_spamhaus_dbl,
            "urlscan": self._check_urlscan_search,
        }
        # Independent network lookups: run them side by side, keep source order.
        with ThreadPoolExecutor(max_workers=len(sources)) as pool:
            futures = {name: pool.submit(check) for name, check in sources.items()}
            results = {}
            for name, future in futures.items():
                try:
                    results[name] = future.result()
                except Exception as e:
                    self._mark_skipped(name, str(e), report=True)
                    results[name] = {"error": str(e), "skipped": True, "report_skipped": True}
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
            stats = None
            malicious = suspicious = 0
            for candidate_url in self._reputation_urls():
                url_id = base64.urlsafe_b64encode(candidate_url.encode()).decode().strip("=")
                r = requests.get(
                    f"https://www.virustotal.com/api/v3/urls/{url_id}",
                    headers={"x-apikey": key},
                    timeout=HTTP_TIMEOUT,
                )
                if r.status_code == 404:
                    continue
                r.raise_for_status()
                candidate_stats = (
                    r.json().get("data", {})
                    .get("attributes", {})
                    .get("last_analysis_stats", {})
                )
                candidate = (
                    int(candidate_stats.get("malicious", 0) or 0),
                    int(candidate_stats.get("suspicious", 0) or 0),
                )
                # Keep the worst verdict among the original and the final URL.
                if stats is None or candidate > (malicious, suspicious):
                    stats = candidate_stats
                    malicious, suspicious = candidate
            if stats is None:
                self._set_result("virustotal", {"listed": False, "status": "not_found"})
                self._add_score(0, 0, category="optional", name="virustotal", status="not_found", reason="URL no encontrada")
                return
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
                    "threatEntries": [{"url": u} for u in self._reputation_urls()],
                },
            }
            # Plain REST call: no discovery client to import or build, and the
            # key travels in a header, so it never shows up in a URL or error.
            r = requests.post(
                SAFE_BROWSING_URL,
                headers={"X-Goog-Api-Key": self.google_api_key},
                json=body,
                timeout=HTTP_TIMEOUT,
            )
            r.raise_for_status()
            resp = r.json() or {}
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
