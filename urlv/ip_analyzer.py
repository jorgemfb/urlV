"""IP trust and activity analysis."""

from __future__ import annotations

import ipaddress
import json
import os
import re
import shutil
import socket
import subprocess
from collections import Counter
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import requests
import shodan

from urlv.analyzer import CENSYS_HOST_URL, HTTP_TIMEOUT, NETLAS_HOST_URL


ABUSEIPDB_CHECK_URL = "https://api.abuseipdb.com/api/v2/check"
IP_API_URL = "http://ip-api.com/json/{ip}"
SEARCH_BOT_HINTS = {
    "applebot": "Applebot",
    "baiduspider": "Baiduspider",
    "bingbot": "Bingbot",
    "duckduckbot": "DuckDuckBot",
    "googlebot": "Googlebot",
    "msnbot": "Bingbot",
    "petalbot": "PetalBot",
    "slurp": "Yahoo Slurp",
    "yandexbot": "YandexBot",
}
HOSTING_HINTS = (
    "amazon",
    "aws",
    "azure",
    "cloudflare",
    "datacenter",
    "digitalocean",
    "google cloud",
    "hetzner",
    "hosting",
    "linode",
    "microsoft",
    "ovh",
    "server",
    "vps",
)
ABUSE_CATEGORIES = {
    3: "fraude",
    4: "ddos",
    9: "open-proxy",
    10: "spam",
    11: "email-spam",
    12: "blog-spam",
    14: "port-scan",
    15: "hacking",
    16: "sql-injection",
    18: "brute-force",
    19: "web-attack",
    20: "exploited-host",
    21: "web-spam",
    22: "ssh",
    23: "iot-targeted",
}
SCANNER_CATEGORIES = {14, 15, 16, 18, 19, 20, 22, 23}
SPAM_CATEGORIES = {10, 11, 12, 21}
MAX_LOG_FILES = 200
MAX_LOG_LINES_PER_FILE = 200_000
LOG_SUFFIXES = {".log", ".txt", ".access", ".error", ".out", ".json", ".jsonl"}
HTTP_REQUEST_RE = re.compile(r'"(?P<method>[A-Z]{3,10})\s+(?P<path>\S+)\s+HTTP/[0-9.]+"\s+(?P<status>\d{3})')
USER_AGENT_RE = re.compile(r'"[^"]*"\s+"(?P<agent>[^"]*)"\s*$')
ISO_TS_RE = re.compile(r"\d{4}-\d{2}-\d{2}[T ][0-9:.+-]{8,}")
APACHE_TS_RE = re.compile(r"\[(?P<ts>\d{2}/[A-Za-z]{3}/\d{4}:[^\]]+)\]")
SUSPICIOUS_PATH_HINTS = (
    "/.env",
    "/admin",
    "/cgi-bin",
    "/phpmyadmin",
    "/wp-admin",
    "/wp-login.php",
    "/xmlrpc.php",
    "backup",
    "config",
    "shell",
)
SCAN_HINTS = (
    "nmap",
    "masscan",
    "zgrab",
    "nikto",
    "sqlmap",
    "dirbuster",
    "gobuster",
    "wpscan",
    "acunetix",
    "nessus",
)
SSH_FAILURE_HINTS = (
    "failed password",
    "invalid user",
    "authentication failure",
    "maximum authentication attempts",
)
LOCAL_AUDIT_TIMEOUT = 15
LOCAL_AUDIT_MAX_OUTPUT = 6000
NMAP_PORT_RE = re.compile(r"^(?P<port>\d+)/(tcp|udp)\s+(?P<state>\S+)\s+(?P<service>\S+)")


@dataclass
class IPScoreComponent:
    name: str
    score: int
    max: int
    status: str
    reason: str

    def as_dict(self) -> dict[str, Any]:
        return asdict(self)


class IPTrustAnalyzer:
    """Analyze one IP address without changing the URL analysis path."""

    def __init__(
        self,
        ip: str,
        *,
        verbose: bool = False,
        offline: bool = False,
        logs_dir: str | Path | None = None,
        archive_logs: bool = True,
    ):
        self.raw_ip = ip.strip()
        self.verbose = verbose
        self.offline = offline
        self.address = ipaddress.ip_address(self.raw_ip)
        self.ip = str(self.address)
        self.logs_dir = Path(logs_dir) if logs_dir is not None else Path(__file__).resolve().parent.parent / "scan"
        self.archive_logs = archive_logs
        self._audited_log_files: list[Path] = []
        self.results: dict[str, Any] = {"ip": self.ip, "analysis_type": "ip"}
        self.skipped_checks: list[dict[str, str]] = []
        self.reputation_hits: list[dict[str, str]] = []
        self.components: list[IPScoreComponent] = []

    def analyze(self) -> dict[str, Any]:
        self._check_ip_properties()
        self._check_reverse_dns()
        self._check_geolocation()
        self._check_abuseipdb()
        self._check_shodan()
        self._check_censys()
        self._check_netlas()
        self._run_local_audit()
        self._analyze_logs()
        self._archive_audited_logs()
        self._classify_activity()
        self._build_conclusions()
        self._calculate_score()
        self._build_scan_report()
        return self.results

    def _log(self, message: str) -> None:
        if self.verbose:
            print(message)

    def _mark_skipped(self, check: str, reason: str) -> dict[str, Any]:
        self.skipped_checks.append({"check": check, "reason": reason})
        return {"skipped": True, "error": reason}

    def _add_component(self, name: str, score: int, max_score: int, status: str, reason: str) -> None:
        self.components.append(IPScoreComponent(name, max(0, score), max_score, status, reason))

    def _add_hit(self, source: str, category: str, detail: str, severity: str) -> None:
        hit = {"source": source, "category": category, "detail": detail, "severity": severity}
        if hit not in self.reputation_hits:
            self.reputation_hits.append(hit)

    def _check_ip_properties(self) -> None:
        properties = {
            "version": self.address.version,
            "is_global": self.address.is_global,
            "is_private": self.address.is_private,
            "is_loopback": self.address.is_loopback,
            "is_reserved": self.address.is_reserved,
            "is_multicast": self.address.is_multicast,
        }
        self.results["properties"] = properties
        if self.address.is_global:
            self._add_component("address", 10, 10, "ok", "IP publica enrutable")
        else:
            self._add_component("address", 0, 10, "warning", "IP no publica; no representa actividad externa real")

    def _check_reverse_dns(self) -> None:
        try:
            hostname, aliases, _addresses = socket.gethostbyaddr(self.ip)
            self.results["reverse_dns"] = {"hostname": hostname, "aliases": aliases[:5]}
            self._add_component("identity", 8, 10, "ok", "Reverse DNS disponible")
        except Exception as exc:
            self.results["reverse_dns"] = {"hostname": None, "aliases": [], "error": str(exc)}
            self._add_component("identity", 4, 10, "warning", "Sin reverse DNS verificable")

    def _check_geolocation(self) -> None:
        if self.offline:
            self.results["geolocation"] = self._mark_skipped("geolocation", "Modo offline")
            return
        try:
            response = requests.get(
                IP_API_URL.format(ip=self.ip),
                params={
                    "fields": (
                        "status,message,country,countryCode,regionName,city,lat,lon,"
                        "isp,org,as,asname,proxy,hosting,mobile,query,reverse"
                    )
                },
                timeout=HTTP_TIMEOUT,
            )
            response.raise_for_status()
            data = response.json()
            if data.get("status") == "fail":
                self.results["geolocation"] = {"error": data.get("message", "No disponible"), "skipped": True}
                self._mark_skipped("geolocation", data.get("message", "No disponible"))
                return
            self.results["geolocation"] = {
                "country": data.get("country"),
                "country_code": data.get("countryCode"),
                "region": data.get("regionName"),
                "city": data.get("city"),
                "lat": data.get("lat"),
                "lon": data.get("lon"),
                "isp": data.get("isp"),
                "org": data.get("org"),
                "as": data.get("as"),
                "as_name": data.get("asname"),
                "proxy": data.get("proxy"),
                "hosting": data.get("hosting"),
                "mobile": data.get("mobile"),
                "reverse": data.get("reverse"),
            }
            penalty = 4 if data.get("proxy") else 2 if data.get("hosting") else 0
            status = "warning" if penalty else "ok"
            reason = "Proxy detectado" if data.get("proxy") else "Infraestructura hosting" if data.get("hosting") else "Geolocalizacion disponible"
            self._add_component("geolocation", 10 - penalty, 10, status, reason)
        except Exception as exc:
            self.results["geolocation"] = self._mark_skipped("geolocation", str(exc))

    def _check_abuseipdb(self) -> None:
        if self.offline:
            self.results["abuseipdb"] = self._mark_skipped("abuseipdb", "Modo offline")
            return
        key = os.getenv("ABUSEIPDB_API_KEY")
        if not key:
            self.results["abuseipdb"] = self._mark_skipped("abuseipdb", "No API key")
            return
        try:
            response = requests.get(
                ABUSEIPDB_CHECK_URL,
                headers={"Key": key, "Accept": "application/json"},
                params={"ipAddress": self.ip, "maxAgeInDays": 90, "verbose": ""},
                timeout=HTTP_TIMEOUT,
            )
            response.raise_for_status()
            data = response.json().get("data", {})
            reports = data.get("reports") or []
            categories = sorted({int(cat) for report in reports for cat in report.get("categories", [])})
            score = int(data.get("abuseConfidenceScore") or 0)
            self.results["abuseipdb"] = {
                "abuse_confidence_score": score,
                "total_reports": data.get("totalReports", 0),
                "usage_type": data.get("usageType"),
                "isp": data.get("isp"),
                "domain": data.get("domain"),
                "hostnames": data.get("hostnames") or [],
                "last_reported_at": data.get("lastReportedAt"),
                "categories": [ABUSE_CATEGORIES.get(cat, str(cat)) for cat in categories],
                "recent_reports": [
                    {
                        "reported_at": report.get("reportedAt"),
                        "categories": [ABUSE_CATEGORIES.get(int(cat), str(cat)) for cat in report.get("categories", [])],
                    }
                    for report in reports[:5]
                ],
            }
            if score >= 75:
                self._add_hit("AbuseIPDB", "abuse", f"confianza abuso {score}/100", "critical")
                self._add_component("abuseipdb", 0, 40, "danger", "Reputacion de abuso alta")
            elif score >= 25:
                self._add_hit("AbuseIPDB", "abuse", f"confianza abuso {score}/100", "warning")
                self._add_component("abuseipdb", 20, 40, "warning", "Reportes de abuso moderados")
            else:
                self._add_component("abuseipdb", 40, 40, "ok", "Sin reputacion negativa fuerte")
        except Exception as exc:
            self.results["abuseipdb"] = self._mark_skipped("abuseipdb", str(exc))

    def _check_shodan(self) -> None:
        if self.offline:
            self.results["shodan"] = self._mark_skipped("shodan", "Modo offline")
            return
        key = os.getenv("SHODAN_API_KEY")
        if not key:
            self.results["shodan"] = self._mark_skipped("shodan", "No API key")
            return
        try:
            host = shodan.Shodan(key).host(self.ip)
            vulns = list((host.get("vulns") or {}).keys())
            self.results["shodan"] = {
                "org": host.get("org"),
                "os": host.get("os"),
                "isp": host.get("isp"),
                "asn": host.get("asn"),
                "ports": host.get("ports") or [],
                "vulns": vulns,
                "tags": host.get("tags") or [],
            }
            if vulns:
                self._add_hit("Shodan", "exposure", "Vulnerabilidades publicadas", "warning")
        except Exception as exc:
            self.results["shodan"] = self._mark_skipped("shodan", str(exc))

    def _check_censys(self) -> None:
        if self.offline:
            self.results["censys"] = self._mark_skipped("censys", "Modo offline")
            return
        token = os.getenv("CENSYS_API_TOKEN")
        if not token:
            self.results["censys"] = self._mark_skipped("censys", "No API key")
            return
        try:
            headers = {
                "Authorization": f"Bearer {token}",
                "Accept": "application/vnd.censys.api.v3.host.v1+json",
            }
            organization_id = os.getenv("CENSYS_ORGANIZATION_ID")
            if organization_id:
                headers["X-Organization-ID"] = organization_id
            response = requests.get(CENSYS_HOST_URL.format(ip=self.ip), headers=headers, timeout=HTTP_TIMEOUT)
            if response.status_code == 404:
                self.results["censys"] = {"found": False}
                return
            response.raise_for_status()
            resource = response.json().get("result", {}).get("resource", {})
            services = resource.get("services") or []
            vulns: list[str] = []
            for service in services:
                service_vulns = service.get("vulnerabilities") or service.get("vulns") or []
                if isinstance(service_vulns, dict):
                    vulns.extend(service_vulns.keys())
                elif isinstance(service_vulns, list):
                    vulns.extend(str(item) for item in service_vulns)
            self.results["censys"] = {
                "found": True,
                "service_count": resource.get("service_count", len(services)),
                "services": [
                    {
                        "port": service.get("port"),
                        "protocol": service.get("protocol"),
                        "service_name": service.get("service_name"),
                    }
                    for service in services[:10]
                ],
                "location": resource.get("location", {}),
                "autonomous_system": resource.get("autonomous_system", {}),
                "vulns": sorted(set(vulns)),
            }
            if vulns:
                self._add_hit("Censys", "exposure", "Vulnerabilidades publicadas", "warning")
        except Exception as exc:
            self.results["censys"] = self._mark_skipped("censys", str(exc))

    def _check_netlas(self) -> None:
        if self.offline:
            self.results["netlas"] = self._mark_skipped("netlas", "Modo offline")
            return
        key = os.getenv("NETLAS_API_KEY")
        if not key:
            self.results["netlas"] = self._mark_skipped("netlas", "No API key")
            return
        try:
            response = requests.get(
                NETLAS_HOST_URL.format(host=self.ip),
                headers={"Authorization": f"Bearer {key}"},
                params={"fields": "ip,ports,software,ioc,organization,privacy,geo", "source_type": "include"},
                timeout=HTTP_TIMEOUT,
            )
            if response.status_code == 404:
                self.results["netlas"] = {"found": False}
                return
            response.raise_for_status()
            data = response.json()
            ports = data.get("ports") or []
            ioc = data.get("ioc") or []
            self.results["netlas"] = {
                "found": True,
                "organization": data.get("organization"),
                "ports_count": len(ports),
                "ports": [
                    {
                        "port": port.get("port"),
                        "protocol": port.get("protocol"),
                        "application_protocol": port.get("prot7"),
                    }
                    for port in ports[:10]
                ],
                "software_count": len(data.get("software") or []),
                "ioc_count": len(ioc),
                "privacy": data.get("privacy", {}),
                "geo": data.get("geo", {}),
            }
            if ioc:
                self._add_hit("Netlas", "ioc", f"{len(ioc)} indicador(es)", "warning")
        except Exception as exc:
            self.results["netlas"] = self._mark_skipped("netlas", str(exc))

    def _run_local_audit(self) -> None:
        tools = {
            "whois": shutil.which("whois"),
            "dig": shutil.which("dig"),
            "ping": shutil.which("ping"),
            "tracepath": shutil.which("tracepath"),
            "traceroute": shutil.which("traceroute"),
            "nmap": shutil.which("nmap"),
        }
        audit: dict[str, Any] = {
            "tools_available": {name: bool(path) for name, path in tools.items()},
            "commands": {},
            "summary": {},
        }
        if self.offline:
            audit["skipped"] = True
            audit["error"] = "Modo offline"
            self.results["local_audit"] = audit
            self._add_component("local_audit", 0, 0, "skipped", "Auditoria local omitida por modo offline")
            return

        if tools["whois"]:
            audit["commands"]["whois"] = _run_command([tools["whois"], self.ip])
        if tools["dig"]:
            audit["commands"]["dig_reverse"] = _run_command([tools["dig"], "+short", "-x", self.ip])
        if tools["ping"]:
            audit["commands"]["ping"] = _run_command([tools["ping"], "-c", "2", "-W", "1", self.ip], timeout=6)
        route_tool = tools["tracepath"] or tools["traceroute"]
        if route_tool:
            command = [route_tool, "-m", "8", self.ip] if Path(route_tool).name == "tracepath" else [route_tool, "-m", "8", "-w", "1", self.ip]
            audit["commands"]["route"] = _run_command(command, timeout=12)
        if tools["nmap"]:
            audit["commands"]["nmap_top_ports"] = _run_command(
                [
                    tools["nmap"],
                    "-Pn",
                    "-T2",
                    "--top-ports",
                    "20",
                    "--max-retries",
                    "1",
                    "--host-timeout",
                    "15s",
                    self.ip,
                ],
                timeout=20,
            )

        audit["summary"] = _summarize_local_audit(audit["commands"])
        self.results["local_audit"] = audit
        open_ports = audit["summary"].get("open_ports") or []
        status = "warning" if open_ports else "ok"
        reason = f"{len(open_ports)} puerto(s) abierto(s) detectado(s)" if open_ports else "Auditoria local ejecutada"
        self._add_component("local_audit", 0, 0, "warning" if open_ports else status, reason)

    def _analyze_logs(self) -> None:
        if not self.logs_dir.exists():
            self.results["logs"] = {
                "skipped": True,
                "error": f"No existe {self.logs_dir}",
                "logs_dir": str(self.logs_dir),
            }
            return
        if not self.logs_dir.is_dir():
            self.results["logs"] = {
                "skipped": True,
                "error": f"No es un directorio: {self.logs_dir}",
                "logs_dir": str(self.logs_dir),
            }
            return

        files_scanned = 0
        files_with_matches: set[str] = set()
        total_lines_scanned = 0
        matched_lines = 0
        methods: Counter[str] = Counter()
        statuses: Counter[str] = Counter()
        paths: Counter[str] = Counter()
        agents: Counter[str] = Counter()
        signals: Counter[str] = Counter()
        betty_services: Counter[str] = Counter()
        betty_event_types: Counter[str] = Counter()
        betty_actions: Counter[str] = Counter()
        betty_severities: Counter[str] = Counter()
        betty_sources: Counter[str] = Counter()
        betty_ports: Counter[str] = Counter()
        betty_events = 0
        samples: list[dict[str, Any]] = []
        first_seen: str | None = None
        last_seen: str | None = None

        for log_file in self._iter_log_files():
            self._audited_log_files.append(log_file)
            files_scanned += 1
            dossier_events = self._summarize_dossier_file(log_file)
            if dossier_events:
                rel_file = str(log_file.relative_to(self.logs_dir))
                files_with_matches.add(rel_file)
                betty_events += len(dossier_events)
                matched_lines += len(dossier_events)
                for event in dossier_events:
                    if event.get("timestamp"):
                        first_seen = _min_timestamp(first_seen, event["timestamp"])
                        last_seen = _max_timestamp(last_seen, event["timestamp"])
                    if event.get("method"):
                        methods[event["method"]] += 1
                    if event.get("status"):
                        statuses[event["status"]] += 1
                    if event.get("path"):
                        paths[event["path"]] += 1
                    if event.get("user_agent"):
                        agents[event["user_agent"]] += 1
                    if event.get("service"):
                        betty_services[event["service"]] += 1
                    if event.get("event_type"):
                        betty_event_types[event["event_type"]] += 1
                    if event.get("decision"):
                        betty_actions[event["decision"]] += 1
                    if event.get("severity"):
                        betty_severities[event["severity"]] += 1
                    if event.get("source_kind"):
                        betty_sources[event["source_kind"]] += 1
                    if event.get("local_port"):
                        betty_ports[str(event["local_port"])] += 1
                    for signal in event.get("signals", []):
                        signals[signal] += 1
                    if len(samples) < 10:
                        samples.append(event)
                continue
            line_count = 0
            try:
                with log_file.open("r", encoding="utf-8", errors="replace") as handle:
                    for line_no, line in enumerate(handle, start=1):
                        line_count += 1
                        total_lines_scanned += 1
                        if line_count > MAX_LOG_LINES_PER_FILE:
                            break
                        if self.ip not in line:
                            continue
                        matched_lines += 1
                        rel_file = str(log_file.relative_to(self.logs_dir))
                        files_with_matches.add(rel_file)
                        event = self._summarize_log_line(line, rel_file, line_no)
                        if event.get("timestamp"):
                            first_seen = _min_timestamp(first_seen, event["timestamp"])
                            last_seen = _max_timestamp(last_seen, event["timestamp"])
                        if event.get("method"):
                            methods[event["method"]] += 1
                        if event.get("status"):
                            statuses[event["status"]] += 1
                        if event.get("path"):
                            paths[event["path"]] += 1
                        if event.get("user_agent"):
                            agents[event["user_agent"]] += 1
                        for signal in event.get("signals", []):
                            signals[signal] += 1
                        if len(samples) < 10:
                            samples.append(event)
            except OSError as exc:
                signals[f"error leyendo {log_file.name}: {exc}"] += 1

        log_summary = {
            "logs_dir": str(self.logs_dir),
            "files_scanned": files_scanned,
            "files_with_matches": sorted(files_with_matches),
            "total_lines_scanned": total_lines_scanned,
            "matched_lines": matched_lines,
            "first_seen": first_seen,
            "last_seen": last_seen,
            "methods": dict(methods.most_common(10)),
            "statuses": dict(statuses.most_common(10)),
            "top_paths": dict(paths.most_common(10)),
            "top_user_agents": dict(agents.most_common(10)),
            "signals": dict(signals.most_common(20)),
            "samples": samples,
            "betty_activity": {
                "matched_events": betty_events,
                "services": dict(betty_services.most_common(10)),
                "event_types": dict(betty_event_types.most_common(10)),
                "decisions": dict(betty_actions.most_common(10)),
                "severities": dict(betty_severities.most_common(10)),
                "sources": dict(betty_sources.most_common(10)),
                "local_ports": dict(betty_ports.most_common(10)),
            },
        }
        self.results["logs"] = log_summary
        if matched_lines:
            self._add_component("logs", max(0, 20 - min(20, signals.get("attack_path", 0) * 4 + signals.get("ssh_bruteforce", 0) * 5 + signals.get("scanner_tool", 0) * 4)), 20, "warning" if signals else "ok", f"{matched_lines} evento(s) en logs")
        else:
            self._add_component("logs", 10, 20, "not_found", "Sin eventos de esa IP en logs locales")

    def _iter_log_files(self) -> list[Path]:
        archive_root = (self.logs_dir / "archive").resolve()
        files = [
            path
            for path in self.logs_dir.rglob("*")
            if path.is_file()
            and not path.name.startswith(".")
            and archive_root not in path.resolve().parents
            and (path.suffix.lower() in LOG_SUFFIXES or "log" in path.name.lower())
        ]
        return sorted(files, key=lambda path: str(path))[:MAX_LOG_FILES]

    def _summarize_dossier_file(self, path: Path) -> list[dict[str, Any]]:
        if path.suffix.lower() not in {".json", ".jsonl"}:
            return []
        events: list[dict[str, Any]] = []
        try:
            payloads = _load_json_payloads(path)
        except (OSError, json.JSONDecodeError):
            return []
        rel_file = str(path.relative_to(self.logs_dir))
        for payload in payloads:
            for incident in _iter_incidents(payload):
                attacker = incident.get("attacker") or {}
                incident_ip = str(attacker.get("ip") or "")
                incident_events = incident.get("events") or []
                incident_matches = incident_ip == self.ip
                event_matches = [
                    event
                    for event in incident_events
                    if str((event.get("network") or {}).get("remote_ip") or "") == self.ip
                    or self.ip in str((event.get("suspicious_log_line") or {}).get("line_redacted") or "")
                ]
                if not incident_matches and not event_matches:
                    continue
                selected_events = event_matches or incident_events or [{}]
                for event in selected_events:
                    summarized = self._summarize_dossier_event(rel_file, incident, event)
                    events.append(summarized)
        return events

    def _summarize_dossier_event(self, file_name: str, incident: dict[str, Any], event: dict[str, Any]) -> dict[str, Any]:
        service = event.get("service") or incident.get("service") or {}
        decision = incident.get("decision") or {}
        network = event.get("network") or {}
        log_line = event.get("suspicious_log_line") or {}
        raw_line = str(log_line.get("line_redacted") or "")
        parsed_line = self._summarize_log_line(raw_line, file_name, int(log_line.get("line_number") or 0))
        event_type = event.get("event_type") or incident.get("event_type")
        signals = list(parsed_line.get("signals", []))
        if event_type == "unexpected_process":
            signals.append("unexpected_process")
        if incident.get("score", 0) >= 80:
            signals.append("high_skynet_score")
        return {
            "file": file_name,
            "line": log_line.get("line_number"),
            "timestamp": event.get("observed_at") or incident.get("created_at") or incident.get("updated_at"),
            "raw": raw_line[:500],
            "method": parsed_line.get("method"),
            "path": parsed_line.get("path"),
            "status": parsed_line.get("status"),
            "user_agent": parsed_line.get("user_agent"),
            "signals": sorted(set(signals)),
            "incident_id": incident.get("incident_id"),
            "event_id": event.get("event_id"),
            "event_type": event_type,
            "source_kind": event.get("source_kind"),
            "severity": incident.get("severity") or event.get("severity"),
            "score": incident.get("score"),
            "decision": decision.get("action"),
            "service": _service_label(service),
            "service_domain": service.get("domain"),
            "service_container": service.get("container"),
            "local_port": network.get("local_port"),
            "remote_port": network.get("remote_port"),
            "protocol": network.get("protocol"),
        }

    def _archive_audited_logs(self) -> None:
        logs = self.results.get("logs")
        if not self.archive_logs or not isinstance(logs, dict) or logs.get("skipped"):
            return
        if not self._audited_log_files:
            logs["archive"] = {
                "enabled": True,
                "files_archived": 0,
                "archive_dir": None,
                "errors": [],
            }
            return

        archive_dir = self.logs_dir / "archive" / datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        archived: list[str] = []
        errors: list[dict[str, str]] = []
        for source in self._audited_log_files:
            try:
                if not source.exists():
                    errors.append({"file": str(source), "error": "archivo no encontrado al archivar"})
                    continue
                relative = source.relative_to(self.logs_dir)
                destination = _unique_archive_path(archive_dir / relative)
                destination.parent.mkdir(parents=True, exist_ok=True)
                source.rename(destination)
                archived.append(str(destination.relative_to(self.logs_dir)))
            except OSError as exc:
                errors.append({"file": str(source), "error": str(exc)})
            except ValueError as exc:
                errors.append({"file": str(source), "error": str(exc)})

        logs["archive"] = {
            "enabled": True,
            "files_archived": len(archived),
            "archive_dir": str(archive_dir),
            "archived_files": archived,
            "errors": errors,
        }

    def _summarize_log_line(self, line: str, file_name: str, line_no: int) -> dict[str, Any]:
        event: dict[str, Any] = {
            "file": file_name,
            "line": line_no,
            "timestamp": _extract_timestamp(line),
            "raw": line.strip()[:500],
            "signals": [],
        }
        request_match = HTTP_REQUEST_RE.search(line)
        if request_match:
            event["method"] = request_match.group("method")
            event["path"] = request_match.group("path")
            event["status"] = request_match.group("status")
        agent_match = USER_AGENT_RE.search(line)
        if agent_match:
            event["user_agent"] = agent_match.group("agent")[:180]

        lowered = line.lower()
        path = str(event.get("path", "")).lower()
        agent = str(event.get("user_agent", "")).lower()
        if any(hint in lowered for hint in SSH_FAILURE_HINTS):
            event["signals"].append("ssh_bruteforce")
        if any(hint in path for hint in SUSPICIOUS_PATH_HINTS):
            event["signals"].append("attack_path")
        if any(hint in agent or hint in lowered for hint in SCAN_HINTS):
            event["signals"].append("scanner_tool")
        if any(hint in agent for hint in SEARCH_BOT_HINTS):
            event["signals"].append("indexing_bot")
        if event.get("status") in {"401", "403", "404"}:
            event["signals"].append("failed_or_missing_resource")
        if event.get("status", "").startswith("5"):
            event["signals"].append("server_error")
        return event

    def _classify_activity(self) -> None:
        abuse = self.results.get("abuseipdb", {})
        geolocation = self.results.get("geolocation", {})
        reverse = self.results.get("reverse_dns", {})
        shodan_info = self.results.get("shodan", {})
        censys_info = self.results.get("censys", {})
        netlas_info = self.results.get("netlas", {})
        logs_info = self.results.get("logs", {})
        local_audit = self.results.get("local_audit", {})
        text_blob = " ".join(
            str(value).lower()
            for value in [
                reverse.get("hostname"),
                geolocation.get("reverse"),
                geolocation.get("org"),
                geolocation.get("isp"),
                shodan_info.get("org"),
                shodan_info.get("isp"),
                netlas_info.get("organization"),
            ]
        )
        bot_name = next((name for hint, name in SEARCH_BOT_HINTS.items() if hint in text_blob), None)
        categories = set(abuse.get("categories") or [])
        ports = set(shodan_info.get("ports") or [])
        ports.update(port.get("port") for port in local_audit.get("summary", {}).get("open_ports") or [] if port.get("port"))
        ports.update(service.get("port") for service in censys_info.get("services") or [] if service.get("port"))
        ports.update(port.get("port") for port in netlas_info.get("ports") or [] if port.get("port"))
        vulns = (shodan_info.get("vulns") or []) + (censys_info.get("vulns") or [])
        log_signals = set((logs_info.get("signals") or {}).keys())
        has_external_context = any(
            isinstance(result, dict) and result and not result.get("skipped")
            for result in (abuse, geolocation, shodan_info, censys_info, netlas_info)
        )

        signals: list[str] = []
        activity_type = "unknown"
        actor_type = "unknown"
        confidence = "low"
        intent = "No se puede inferir intencion real solo con la IP; se reporta actividad observable."

        if {"ssh_bruteforce", "attack_path", "scanner_tool"}.intersection(log_signals):
            actor_type = "bot_or_compromised_host"
            activity_type = "scanner_or_attacker"
            confidence = "high"
            intent = "Los logs locales muestran patrones compatibles con escaneo, fuerza bruta o busqueda de superficies vulnerables."
            signals.append("logs locales con actividad de ataque/escaneo")
        elif "indexing_bot" in log_signals or bot_name:
            actor_type = "bot"
            activity_type = "indexing_bot"
            confidence = "medium"
            bot_label = bot_name or "user-agent conocido"
            intent = f"Probable bot de indexado ({bot_label}) si el reverse DNS/user-agent pertenece realmente al operador."
            signals.append(f"senales compatibles con bot de indexado: {bot_label}")
        elif categories.intersection({ABUSE_CATEGORIES[c] for c in SCANNER_CATEGORIES if c in ABUSE_CATEGORIES}):
            actor_type = "bot_or_compromised_host"
            activity_type = "scanner_or_attacker"
            confidence = "high"
            intent = "Reportes externos apuntan a escaneo, fuerza bruta, explotacion o ataques web."
            signals.append("categorias de abuso compatibles con escaneo/ataque")
        elif categories.intersection({ABUSE_CATEGORIES[c] for c in SPAM_CATEGORIES if c in ABUSE_CATEGORIES}):
            actor_type = "bot_or_abusive_service"
            activity_type = "spam_or_abuse"
            confidence = "medium"
            intent = "Reportes externos apuntan a spam o abuso de contenido."
            signals.append("categorias de abuso compatibles con spam")
        elif geolocation.get("hosting") or any(hint in text_blob for hint in HOSTING_HINTS):
            actor_type = "infrastructure_or_bot"
            activity_type = "hosted_infrastructure"
            confidence = "medium"
            intent = "IP de hosting/infraestructura; puede ser servidor legitimo, bot, proxy o host comprometido."
            signals.append("ASN/ISP/organizacion parecen infraestructura")
        elif has_external_context and (
            geolocation.get("mobile") or (self.address.is_global and not ports and not self.reputation_hits)
        ):
            actor_type = "likely_human_or_residential"
            activity_type = "residential_client"
            confidence = "low"
            intent = "Parece cliente residencial o movil sin abuso observado; la intencion no es atribuible."
            signals.append("sin abuso ni servicios expuestos observados")

        if vulns:
            signals.append(f"{len(vulns)} vulnerabilidad(es) publicadas")
        if len(ports) >= 8:
            signals.append(f"{len(ports)} puertos observados")
        elif local_audit.get("summary", {}).get("open_ports"):
            signals.append(f"{len(local_audit['summary']['open_ports'])} puerto(s) abierto(s) en auditoria local")
        if geolocation.get("proxy"):
            signals.append("proxy/vpn detectado")
        if logs_info.get("matched_lines"):
            signals.append(f"{logs_info.get('matched_lines')} evento(s) en logs locales")

        self.results["activity"] = {
            "actor_type": actor_type,
            "activity_type": activity_type,
            "confidence": confidence,
            "intent_assessment": intent,
            "signals": signals,
            "observed_ports": sorted(port for port in ports if isinstance(port, int))[:25],
            "vulnerabilities": sorted(set(vulns))[:25],
        }

    def _build_conclusions(self) -> None:
        logs_info = self.results.get("logs", {})
        activity = self.results.get("activity", {})
        local_audit = self.results.get("local_audit", {})
        conclusions: list[dict[str, str]] = []
        betty_summary = _build_betty_activity_summary(self.ip, logs_info)

        if betty_summary:
            conclusions.append(
                {
                    "level": "danger" if activity.get("activity_type") == "scanner_or_attacker" else "warning",
                    "title": "Actividad en BETTY",
                    "detail": betty_summary,
                }
            )

        if logs_info.get("skipped"):
            conclusions.append(
                {
                    "level": "info",
                    "title": "Logs no analizados",
                    "detail": logs_info.get("error", "No hay carpeta de logs disponible"),
                }
            )
        elif logs_info.get("matched_lines", 0) == 0:
            conclusions.append(
                {
                    "level": "info",
                    "title": "Sin actividad local",
                    "detail": f"No se encontraron eventos de {self.ip} en {logs_info.get('files_scanned', 0)} archivo(s) de logs.",
                }
            )
        else:
            conclusions.append(
                {
                    "level": "warning" if activity.get("activity_type") != "residential_client" else "info",
                    "title": "Actividad local encontrada",
                    "detail": (
                        f"{logs_info.get('matched_lines')} evento(s), "
                        f"primero {logs_info.get('first_seen') or 'desconocido'}, "
                        f"ultimo {logs_info.get('last_seen') or 'desconocido'}."
                    ),
                }
            )

        audit_summary = local_audit.get("summary", {})
        if local_audit.get("skipped"):
            conclusions.append(
                {
                    "level": "info",
                    "title": "Auditoria local omitida",
                    "detail": local_audit.get("error", "No ejecutada"),
                }
            )
        elif audit_summary:
            open_ports = audit_summary.get("open_ports") or []
            conclusions.append(
                {
                    "level": "warning" if open_ports else "info",
                    "title": "Auditoria propia",
                    "detail": audit_summary.get("headline", "Auditoria local ejecutada"),
                }
            )

        if activity.get("activity_type") == "scanner_or_attacker":
            conclusions.append(
                {
                    "level": "danger",
                    "title": "Probable escaneo o abuso",
                    "detail": activity.get("intent_assessment", "Patrones compatibles con ataque o reconocimiento."),
                }
            )
        elif activity.get("activity_type") == "indexing_bot":
            conclusions.append(
                {
                    "level": "info",
                    "title": "Probable bot de indexado",
                    "detail": "La actividad observada parece automatizada pero no necesariamente maliciosa.",
                }
            )
        elif activity.get("actor_type") == "likely_human_or_residential":
            conclusions.append(
                {
                    "level": "info",
                    "title": "Posible cliente humano/residencial",
                    "detail": "No hay evidencia suficiente para atribuir intencion maliciosa.",
                }
            )

        if self.reputation_hits:
            conclusions.append(
                {
                    "level": "danger" if any(hit.get("severity") == "critical" for hit in self.reputation_hits) else "warning",
                    "title": "Reputacion externa",
                    "detail": "; ".join(f"{hit.get('source')}: {hit.get('detail')}" for hit in self.reputation_hits[:4]),
                }
            )

        self.results["conclusions"] = conclusions

    def _build_scan_report(self) -> None:
        logs_info = self.results.get("logs", {})
        activity = self.results.get("activity", {})
        score = self.results.get("trust_score", {})
        local_audit = self.results.get("local_audit", {})
        archive = logs_info.get("archive") or {}
        signals = logs_info.get("signals") or {}
        top_paths = logs_info.get("top_paths") or {}
        top_agents = logs_info.get("top_user_agents") or {}

        operational_items = [
            f"Veredicto: {score.get('rating', 'NO CONCLUYENTE')} ({score.get('percentage', 0)}%).",
            f"Actividad clasificada como {activity.get('activity_type', 'unknown')} con confianza {activity.get('confidence', 'low')}.",
        ]
        audit_summary = local_audit.get("summary") or {}
        if local_audit.get("skipped"):
            operational_items.append(f"Auditoria propia omitida: {local_audit.get('error', 'sin detalle')}.")
        elif audit_summary:
            operational_items.append(f"Auditoria propia: {audit_summary.get('headline', 'ejecutada')}.")
        if logs_info.get("skipped"):
            operational_items.append(f"Auditoria de scan no ejecutada: {logs_info.get('error', 'sin detalle')}.")
        else:
            operational_items.append(
                f"Scan audito {logs_info.get('files_scanned', 0)} archivo(s), "
                f"con {logs_info.get('matched_lines', 0)} evento(s) de la IP."
            )
            operational_items.append(
                f"Archivo de scan: {archive.get('files_archived', 0)} archivo(s) movido(s) a "
                f"{archive.get('archive_dir') or 'sin archivo'}."
            )
        if signals:
            operational_items.append(
                "Senales principales: "
                + ", ".join(f"{name}={count}" for name, count in list(signals.items())[:5])
                + "."
            )
        if activity.get("activity_type") == "scanner_or_attacker":
            operational_items.append("Accion sugerida: revisar bloqueo/rate-limit y correlacionar con reglas de firewall o servicio expuesto.")
        elif activity.get("activity_type") == "indexing_bot":
            operational_items.append("Accion sugerida: validar reverse DNS/user-agent antes de bloquear.")
        elif logs_info.get("matched_lines", 0) == 0:
            operational_items.append("Accion sugerida: no tomar medidas solo con esta ejecucion; no hay actividad local de esa IP en scan.")

        info_items = [
            f"IP: {self.ip}.",
            activity.get("intent_assessment", "No hay inferencia suficiente sobre intencion."),
        ]
        betty_summary = _build_betty_activity_summary(self.ip, logs_info)
        if betty_summary:
            info_items.append(f"En BETTY: {betty_summary}")
        if audit_summary:
            if audit_summary.get("reverse_dns"):
                info_items.append(f"Reverse DNS observado: {', '.join(audit_summary.get('reverse_dns')[:3])}.")
            if audit_summary.get("route_hops"):
                info_items.append(f"Ruta observada: {audit_summary.get('route_hops')} salto(s) aproximado(s).")
            if audit_summary.get("open_ports"):
                ports = ", ".join(
                    f"{item.get('port')}/{item.get('service', 'unknown')}"
                    for item in audit_summary.get("open_ports", [])[:8]
                )
                info_items.append(f"Puertos abiertos en auditoria local: {ports}.")
        if logs_info and not logs_info.get("skipped"):
            info_items.append(
                f"Ventana observada: {logs_info.get('first_seen') or 'desconocida'} -> "
                f"{logs_info.get('last_seen') or 'desconocida'}."
            )
            if top_paths:
                info_items.append(
                    "Rutas mas vistas: "
                    + ", ".join(f"{path} ({count})" for path, count in list(top_paths.items())[:5])
                    + "."
                )
            if top_agents:
                info_items.append(
                    "User-agents principales: "
                    + ", ".join(f"{agent} ({count})" for agent, count in list(top_agents.items())[:3])
                    + "."
                )
        if self.reputation_hits:
            info_items.append(
                "Reputacion externa: "
                + "; ".join(f"{hit.get('source')} {hit.get('detail')}" for hit in self.reputation_hits[:4])
                + "."
            )

        self.results["scan_report"] = {
            "operational_summary": " ".join(operational_items),
            "informational_summary": " ".join(info_items),
            "archived": bool(archive),
            "archive_dir": archive.get("archive_dir"),
        }

    def _calculate_score(self) -> None:
        if not any(component.name == "abuseipdb" for component in self.components):
            self._add_component("reputation", 20, 40, "skipped", "Sin fuente de reputacion autenticada")

        exposure_penalty = 0
        activity = self.results.get("activity", {})
        if activity.get("vulnerabilities"):
            exposure_penalty += 15
        if len(activity.get("observed_ports") or []) >= 8:
            exposure_penalty += 8
        if self.results.get("geolocation", {}).get("proxy"):
            exposure_penalty += 5
        log_signals = self.results.get("logs", {}).get("signals", {})
        if any(name in log_signals for name in ("ssh_bruteforce", "attack_path", "scanner_tool")):
            exposure_penalty += 10
        exposure_score = max(0, 30 - exposure_penalty)
        status = "warning" if exposure_penalty else "ok"
        self._add_component("exposure", exposure_score, 30, status, "Servicios, proxy y vulnerabilidades observadas")

        score = sum(component.score for component in self.components)
        max_score = sum(component.max for component in self.components)
        percentage = round((score / max_score * 100) if max_score else 0, 1)
        critical = any(hit["severity"] == "critical" for hit in self.reputation_hits)
        has_external_context = any(
            isinstance(self.results.get(name), dict)
            and self.results[name]
            and not self.results[name].get("skipped")
            for name in ("geolocation", "abuseipdb", "shodan", "censys", "netlas")
        )
        rating = "PELIGROSA" if critical else "NO CONFIABLE"
        if not critical and not has_external_context:
            rating = "NO CONCLUYENTE"
        elif not critical:
            if percentage >= 80:
                rating = "MUY CONFIABLE"
            elif percentage >= 65:
                rating = "CONFIABLE"
            elif percentage >= 50:
                rating = "MODERADO"
            elif percentage >= 35:
                rating = "POCO CONFIABLE"
        self.results["trust_score"] = {
            "score_version": 1,
            "score": score,
            "max": max_score,
            "percentage": percentage,
            "rating": rating,
            "verdict": rating,
            "blacklisted": critical,
            "reputation_hits": list(self.reputation_hits),
            "skipped_checks": list(self.skipped_checks),
            "score_breakdown": [component.as_dict() for component in self.components],
        }


def _extract_timestamp(line: str) -> str | None:
    iso_match = ISO_TS_RE.search(line)
    if iso_match:
        return iso_match.group(0)
    apache_match = APACHE_TS_RE.search(line)
    if apache_match:
        return apache_match.group("ts")
    return None


def _timestamp_key(value: str | None) -> str:
    if not value:
        return ""
    for fmt in ("%d/%b/%Y:%H:%M:%S %z", "%Y-%m-%dT%H:%M:%S%z", "%Y-%m-%d %H:%M:%S"):
        try:
            return datetime.strptime(value, fmt).isoformat()
        except ValueError:
            continue
    return value


def _min_timestamp(current: str | None, candidate: str) -> str:
    if not current:
        return candidate
    return candidate if _timestamp_key(candidate) < _timestamp_key(current) else current


def _max_timestamp(current: str | None, candidate: str) -> str:
    if not current:
        return candidate
    return candidate if _timestamp_key(candidate) > _timestamp_key(current) else current


def _unique_archive_path(path: Path) -> Path:
    if not path.exists():
        return path
    stem = path.stem
    suffix = path.suffix
    parent = path.parent
    for index in range(1, 10_000):
        candidate = parent / f"{stem}-{index}{suffix}"
        if not candidate.exists():
            return candidate
    raise OSError(f"No se pudo generar nombre unico para {path}")


def _load_json_payloads(path: Path) -> list[dict[str, Any]]:
    if path.suffix.lower() == ".jsonl":
        payloads = []
        with path.open("r", encoding="utf-8", errors="replace") as handle:
            for line in handle:
                if line.strip():
                    payload = json.loads(line)
                    if isinstance(payload, dict):
                        payloads.append(payload)
        return payloads
    payload = json.loads(path.read_text(encoding="utf-8", errors="replace"))
    if isinstance(payload, dict):
        return [payload]
    if isinstance(payload, list):
        return [item for item in payload if isinstance(item, dict)]
    return []


def _iter_incidents(payload: dict[str, Any]) -> list[dict[str, Any]]:
    incidents = payload.get("incidents")
    if isinstance(incidents, list):
        return [item for item in incidents if isinstance(item, dict)]
    if "incident_id" in payload:
        return [payload]
    return []


def _service_label(service: dict[str, Any]) -> str:
    return (
        str(service.get("name") or service.get("domain") or service.get("container") or "BETTY")
    )


def _build_betty_activity_summary(ip: str, logs_info: dict[str, Any]) -> str:
    activity = logs_info.get("betty_activity") or {}
    matched_events = activity.get("matched_events", 0)
    if not matched_events:
        return ""

    services = _format_counter(activity.get("services") or {}, limit=3)
    event_types = _format_counter(activity.get("event_types") or {}, limit=3)
    decisions = _format_counter(activity.get("decisions") or {}, limit=2)
    severities = _format_counter(activity.get("severities") or {}, limit=2)
    sources = _format_counter(activity.get("sources") or {}, limit=2)
    ports = _format_counter(activity.get("local_ports") or {}, limit=3)
    paths = _format_counter(logs_info.get("top_paths") or {}, limit=3)
    statuses = _format_counter(logs_info.get("statuses") or {}, limit=3)
    agents = _format_counter(logs_info.get("top_user_agents") or {}, limit=2)

    parts = [f"{ip} genero {matched_events} evento(s) registrado(s) por SKYNET en BETTY"]
    if services:
        parts.append(f"servicios afectados: {services}")
    if event_types:
        parts.append(f"tipo de actividad: {event_types}")
    if paths:
        parts.append(f"rutas solicitadas: {paths}")
    if statuses:
        parts.append(f"respuestas HTTP: {statuses}")
    if agents:
        parts.append(f"user-agent: {agents}")
    if ports:
        parts.append(f"puertos locales: {ports}")
    if severities:
        parts.append(f"severidad: {severities}")
    if decisions:
        parts.append(f"decision SKYNET: {decisions}")
    if sources:
        parts.append(f"fuentes: {sources}")
    return "; ".join(parts) + "."


def _format_counter(values: dict[str, Any], *, limit: int) -> str:
    items = list(values.items())[:limit]
    return ", ".join(f"{key} ({value})" for key, value in items if key)


def _run_command(command: list[str], *, timeout: int = LOCAL_AUDIT_TIMEOUT) -> dict[str, Any]:
    try:
        completed = subprocess.run(
            command,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
        stdout = (completed.stdout or "")[:LOCAL_AUDIT_MAX_OUTPUT]
        stderr = (completed.stderr or "")[:LOCAL_AUDIT_MAX_OUTPUT]
        return {
            "command": command,
            "returncode": completed.returncode,
            "stdout": stdout,
            "stderr": stderr,
            "skipped": False,
        }
    except subprocess.TimeoutExpired as exc:
        return {
            "command": command,
            "returncode": None,
            "stdout": (exc.stdout or "")[:LOCAL_AUDIT_MAX_OUTPUT] if isinstance(exc.stdout, str) else "",
            "stderr": "timeout",
            "skipped": True,
        }
    except OSError as exc:
        return {
            "command": command,
            "returncode": None,
            "stdout": "",
            "stderr": str(exc),
            "skipped": True,
        }


def _summarize_local_audit(commands: dict[str, dict[str, Any]]) -> dict[str, Any]:
    reverse = []
    dig_result = commands.get("dig_reverse", {})
    if dig_result.get("stdout"):
        reverse = [line.strip().rstrip(".") for line in dig_result["stdout"].splitlines() if line.strip()]

    ping_result = commands.get("ping", {})
    ping_reachable = ping_result.get("returncode") == 0

    route_result = commands.get("route", {})
    route_lines = [line for line in (route_result.get("stdout") or "").splitlines() if line.strip()]
    route_hops = max(0, len(route_lines) - 1) if route_lines else 0

    nmap_result = commands.get("nmap_top_ports", {})
    open_ports = []
    for line in (nmap_result.get("stdout") or "").splitlines():
        match = NMAP_PORT_RE.search(line.strip())
        if match and match.group("state") == "open":
            open_ports.append(
                {
                    "port": int(match.group("port")),
                    "state": match.group("state"),
                    "service": match.group("service"),
                }
            )

    headline_parts = []
    headline_parts.append("alcanzable por ping" if ping_reachable else "sin respuesta ping")
    if reverse:
        headline_parts.append(f"reverse DNS {reverse[0]}")
    if route_hops:
        headline_parts.append(f"ruta aprox. {route_hops} salto(s)")
    headline_parts.append(f"{len(open_ports)} puerto(s) abierto(s) en top-ports")

    return {
        "headline": "; ".join(headline_parts),
        "reverse_dns": reverse,
        "ping_reachable": ping_reachable,
        "route_hops": route_hops,
        "open_ports": open_ports,
    }


def analyze_ip(
    ip: str,
    *,
    verbose: bool = False,
    offline: bool = False,
    logs_dir: str | Path | None = None,
    archive_logs: bool = True,
) -> dict[str, Any]:
    return IPTrustAnalyzer(
        ip,
        verbose=verbose,
        offline=offline,
        logs_dir=logs_dir,
        archive_logs=archive_logs,
    ).analyze()
