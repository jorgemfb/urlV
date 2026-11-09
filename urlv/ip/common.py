"""Constantes y utilidades compartidas por el análisis de IP."""

from __future__ import annotations

import json
import re
import subprocess
from dataclasses import asdict, dataclass
from datetime import datetime
from pathlib import Path
from typing import Any

ABUSEIPDB_CHECK_URL = "https://api.abuseipdb.com/api/v2/check"
# ip-api.com only serves HTTPS to paying customers (IP_API_KEY). The free
# endpoint is plain HTTP, so its answer is flagged as unauthenticated.
IP_API_URL = "http://ip-api.com/json/{ip}"
IP_API_PRO_URL = "https://pro.ip-api.com/json/{ip}"
COMPONENT_ORDER = ("address", "identity", "geolocation", "abuseipdb", "local_audit", "logs", "reputation", "exposure")
CHECK_ORDER = ("geolocation", "abuseipdb", "shodan", "censys", "netlas")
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
# Reverse-DNS suffixes the operators document for verifying their crawlers.
# A PTR or user-agent that merely contains "googlebot" is trivially forged.
SEARCH_BOT_DOMAINS = {
    "Googlebot": (".googlebot.com", ".google.com"),
    "Bingbot": (".search.msn.com",),
    "Applebot": (".applebot.apple.com",),
    "YandexBot": (".yandex.com", ".yandex.ru", ".yandex.net"),
    "Baiduspider": (".baidu.com", ".baidu.jp"),
    "PetalBot": (".petalsearch.com",),
    "Yahoo Slurp": (".crawl.yahoo.net",),
}
ATTACK_LOG_SIGNALS = ("ssh_bruteforce", "attack_path", "scanner_tool")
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


def _as_dict(value: Any) -> dict[str, Any]:
    return value if isinstance(value, dict) else {}


def _as_list(value: Any) -> list[Any]:
    return value if isinstance(value, list) else []


def _normalize_event(event: dict[str, Any]) -> dict[str, Any]:
    """Coerce the nested objects of a dossier event to dicts."""
    normalized = dict(event)
    for key in ("network", "suspicious_log_line", "service"):
        normalized[key] = _as_dict(event.get(key))
    return normalized


def _order_index(order: tuple[str, ...], name: str) -> int:
    return order.index(name) if name in order else len(order)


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

    # Only report on probes that actually ran (active ones are opt-in).
    headline_parts = []
    if "ping" in commands:
        headline_parts.append("alcanzable por ping" if ping_reachable else "sin respuesta ping")
    if reverse:
        headline_parts.append(f"reverse DNS {reverse[0]}")
    if route_hops:
        headline_parts.append(f"ruta aprox. {route_hops} salto(s)")
    if "nmap_top_ports" in commands:
        headline_parts.append(f"{len(open_ports)} puerto(s) abierto(s) en top-ports")
    if "ping" not in commands and "nmap_top_ports" not in commands:
        headline_parts.append("solo consultas pasivas (usa --active para ping, ruta y puertos)")

    return {
        "headline": "; ".join(headline_parts),
        "reverse_dns": reverse,
        "ping_reachable": ping_reachable,
        "route_hops": route_hops,
        "open_ports": open_ports,
    }
