"""Constantes y utilidades compartidas por los checks de URL."""

import warnings

import tldextract
from rich.console import Console

warnings.filterwarnings("ignore", category=UserWarning)
console = Console()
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


# Usa la lista de sufijos incluida en tldextract: no descarga nada en cada ejecución.
_TLD_EXTRACT = tldextract.TLDExtract(suffix_list_urls=())


def _registrable_domain(hostname):
    extracted = _TLD_EXTRACT(hostname.lower().strip("."))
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
