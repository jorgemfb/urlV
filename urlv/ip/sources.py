"""Fuentes de información de una IP: DNS inverso, geolocalización, AbuseIPDB, Shodan, Censys y Netlas."""

from __future__ import annotations

import ipaddress
import os
import socket

import requests
import shodan

from urlv.ip.common import (
    ABUSE_CATEGORIES,
    ABUSEIPDB_CHECK_URL,
    IP_API_PRO_URL,
    IP_API_URL,
    SEARCH_BOT_DOMAINS,
)
from urlv.web.common import CENSYS_HOST_URL, HTTP_TIMEOUT, NETLAS_HOST_URL


class IPSourceChecksMixin:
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
            self.results["reverse_dns"] = {
                "hostname": hostname,
                "aliases": aliases[:5],
                "forward_confirmed": self._forward_confirms(hostname),
            }
            self._add_component("identity", 8, 10, "ok", "Reverse DNS disponible")
        except Exception as exc:
            self.results["reverse_dns"] = {"hostname": None, "aliases": [], "error": str(exc)}
            self._add_component("identity", 4, 10, "warning", "Sin reverse DNS verificable")

    def _forward_confirms(self, hostname: str) -> bool:
        """True if the PTR hostname resolves back to this IP (FCrDNS)."""
        try:
            infos = socket.getaddrinfo(hostname, None)
        except OSError:
            return False
        for info in infos:
            try:
                if ipaddress.ip_address(info[4][0].split("%", 1)[0]) == self.address:
                    return True
            except ValueError:
                continue
        return False

    def _verified_search_bot(self) -> str | None:
        reverse = self.results.get("reverse_dns") or {}
        hostname = str(reverse.get("hostname") or "").lower().rstrip(".")
        if not hostname or not reverse.get("forward_confirmed"):
            return None
        for bot, suffixes in SEARCH_BOT_DOMAINS.items():
            if any(hostname.endswith(suffix) for suffix in suffixes):
                return bot
        return None

    def _check_geolocation(self) -> None:
        if self.offline:
            self.results["geolocation"] = self._mark_skipped("geolocation", "Modo offline")
            return
        try:
            params = {
                "fields": (
                    "status,message,country,countryCode,regionName,city,lat,lon,"
                    "isp,org,as,asname,proxy,hosting,mobile,query,reverse"
                )
            }
            api_key = os.getenv("IP_API_KEY")
            if api_key:
                params["key"] = api_key
            endpoint = IP_API_PRO_URL if api_key else IP_API_URL
            response = requests.get(endpoint.format(ip=self.ip), params=params, timeout=HTTP_TIMEOUT)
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
                # False: fetched over plain HTTP, so it can be read or altered in transit.
                "authenticated_transport": bool(api_key),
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
