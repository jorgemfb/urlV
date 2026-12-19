"""Exposición de infraestructura: Shodan, Censys, Netlas y Project Sonar."""


import os

import requests
import shodan

from urlv.web.common import (
    CENSYS_HOST_URL,
    HTTP_TIMEOUT,
    NETLAS_HOST_URL,
    _summarize_censys_service,
    _summarize_netlas_port,
)


class InfraChecksMixin:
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
            except Exception:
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
