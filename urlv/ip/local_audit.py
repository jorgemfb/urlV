"""Auditoría con herramientas locales (whois, dig, ping, traceroute, nmap)."""

from __future__ import annotations

import shutil
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any

from urlv.ip.common import (
    LOCAL_AUDIT_TIMEOUT,
    _run_command,
    _summarize_local_audit,
)


class LocalAuditMixin:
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
            "active": self.active_audit,
            "commands": {},
            "summary": {},
        }
        if self.offline:
            audit["skipped"] = True
            audit["error"] = "Modo offline"
            self.results["local_audit"] = audit
            self._add_component("local_audit", 0, 0, "skipped", "Auditoria local omitida por modo offline")
            return

        # Passive lookups query third-party registries/DNS, never the target.
        planned: dict[str, tuple[list[str], int]] = {}
        if tools["whois"]:
            planned["whois"] = ([tools["whois"], self.ip], LOCAL_AUDIT_TIMEOUT)
        if tools["dig"]:
            planned["dig_reverse"] = ([tools["dig"], "+short", "-x", self.ip], LOCAL_AUDIT_TIMEOUT)
        # Active probes send packets to the target (and reveal our address to
        # it), so they only run when explicitly requested with --active.
        if self.active_audit:
            if tools["ping"]:
                planned["ping"] = ([tools["ping"], "-c", "2", "-W", "1", self.ip], 6)
            route_tool = tools["tracepath"] or tools["traceroute"]
            if route_tool:
                command = [route_tool, "-m", "8", self.ip] if Path(route_tool).name == "tracepath" else [route_tool, "-m", "8", "-w", "1", self.ip]
                planned["route"] = (command, 12)
            if tools["nmap"]:
                planned["nmap_top_ports"] = (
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
                    20,
                )
        if planned:
            with ThreadPoolExecutor(max_workers=len(planned)) as pool:
                futures = {
                    name: pool.submit(_run_command, command, timeout=timeout)
                    for name, (command, timeout) in planned.items()
                }
                audit["commands"] = {name: future.result() for name, future in futures.items()}

        audit["summary"] = _summarize_local_audit(audit["commands"])
        self.results["local_audit"] = audit
        open_ports = audit["summary"].get("open_ports") or []
        status = "warning" if open_ports else "ok"
        reason = f"{len(open_ports)} puerto(s) abierto(s) detectado(s)" if open_ports else "Auditoria local ejecutada"
        self._add_component("local_audit", 0, 0, "warning" if open_ports else status, reason)
