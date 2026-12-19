"""Auditoría con herramientas locales (whois, dig, ping, traceroute, nmap)."""

from __future__ import annotations

import shutil
from pathlib import Path
from typing import Any

from urlv.ip.common import (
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
