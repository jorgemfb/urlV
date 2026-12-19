"""IP trust and activity analysis."""

from __future__ import annotations

import ipaddress
from pathlib import Path
from typing import Any

from urlv.ip.common import (
    IPScoreComponent,
)
from urlv.ip.local_audit import LocalAuditMixin
from urlv.ip.logs import LogAnalysisMixin
from urlv.ip.report import IPReportMixin
from urlv.ip.sources import IPSourceChecksMixin


class IPTrustAnalyzer(IPSourceChecksMixin, LocalAuditMixin, LogAnalysisMixin, IPReportMixin):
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


















