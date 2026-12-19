"""IP trust and activity analysis."""

from __future__ import annotations

import ipaddress
import re
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any

from urlv.checks import redact_secrets
from urlv.ip.common import (
    CHECK_ORDER,
    COMPONENT_ORDER,
    IPScoreComponent,
    _order_index,
)
from urlv.ip.local_audit import LocalAuditMixin
from urlv.ip.logs import LogAnalysisMixin
from urlv.ip.report import IPReportMixin
from urlv.ip.sources import IPSourceChecksMixin
from urlv.paths import data_dir


class IPTrustAnalyzer(IPSourceChecksMixin, LocalAuditMixin, LogAnalysisMixin, IPReportMixin):
    """Analyze one IP address without changing the URL analysis path."""

    def __init__(
        self,
        ip: str,
        *,
        verbose: bool = False,
        offline: bool = False,
        logs_dir: str | Path | None = None,
        archive_logs: bool = False,
        active_audit: bool = False,
    ):
        self.raw_ip = ip.strip()
        self.verbose = verbose
        self.offline = offline
        self.active_audit = active_audit
        self.address = ipaddress.ip_address(self.raw_ip)
        self.ip = str(self.address)
        # Match the IP as a whole token: "1.2.3.4" must not match "11.2.3.45".
        if self.address.version == 4:
            self._ip_re = re.compile(rf"(?<!\d)(?<!\d\.){re.escape(self.ip)}(?!\d)(?!\.\d)")
        else:
            self._ip_re = re.compile(
                rf"(?<![0-9a-f:]){re.escape(self.ip)}(?![0-9a-f:])", re.IGNORECASE
            )
        self._truncated_log_files: set[Path] = set()
        self.logs_dir = Path(logs_dir) if logs_dir is not None else data_dir() / "scan"
        self.archive_logs = archive_logs
        self._audited_log_files: list[Path] = []
        self.results: dict[str, Any] = {"ip": self.ip, "analysis_type": "ip"}
        self.skipped_checks: list[dict[str, str]] = []
        self.reputation_hits: list[dict[str, str]] = []
        self.components: list[IPScoreComponent] = []

    def analyze(self) -> dict[str, Any]:
        self._check_ip_properties()
        # Independent lookups (network APIs, local tools, log scan) run side by
        # side; each writes its own results key. Order is restored afterwards.
        independent = [
            self._check_reverse_dns,
            self._check_geolocation,
            self._check_abuseipdb,
            self._check_shodan,
            self._check_censys,
            self._check_netlas,
            self._run_local_audit,
            self._analyze_logs,
        ]
        with ThreadPoolExecutor(max_workers=len(independent)) as pool:
            for future in [pool.submit(check) for check in independent]:
                future.result()
        self.components.sort(key=lambda c: _order_index(COMPONENT_ORDER, c.name))
        self.skipped_checks.sort(key=lambda c: _order_index(CHECK_ORDER, c["check"]))
        self._archive_audited_logs()
        self._classify_activity()
        self._build_conclusions()
        self._calculate_score()
        self._build_scan_report()
        return self.results

    def _log(self, message: str) -> None:
        if self.verbose:
            print(message)

    def _mentions_ip(self, text: str) -> bool:
        # Cheap substring prefilter for IPv4; IPv6 text may differ in case.
        if self.address.version == 4 and self.ip not in text:
            return False
        return self._ip_re.search(text) is not None

    def _mark_skipped(self, check: str, reason: str) -> dict[str, Any]:
        reason = redact_secrets(reason)
        self.skipped_checks.append({"check": check, "reason": reason})
        return {"skipped": True, "error": reason}

    def _add_component(self, name: str, score: int, max_score: int, status: str, reason: str) -> None:
        self.components.append(IPScoreComponent(name, max(0, score), max_score, status, reason))

    def _add_hit(self, source: str, category: str, detail: str, severity: str) -> None:
        hit = {"source": source, "category": category, "detail": detail, "severity": severity}
        if hit not in self.reputation_hits:
            self.reputation_hits.append(hit)


















