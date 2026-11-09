"""Lectura, resumen y archivado de logs en scan/."""

from __future__ import annotations

import json
import os
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from urlv.ip.common import (
    HTTP_REQUEST_RE,
    LOG_SUFFIXES,
    MAX_LOG_FILES,
    MAX_LOG_LINES_PER_FILE,
    SCAN_HINTS,
    SEARCH_BOT_HINTS,
    SSH_FAILURE_HINTS,
    SUSPICIOUS_PATH_HINTS,
    USER_AGENT_RE,
    _as_dict,
    _as_list,
    _extract_timestamp,
    _iter_incidents,
    _load_json_payloads,
    _max_timestamp,
    _min_timestamp,
    _normalize_event,
    _service_label,
    _unique_archive_path,
)


class LogAnalysisMixin:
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
            if dossier_events is not None and not dossier_events:
                # Parsed as a dossier and the IP is not in it: no need to read
                # the same file again line by line.
                continue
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
                            self._truncated_log_files.add(log_file)
                            signals[f"archivo truncado a {MAX_LOG_LINES_PER_FILE} lineas: {log_file.name}"] += 1
                            break
                        if not self._mentions_ip(line):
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
            # No evidence either way: do not count it for or against the IP.
            self._add_component("logs", 0, 0, "not_found", "Sin eventos de esa IP en logs locales")

    def _iter_log_files(self) -> list[Path]:
        files: list[Path] = []
        for root, dirs, names in os.walk(self.logs_dir):
            if Path(root) == self.logs_dir and "archive" in dirs:
                # Prune instead of walking an archive that grows on every run.
                dirs.remove("archive")
            for name in names:
                path = Path(root) / name
                if (
                    not name.startswith(".")
                    and (path.suffix.lower() in LOG_SUFFIXES or "log" in name.lower())
                    and path.is_file()
                ):
                    files.append(path)
        return sorted(files, key=lambda path: str(path))[:MAX_LOG_FILES]

    def _summarize_dossier_file(self, path: Path) -> list[dict[str, Any]] | None:
        """Events for this IP in a SKYNET dossier; None if the file is not one."""
        if path.suffix.lower() not in {".json", ".jsonl"}:
            return None
        events: list[dict[str, Any]] = []
        try:
            payloads = _load_json_payloads(path)
        except (OSError, json.JSONDecodeError):
            return None
        if not any(_iter_incidents(payload) for payload in payloads):
            return None
        rel_file = str(path.relative_to(self.logs_dir))
        for payload in payloads:
            for incident in _iter_incidents(payload):
                # Dossiers come from another system: tolerate wrong shapes
                # instead of aborting the whole scan on one bad record.
                attacker = _as_dict(incident.get("attacker"))
                incident_ip = str(attacker.get("ip") or "")
                incident_events = [
                    _normalize_event(event)
                    for event in _as_list(incident.get("events"))
                    if isinstance(event, dict)
                ]
                incident_matches = incident_ip == self.ip
                event_matches = [
                    event
                    for event in incident_events
                    if str((event.get("network") or {}).get("remote_ip") or "") == self.ip
                    or self._mentions_ip(str((event.get("suspicious_log_line") or {}).get("line_redacted") or ""))
                ]
                if not incident_matches and not event_matches:
                    continue
                selected_events = event_matches or incident_events or [{}]
                for event in selected_events:
                    summarized = self._summarize_dossier_event(rel_file, incident, event)
                    events.append(summarized)
        return events

    def _summarize_dossier_event(self, file_name: str, incident: dict[str, Any], event: dict[str, Any]) -> dict[str, Any]:
        service = _as_dict(event.get("service")) or _as_dict(incident.get("service"))
        decision = _as_dict(incident.get("decision"))
        network = _as_dict(event.get("network"))
        log_line = _as_dict(event.get("suspicious_log_line"))
        raw_line = str(log_line.get("line_redacted") or "")
        line_number = log_line.get("line_number")
        parsed_line = self._summarize_log_line(raw_line, file_name, line_number if isinstance(line_number, int) else 0)
        event_type = event.get("event_type") or incident.get("event_type")
        signals = list(parsed_line.get("signals", []))
        if event_type == "unexpected_process":
            signals.append("unexpected_process")
        incident_score = incident.get("score")
        if isinstance(incident_score, (int, float)) and incident_score >= 80:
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
                if source in self._truncated_log_files:
                    errors.append({"file": str(source), "error": "no archivado: solo se leyo parcialmente"})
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
