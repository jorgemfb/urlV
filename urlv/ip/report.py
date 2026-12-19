"""Clasificación de actividad, conclusiones, informe y puntuación de una IP."""

from __future__ import annotations

from urlv.ip.common import (
    ABUSE_CATEGORIES,
    ATTACK_LOG_SIGNALS,
    HOSTING_HINTS,
    SCANNER_CATEGORIES,
    SEARCH_BOT_HINTS,
    SPAM_CATEGORIES,
    _build_betty_activity_summary,
)


class IPReportMixin:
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
            verified_bot = self._verified_search_bot()
            if verified_bot:
                confidence = "high"
                intent = f"Bot de indexado verificado ({verified_bot}): el reverse DNS pertenece al operador y resuelve de vuelta a la IP."
                signals.append(f"bot de indexado verificado por DNS: {verified_bot}")
            else:
                confidence = "low"
                bot_label = bot_name or "user-agent conocido"
                intent = (
                    f"Se presenta como bot de indexado ({bot_label}) pero no esta verificado por DNS; "
                    "el reverse DNS y el user-agent se pueden falsificar."
                )
                signals.append(f"dice ser bot de indexado sin verificar: {bot_label}")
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
            if archive:
                operational_items.append(
                    f"Archivo de scan: {archive.get('files_archived', 0)} archivo(s) movido(s) a "
                    f"{archive.get('archive_dir') or 'sin archivo'}."
                )
            else:
                operational_items.append("Logs conservados en su sitio (usa --archive para moverlos).")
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
            # Unknown reputation is not half-good reputation: leave it out of the score.
            self._add_component("reputation", 0, 0, "skipped", "Sin fuente de reputacion autenticada")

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
        attacked_us = any(name in log_signals for name in ATTACK_LOG_SIGNALS)
        rating = "PELIGROSA" if critical else "NO CONFIABLE"
        if attacked_us and not critical:
            # First-hand evidence of attack traffic in our own logs outweighs
            # a clean-looking score or the absence of external sources.
            rating = "NO CONFIABLE"
        elif not critical and not has_external_context:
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
            abuse = self.results.get("abuseipdb")
            has_reputation = isinstance(abuse, dict) and bool(abuse) and not abuse.get("skipped")
            if not has_reputation and percentage >= 65:
                # Geolocation or exposure data alone cannot vouch for an IP.
                rating = "NO CONCLUYENTE"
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
