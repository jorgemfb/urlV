"""Terminal and file rendering for urlV reports."""

from __future__ import annotations

import html
import json
from pathlib import Path
from typing import Any

from rich.console import Console
from rich.markdown import Markdown
from rich.panel import Panel
from rich.table import Table

from urlv.dictionaries.country_map import COUNTRY_MAP_ES
from urlv.dictionaries.threat_map import THREAT_MAP_ES

console = Console()


def score_bar(percentage: float, width: int = 28) -> str:
    filled = round(width * percentage / 100)
    return "█" * filled + "░" * (width - filled)


def short_error(error: Any, limit: int = 78) -> str:
    text = str(error or "No analizado")
    if "Read timed out" in text:
        text = "Tiempo de espera agotado"
    elif "No API key" in text:
        text = "Sin API key"
    elif len(text) > limit:
        text = text[: limit - 1] + "…"
    return text


def print_safe_tips() -> None:
    consejos = """
        # 🔟 Decálogo para Evaluar la Seguridad de una Página Web

        1. 🔒 **Verifica HTTPS**
        El candado en la barra del navegador es obligatorio. Sin HTTPS, nunca ingreses datos sensibles.

        2. 🏦 **Comprueba la URL exacta**
        Los bancos y páginas oficiales usan sus dominios de marca.
        Ejemplo: `bbva.com` ✅
        vs `acceso-bbva-seguro.com` ❌

        3. 📅 **Dominios con historia**
        Sitios legítimos suelen tener años de antigüedad.
        Dominios nuevos de días o semanas = sospechoso.

        4. 🛡️ **Listas negras**
        Google SafeBrowsing, PhishTank o similares detectan webs maliciosas.
        Si aparecen listados → 🚨 no confíes.

        5. 📄 **Contenido sospechoso**
        Frases tipo “¡Actúa ahora!”, “Ganaste un iPhone”, “Haz clic urgente”.
        Ojo: es típico cebo de phishing.

        6. 🔄 **Redirecciones**
        Si entras en un link y te manda a varias URLs antes de cargar → sospecha.

        7. 🍪 **Cabeceras y cookies seguras**
        Sitios serios usan `HttpOnly`, `Secure`, `SameSite`, `CSP`, `HSTS`.
        Si faltan todas, puede que no cuiden bien sus usuarios.

        8. 🌍 **Ubicación y reputación del dominio**
        TLDs gratuitos (.tk, .ml, .ga, etc.) suelen usarse en fraudes.
        Países raros en WHOIS sin relación con la marca → 🚩

        9. 🕵️ **Revisión fuera del navegador**
        Usa Shodan, ZoomEye o Sonar: si el dominio tiene puertos expuestos raros o banners sospechosos, ojo.

        10. 🧠 **Usa el sentido común**
            Si un correo/SMS te llevó allí prometiendo premios o asustándote → probablemente sea falso.
            Ante la duda, escribe tú la URL en el navegador.
            """
    console.print(Panel(Markdown(consejos), title="📘 Guía práctica", expand=True, border_style="cyan"))


def print_rich_summary(domain: str, url: str, results: dict[str, Any], show_breakdown: bool = False) -> None:
    sc = results.get("trust_score", {})
    rating = sc.get("rating", "?")
    perc = sc.get("percentage", 0)
    blacklisted = sc.get("blacklisted", False)
    color = "red" if blacklisted else "green" if perc >= 65 else "yellow" if perc >= 50 else "red"
    score_line = (
        f"[bold {color}]{perc}%[/] [bold]{rating}[/]\n"
        f"[{color}]{score_bar(perc)}[/] "
        f"[cyan]{sc.get('score', 0)}/{sc.get('max', 0)}[/] base"
    )
    if blacklisted:
        score_line += "\n[bold red]Veredicto externo: PELIGROSA[/]"
    if sc.get("optional_max", 0):
        score_line += (
            f"\nSeñales externas: [cyan]{sc.get('optional_score', 0)}/"
            f"{sc.get('optional_max', 0)}[/]"
        )
    if sc.get("skipped_checks"):
        skipped = ", ".join(c["check"] for c in sc.get("skipped_checks", []))
        score_line += f"\nOmitidos: [yellow]{skipped}[/]"

    header = Table.grid(expand=True)
    header.add_column(ratio=2)
    header.add_column(ratio=1)
    header.add_row(f"[bold cyan]{domain}[/]\n{url}", score_line)
    console.print(Panel(header, title="📊 Informe de confianza", border_style=color))

    table = Table(show_header=True, header_style="bold cyan", expand=True, box=None)
    table.add_column("Señal", no_wrap=True)
    table.add_column("Estado", no_wrap=True)
    table.add_column("Detalle", overflow="fold")

    _add_blacklists(table, results, sc)
    _add_ssl(table, results.get("ssl", {}))
    _add_domain(table, results.get("domain", {}))
    _add_safe_browsing(table, results.get("safe_browsing", {}))
    _add_headers(table, results.get("headers", {}))
    _add_redirections(table, results.get("redirections", {}))
    _add_content(table, results.get("content", {}))
    _add_reputation(table, results.get("reputation", {}))
    _add_technical(table, results.get("technical", {}))
    _add_external(table, results)
    console.print(table)
    if show_breakdown:
        _print_score_breakdown(sc.get("score_breakdown", []))

    errors = [
        (name, data.get("error"))
        for name, data in results.items()
        if isinstance(data, dict) and data.get("error") and not data.get("skipped")
    ]
    if errors:
        err_table = Table(title="Incidencias", show_header=False, box=None, expand=True)
        err_table.add_column("Check", style="yellow", no_wrap=True)
        err_table.add_column("Motivo", overflow="fold")
        for name, error in errors[:5]:
            err_table.add_row(name, short_error(error))
        console.print(err_table)


def export_json(results: dict[str, Any], output_dir: Path) -> Path:
    output_dir.mkdir(parents=True, exist_ok=True)
    path = output_dir / "report.json"
    path.write_text(json.dumps(results, indent=2, default=str), encoding="utf-8")
    return path


def export_html(results: dict[str, Any], output_dir: Path) -> Path:
    output_dir.mkdir(parents=True, exist_ok=True)
    path = output_dir / "report.html"
    payload = html.escape(json.dumps(results, indent=2, default=str))
    path.write_text(
        "\n".join(
            [
                "<!doctype html>",
                "<html lang=\"es\">",
                "<head><meta charset=\"utf-8\"><title>Reporte de Confiabilidad</title>",
                "<style>body{font-family:system-ui,sans-serif;margin:2rem;line-height:1.45}"
                "pre{background:#f6f8fa;padding:1rem;overflow:auto;border-radius:8px}</style></head>",
                "<body><h1>Reporte de Confiabilidad</h1>",
                f"<pre>{payload}</pre>",
                "</body></html>",
            ]
        ),
        encoding="utf-8",
    )
    return path


def _add_blacklists(table: Table, results: dict[str, Any], score: dict[str, Any]) -> None:
    hits = score.get("blacklist_hits", [])
    if hits:
        critical = [h for h in hits if h.get("severity") == "critical"]
        status = "[red]PELIGRO[/]" if critical else "[yellow]Revisar[/]"
        details = "; ".join(
            f"{h.get('source')}: {h.get('category')} ({h.get('detail')})"
            for h in hits[:3]
        )
        table.add_row("Blacklists", status, details)
        return
    blacklist_results = results.get("blacklists", {})
    vt = results.get("virustotal")
    checked = [
        name for name, data in blacklist_results.items()
        if isinstance(data, dict) and not data.get("skipped") and not data.get("error")
    ]
    skipped = [
        name for name, data in blacklist_results.items()
        if isinstance(data, dict) and (data.get("skipped") or data.get("error"))
    ]
    if isinstance(vt, dict):
        skipped.append("virustotal") if vt.get("skipped") or vt.get("error") else checked.append("virustotal")
    if checked or skipped:
        status = "[green]Sin coincidencias[/]" if checked else "[yellow]No concluyente[/]"
        detail = f"consultadas: {', '.join(checked) or 'ninguna'}"
        if skipped:
            detail += f" · omitidas: {', '.join(skipped)}"
        table.add_row("Blacklists", status, detail)


def _add_ssl(table: Table, ssl: dict[str, Any]) -> None:
    if ssl.get("has_ssl"):
        color_ssl = "green" if ssl.get("is_valid") else "red"
        issuer = ssl.get("issuer", {})
        issuer_name = issuer.get("organizationName") if isinstance(issuer, dict) else None
        table.add_row(
            "SSL",
            f"[{color_ssl}]OK[/]" if ssl.get("is_valid") else "[red]Revisar[/]",
            f"Expira en {ssl.get('days_until_expiry')} días" + (f" · {issuer_name}" if issuer_name else ""),
        )
    else:
        table.add_row("SSL", "[red]Error[/]", short_error(ssl.get("error", "No válido")))


def _add_domain(table: Table, dom: dict[str, Any]) -> None:
    if dom.get("domain_age_days") is not None:
        edad = dom.get("domain_age_days")
        color_age = "green" if edad > 365 else "yellow" if edad > 90 else "red"
        codigo_pais = dom.get("country")
        pais_nombre = COUNTRY_MAP_ES.get(codigo_pais.upper(), codigo_pais) if codigo_pais else "Desconocido"
        table.add_row(
            "Dominio",
            f"[{color_age}]{edad} días[/]",
            f"{dom.get('registrar') or 'Registrar desconocido'} · {pais_nombre}",
        )
    elif dom.get("age_status") == "unknown":
        codigo_pais = dom.get("country")
        pais_nombre = COUNTRY_MAP_ES.get(codigo_pais.upper(), codigo_pais) if codigo_pais else "Desconocido"
        detail = f"{dom.get('registrar') or 'Registrar desconocido'} · {pais_nombre}"
        if dom.get("warning"):
            detail += f" · {short_error(dom.get('warning'))}"
        table.add_row("Dominio", "[yellow]No concluyente[/]", detail)
    else:
        table.add_row("Dominio", "[red]Error[/]", short_error(dom.get("error", "No disponible")))


def _add_safe_browsing(table: Table, sb: dict[str, Any]) -> None:
    if sb.get("threats_detected"):
        threats = sb.get("details", {}).get("matches", [])
        tipos = ", ".join(
            THREAT_MAP_ES.get(m.get("threatType"), m.get("threatType"))
            for m in threats
        ) or "Amenaza detectada"
        table.add_row("SafeBrowsing", "[red]Amenaza[/]", tipos)
    elif sb and not sb.get("skipped") and not sb.get("error"):
        table.add_row("SafeBrowsing", "[green]Limpio[/]", "Sin coincidencias")


def _add_headers(table: Table, hdr: dict[str, Any]) -> None:
    if "security_headers" in hdr:
        sh = hdr.get("security_headers", {})
        flags = hdr.get("cookie_flags", {})
        evaluated = [
            "strict-transport-security",
            "content-security-policy",
            "frame-protection",
            "x-content-type-options",
            "referrer-policy",
            "permissions-policy",
        ]
        present = sum(1 for k in evaluated if sh.get(k))
        missing = [k.upper() for k in evaluated if not sh.get(k)]
        cookie_present = sum(1 for v in flags.values() if v) if hdr.get("cookies_present") else 0
        status = "[green]OK[/]" if present >= 4 else "[yellow]Mejorable[/]" if present else "[red]Débil[/]"
        cookie_detail = "sin cookies" if not hdr.get("cookies_present") else f"{cookie_present}/3 flags cookie"
        table.add_row(
            "Headers",
            status,
            f"{present}/6 cabeceras · {cookie_detail}"
            + (f" · faltan: {', '.join(missing[:3])}" if missing else ""),
        )
    elif hdr.get("error"):
        table.add_row("Headers", "[red]Error[/]", short_error(hdr.get("error")))


def _add_redirections(table: Table, red: dict[str, Any]) -> None:
    if "redirect_chain" in red:
        total = red.get("total_redirects", 0)
        status = "[green]OK[/]" if total <= 2 else "[yellow]Revisar[/]" if total <= 5 else "[red]Alto[/]"
        table.add_row("Redirecciones", status, f"{total} salto(s) · final: {red.get('final_url')}")
    elif red.get("error"):
        table.add_row("Redirecciones", "[red]Error[/]", short_error(red.get("error")))


def _add_content(table: Table, cnt: dict[str, Any]) -> None:
    if "content_length" in cnt:
        suspicious = len(cnt.get("suspicious_patterns", []))
        status = "[green]OK[/]" if suspicious == 0 else "[yellow]Revisar[/]"
        table.add_row(
            "Contenido",
            status,
            f"{cnt.get('content_length')} chars · confianza: {len(cnt.get('trust_elements', []))} · "
            f"sospechosos: {suspicious} · forms: {cnt.get('forms_count')} · passwords: {cnt.get('password_inputs')}",
        )
    elif cnt.get("error"):
        table.add_row("Contenido", "[red]Error[/]", short_error(cnt.get("error")))


def _add_reputation(table: Table, rep: dict[str, Any]) -> None:
    if not rep:
        return
    status = "[red]Revisar[/]" if rep.get("suspicious_tld") else "[green]OK[/]"
    details = [f"longitud {rep.get('length')}", f"{rep.get('subdomain_count')} subdom."]
    if rep.get("has_numbers"):
        details.append("números")
    if rep.get("has_hyphen"):
        details.append("guiones")
    table.add_row("Reputación", status, " · ".join(details))


def _add_technical(table: Table, tech: dict[str, Any]) -> None:
    if not tech:
        return
    good = sum(1 for k in ("dnssec", "spf", "dkim", "dmarc") if tech.get(k))
    status = "[green]OK[/]" if good >= 3 else "[yellow]Mejorable[/]" if good else "[red]Débil[/]"
    table.add_row(
        "DNS/Email",
        status,
        f"DNSSEC {'sí' if tech.get('dnssec') else 'no'} · SPF {len(tech.get('spf', []))} · "
        f"DKIM {len(tech.get('dkim', []))} · DMARC {len(tech.get('dmarc', []))}",
    )


def _add_external(table: Table, results: dict[str, Any]) -> None:
    sh = results.get("shodan", {})
    if sh and "error" not in sh:
        vulns = sh.get("vulns") or []
        status = "[red]Vulns[/]" if vulns else "[green]OK[/]"
        table.add_row("Shodan", status, f"{len(sh.get('ports') or [])} puerto(s) · {len(vulns)} vulnerabilidad(es)")
    zm = results.get("zoomeye", {})
    if zm and "error" not in zm:
        ports = zm.get("ports") or []
        apps = [a for a in (zm.get("apps") or []) if a]
        table.add_row("ZoomEye", "[cyan]Info[/]", f"{len(ports)} puerto(s) · apps: {', '.join(apps[:4]) or 'n/a'}")
    sonar = results.get("project_sonar", {})
    if sonar and "error" not in sonar and sonar.get("found") is not False:
        table.add_row("Project Sonar", "[cyan]Info[/]", "Coincidencia en dataset local")
    elif sonar.get("found") is False:
        table.add_row("Project Sonar", "[green]Sin match[/]", "Sin coincidencias locales")


def _print_score_breakdown(breakdown: list[dict[str, Any]]) -> None:
    if not breakdown:
        return
    table = Table(title="Desglose score v2", show_header=True, header_style="bold cyan", expand=True, box=None)
    table.add_column("Componente", no_wrap=True)
    table.add_column("Estado", no_wrap=True)
    table.add_column("Puntos", no_wrap=True)
    table.add_column("Motivo", overflow="fold")
    for item in breakdown:
        table.add_row(
            str(item.get("name", "?")),
            str(item.get("status", "?")),
            f"{item.get('score', 0)}/{item.get('max', 0)}",
            str(item.get("reason", "")),
        )
    console.print(table)
