"""Command-line interface for urlV."""

from __future__ import annotations

import argparse
from pathlib import Path

from dotenv import load_dotenv
from rich.console import Console
from rich.markup import escape
from rich.table import Table

from urlv import __version__
from urlv.analyzer import WebsiteTrustAnalyzer
from urlv.ip_analyzer import IPTrustAnalyzer
from urlv.render import export_html, export_json, print_ip_summary, print_safe_tips
from urlv.paths import data_dir
from urlv.storage import default_db_path, save_ip_scan_conclusions

console = Console()
PROJECT_ROOT = data_dir()
# Exit codes, so scripts can act on the outcome.
EXIT_OK = 0
EXIT_USAGE = 2  # invalid URL/IP (argparse uses 2 for bad arguments too)
EXIT_DANGEROUS = 3  # verdict PELIGROSA


def positive_int(value: str) -> int:
    try:
        parsed = int(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError("debe ser un entero positivo") from exc
    if parsed < 1:
        raise argparse.ArgumentTypeError("debe ser 1 o mayor")
    return parsed


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="urlv",
        description=f"Trust Analyzer v{__version__}",
        epilog="Ejemplos: urlv ejemplo.com | urlv --scan 8.8.8.8 | urlv --query --domain ejemplo.com",
    )
    parser.add_argument("url", nargs="?", help="URL a analizar")
    parser.add_argument("--scan", metavar="IP", help="Analiza una IP en vez de una URL")
    parser.add_argument("--scan-dir", default=str(PROJECT_ROOT / "scan"), help="Directorio scan con logs a auditar")
    parser.add_argument("--logs-dir", help="Alias compatible de --scan-dir")
    parser.add_argument(
        "--archive",
        action="store_true",
        help="Con --scan: mueve los logs revisados a <scan-dir>/archive/<timestamp>/ (por defecto se dejan en su sitio)",
    )
    parser.add_argument(
        "--active",
        action="store_true",
        help="Con --scan: añade sondeos activos contra la IP (ping, traceroute, nmap). Úsalo solo con autorización",
    )
    parser.add_argument("--query", "-q", action="store_true", help="Consultar histórico en DB")
    parser.add_argument("--domain", "-d", type=str, help="Filtrar consulta por dominio")
    parser.add_argument("--limit", "-l", type=positive_int, default=10, help="Límite de resultados de consulta")
    parser.add_argument(
        "--api-key",
        type=str,
        help="Google Safe Browsing API Key (visible en la lista de procesos; mejor GOOGLE_SAFE_BROWSING_API_KEY en .env)",
    )
    parser.add_argument("--version", action="version", version=f"urlv {__version__}")
    parser.add_argument("--output", choices=["json", "html"], help="Exportar resultados")
    parser.add_argument("--output-dir", default=".", help="Directorio de salida para report.json/report.html")
    parser.add_argument("--safe-tips", action="store_true", help="Muestra el decálogo de seguridad")
    parser.add_argument("--verbose", "-v", action="store_true", help="Muestra progreso y detalles técnicos")
    parser.add_argument("--virustotal", action="store_true", help="Compatibilidad: VirusTotal se consulta siempre si hay VIRUSTOTAL_API_KEY")
    parser.add_argument("--offline", action="store_true", help="Omite APIs y feeds externos")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    load_dotenv(PROJECT_ROOT / ".env")
    db_path = default_db_path(PROJECT_ROOT)

    if args.safe_tips:
        print_safe_tips()
        return EXIT_OK

    if args.query:
        _print_query_results(WebsiteTrustAnalyzer.query_database(db_path, args.domain, args.limit))
        return EXIT_OK

    if args.scan:
        try:
            analyzer = IPTrustAnalyzer(
                args.scan,
                verbose=args.verbose,
                offline=args.offline,
                logs_dir=args.logs_dir or args.scan_dir,
                archive_logs=args.archive,
                active_audit=args.active,
            )
        except ValueError:
            console.print(f"[red]❌ IP no válida:[/red] {escape(args.scan)}")
            return EXIT_USAGE
        results = analyzer.analyze()
        # Persist before rendering so a display failure never loses the analysis.
        save_ip_scan_conclusions(db_path, results)
        _export_results(args, results)
        print_ip_summary(results, show_breakdown=args.verbose)
        return _exit_code(results)

    try:
        url = args.url or input("Ingresa la URL a analizar: ").strip()
    except (EOFError, KeyboardInterrupt):
        url = ""
    if not url:
        console.print("[red]❌ Debes proporcionar una URL[/red]")
        return EXIT_USAGE

    try:
        analyzer = WebsiteTrustAnalyzer(
            url,
            args.api_key,
            verbose=args.verbose,
            force_virustotal=args.virustotal,
            offline=args.offline,
        )
    except ValueError as e:
        console.print(f"[red]❌ URL no válida:[/red] {escape(str(e))}")
        return EXIT_USAGE
    results = analyzer.analyze()
    # Persist before rendering so a display failure never loses the analysis.
    analyzer.save_to_database(db_path)
    _export_results(args, results)
    analyzer.print_rich_summary()
    return _exit_code(results)


def _exit_code(results: dict) -> int:
    score = results.get("trust_score") or {}
    dangerous = score.get("blacklisted") or score.get("rating") == "PELIGROSA"
    return EXIT_DANGEROUS if dangerous else EXIT_OK


def _export_results(args: argparse.Namespace, results: dict) -> None:
    try:
        output_dir = Path(args.output_dir).expanduser()
        if args.output == "json":
            path = export_json(results, output_dir)
            console.print(f"[green]✅ Resultados exportados a {escape(str(path))}[/green]")
        elif args.output == "html":
            path = export_html(results, output_dir)
            console.print(f"[green]✅ Resultados exportados a {escape(str(path))}[/green]")
    except OSError as e:
        console.print(f"[red]❌ No se pudo escribir en {escape(str(args.output_dir))}:[/red] {escape(str(e))}")


def _print_query_results(results: list[tuple]) -> None:
    console.print("[cyan]📊 CONSULTA DE ANÁLISIS PREVIOS[/cyan]")
    if not results:
        console.print("[yellow]⚠️ No se encontraron análisis previos en la DB[/yellow]")
        return
    table = Table(show_header=True, header_style="bold cyan", expand=True)
    table.add_column("ID", no_wrap=True)
    table.add_column("URL", overflow="fold")
    table.add_column("Fecha", no_wrap=True)
    table.add_column("Score", no_wrap=True)
    table.add_column("Rating", no_wrap=True)
    table.add_column("Dominio", overflow="fold")
    for row in results:
        idv, url, date, score, maxs, _pct, rating, dom = row
        datef = date[:19] if date else "N/A"
        table.add_row(str(idv), escape(str(url)), datef, f"{score}/{maxs}", escape(str(rating)), escape(str(dom)))
    console.print(table)
