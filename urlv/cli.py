"""Command-line interface for urlV."""

from __future__ import annotations

import argparse
from pathlib import Path

from dotenv import load_dotenv
from rich.console import Console

from urlv.analyzer import WebsiteTrustAnalyzer
from urlv.render import export_html, export_json, print_safe_tips
from urlv.storage import default_db_path

console = Console()
PROJECT_ROOT = Path(__file__).resolve().parent.parent


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Trust Analyzer v5.1")
    parser.add_argument("url", nargs="?", help="URL a analizar")
    parser.add_argument("--query", "-q", action="store_true", help="Consultar histórico en DB")
    parser.add_argument("--domain", "-d", type=str, help="Filtrar consulta por dominio")
    parser.add_argument("--limit", "-l", type=int, default=10, help="Límite de resultados de consulta")
    parser.add_argument("--api-key", type=str, help="Google Safe Browsing API Key")
    parser.add_argument("--output", choices=["json", "html"], help="Exportar resultados")
    parser.add_argument("--output-dir", default=".", help="Directorio de salida para report.json/report.html")
    parser.add_argument("--safe-tips", action="store_true", help="Muestra el decálogo de seguridad")
    parser.add_argument("--verbose", "-v", action="store_true", help="Muestra progreso y detalles técnicos")
    parser.add_argument("--virustotal", action="store_true", help="Fuerza VirusTotal si hay VIRUSTOTAL_API_KEY")
    return parser


def main(argv: list[str] | None = None) -> None:
    args = build_parser().parse_args(argv)
    load_dotenv(PROJECT_ROOT / ".env")
    db_path = default_db_path(PROJECT_ROOT)

    if args.safe_tips:
        print_safe_tips()
        return

    if args.query:
        _print_query_results(WebsiteTrustAnalyzer.query_database(db_path, args.domain, args.limit))
        return

    url = args.url or input("Ingresa la URL a analizar: ").strip()
    if not url:
        console.print("[red]❌ Debes proporcionar una URL[/red]")
        return

    analyzer = WebsiteTrustAnalyzer(
        url,
        args.api_key,
        verbose=args.verbose,
        force_virustotal=args.virustotal,
    )
    results = analyzer.analyze()
    analyzer.print_rich_summary()
    analyzer.save_to_database(db_path)
    _print_skipped_summary(results)

    output_dir = Path(args.output_dir)
    if args.output == "json":
        path = export_json(results, output_dir)
        console.print(f"[green]✅ Resultados exportados a {path}[/green]")
    elif args.output == "html":
        path = export_html(results, output_dir)
        console.print(f"[green]✅ Resultados exportados a {path}[/green]")

    console.print("\n[cyan]ℹ️ Para consultar análisis previos usa:[/cyan]")
    console.print(f"   python main.py --query --domain {analyzer.domain}\n")


def _print_query_results(results: list[tuple]) -> None:
    console.print("[cyan]📊 CONSULTA DE ANÁLISIS PREVIOS[/cyan]")
    if not results:
        console.print("[yellow]⚠️ No se encontraron análisis previos en la DB[/yellow]")
        return
    print(f"{'ID':<4} {'URL':<40} {'Fecha':<20} {'Score':<10} {'Rating':<15} {'Dominio':<25}")
    print("=" * 120)
    for row in results:
        idv, url, date, score, maxs, _pct, rating, dom = row
        datef = date[:19] if date else "N/A"
        print(f"{idv:<4} {url[:39]:<40} {datef:<20} {score}/{maxs:<8} {rating:<15} {dom:<25}")


def _print_skipped_summary(results: dict) -> None:
    skipped = results.get("trust_score", {}).get("skipped_checks", [])
    if not skipped:
        return
    checks = ", ".join(item.get("check", "?") for item in skipped)
    console.print(f"[yellow]⚠️ Checks omitidos:[/yellow] {checks}")
