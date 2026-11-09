"""SQLite persistence for urlV analysis history and errors."""

from __future__ import annotations

import json
import sqlite3
from contextlib import closing
from pathlib import Path
from typing import Any

from urlv.paths import data_dir


def default_db_path(project_root: Path | None = None) -> str:
    root = project_root or data_dir()
    return str(root / "trust_analysis.db")


def log_error_to_database(db_path: str, entry: dict[str, Any]) -> None:
    try:
        with closing(sqlite3.connect(db_path, timeout=10)) as conn, conn:
            cur = conn.cursor()
            cur.execute(
                """CREATE TABLE IF NOT EXISTS audit_errors(
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp TEXT,
                    url TEXT,
                    method TEXT,
                    error_message TEXT,
                    trace TEXT
                )"""
            )
            cur.execute(
                "INSERT INTO audit_errors(timestamp,url,method,error_message,trace) VALUES(?,?,?,?,?)",
                (
                    entry["timestamp"],
                    entry["url"],
                    entry["method"],
                    entry["error_message"],
                    entry["trace"],
                ),
            )
    except Exception:
        pass


def save_results(db_path: str, url: str, domain: str, results: dict[str, Any]) -> None:
    with closing(sqlite3.connect(db_path, timeout=10)) as conn, conn:
        cursor = conn.cursor()
        cursor.execute(
            """CREATE TABLE IF NOT EXISTS trust_analysis (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                url TEXT,
                domain TEXT,
                analysis_date TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                trust_score INTEGER,
                max_possible_score INTEGER,
                percentage REAL,
                rating TEXT,
                raw_data TEXT
            )"""
        )
        cursor.execute("CREATE INDEX IF NOT EXISTS idx_trust_analysis_domain ON trust_analysis(domain)")
        score = results.get("trust_score", {})
        cursor.execute(
            """INSERT INTO trust_analysis (
                url, domain, trust_score, max_possible_score, percentage, rating, raw_data
            ) VALUES (?, ?, ?, ?, ?, ?, ?)""",
            (
                url,
                domain,
                score.get("score", 0),
                score.get("max", 0),
                score.get("percentage", 0.0),
                score.get("rating", ""),
                json.dumps(results, separators=(",", ":"), default=str),
            ),
        )


def save_ip_scan_conclusions(db_path: str, results: dict[str, Any]) -> None:
    with closing(sqlite3.connect(db_path, timeout=10)) as conn, conn:
        cursor = conn.cursor()
        cursor.execute(
            """CREATE TABLE IF NOT EXISTS ip_scan_conclusions (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                ip TEXT NOT NULL,
                analysis_date TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                rating TEXT,
                percentage REAL,
                actor_type TEXT,
                activity_type TEXT,
                confidence TEXT,
                logs_dir TEXT,
                matched_lines INTEGER,
                betty_activity_summary TEXT,
                local_audit_summary TEXT,
                operational_summary TEXT,
                informational_summary TEXT,
                conclusions TEXT,
                raw_data TEXT
            )"""
        )
        _ensure_column(cursor, "ip_scan_conclusions", "betty_activity_summary", "TEXT")
        _ensure_column(cursor, "ip_scan_conclusions", "local_audit_summary", "TEXT")
        _ensure_column(cursor, "ip_scan_conclusions", "operational_summary", "TEXT")
        _ensure_column(cursor, "ip_scan_conclusions", "informational_summary", "TEXT")
        cursor.execute("CREATE INDEX IF NOT EXISTS idx_ip_scan_conclusions_ip ON ip_scan_conclusions(ip)")
        score = results.get("trust_score", {})
        activity = results.get("activity", {})
        logs = results.get("logs", {})
        local_audit = results.get("local_audit", {})
        report = results.get("scan_report", {})
        betty_activity = _activity_conclusion(results.get("conclusions", []))
        cursor.execute(
            """INSERT INTO ip_scan_conclusions (
                ip, rating, percentage, actor_type, activity_type, confidence,
                logs_dir, matched_lines, betty_activity_summary, local_audit_summary,
                operational_summary, informational_summary,
                conclusions, raw_data
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            (
                results.get("ip", ""),
                score.get("rating", ""),
                score.get("percentage", 0.0),
                activity.get("actor_type", ""),
                activity.get("activity_type", ""),
                activity.get("confidence", ""),
                logs.get("logs_dir", ""),
                logs.get("matched_lines", 0),
                betty_activity,
                json.dumps(local_audit.get("summary", {}), indent=2, default=str),
                report.get("operational_summary", ""),
                report.get("informational_summary", ""),
                json.dumps(results.get("conclusions", []), indent=2, default=str),
                json.dumps(results, separators=(",", ":"), default=str),
            ),
        )


def _activity_conclusion(conclusions: list[dict[str, Any]]) -> str:
    for item in conclusions:
        if item.get("title") == "Actividad en BETTY":
            return str(item.get("detail", ""))
    return ""


def _ensure_column(cursor: sqlite3.Cursor, table: str, column: str, column_type: str) -> None:
    existing = {row[1] for row in cursor.execute(f"PRAGMA table_info({table})")}
    if column not in existing:
        cursor.execute(f"ALTER TABLE {table} ADD COLUMN {column} {column_type}")


def query_database(db_path: str, domain: str | None = None, limit: int = 10) -> list[tuple]:
    if not Path(db_path).exists():
        return []
    try:
        with closing(sqlite3.connect(db_path, timeout=10)) as conn, conn:
            cursor = conn.cursor()
            cursor.execute(
                "SELECT name FROM sqlite_master WHERE type='table' AND name='trust_analysis'"
            )
            if not cursor.fetchone():
                return []
            if domain:
                cursor.execute(
                    """SELECT id, url, analysis_date, trust_score, max_possible_score,
                              percentage, rating, domain
                       FROM trust_analysis
                       WHERE domain LIKE ?
                       ORDER BY analysis_date DESC LIMIT ?""",
                    (f"%{domain}%", limit),
                )
            else:
                cursor.execute(
                    """SELECT id, url, analysis_date, trust_score, max_possible_score,
                              percentage, rating, domain
                       FROM trust_analysis
                       ORDER BY analysis_date DESC LIMIT ?""",
                    (limit,),
                )
            return cursor.fetchall()
    except Exception as e:
        print(f"❌ Error consultando DB: {e}")
        return []
