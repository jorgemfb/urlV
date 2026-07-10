"""SQLite persistence for urlV analysis history and errors."""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path
from typing import Any


def default_db_path(project_root: Path | None = None) -> str:
    root = project_root or Path(__file__).resolve().parent.parent
    return str(root / "trust_analysis.db")


def log_error_to_database(db_path: str, entry: dict[str, Any]) -> None:
    try:
        with sqlite3.connect(db_path, timeout=10) as conn:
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
    with sqlite3.connect(db_path) as conn:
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
                json.dumps(results, indent=2, default=str),
            ),
        )


def query_database(db_path: str, domain: str | None = None, limit: int = 10) -> list[tuple]:
    if not Path(db_path).exists():
        return []
    try:
        with sqlite3.connect(db_path) as conn:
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
