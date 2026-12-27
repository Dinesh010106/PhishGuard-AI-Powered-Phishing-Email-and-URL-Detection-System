
import sqlite3
from pathlib import Path

DB_PATH = Path(__file__).resolve().parent / "phishguard.db"


def get_connection():
    connection = sqlite3.connect(DB_PATH)
    connection.row_factory = sqlite3.Row
    return connection


def initialize_database():

    with get_connection() as connection:
        connection.execute("""
            CREATE TABLE IF NOT EXISTS scan_history (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                url TEXT NOT NULL,
                status TEXT NOT NULL,
                risk_score INTEGER NOT NULL,
                risk_level TEXT NOT NULL,
                reasons TEXT NOT NULL,
                scanned_at TEXT NOT NULL DEFAULT
                    (datetime('now', 'localtime'))
            )
        """)

        connection.commit()


def save_scan(result):

    reasons = "\n".join(result["reasons"])

    with get_connection() as connection:
        connection.execute("""
            INSERT INTO scan_history
            (url, status, risk_score, risk_level, reasons)
            VALUES (?, ?, ?, ?, ?)
        """, (
            result["url"],
            result["status"],
            result["risk_score"],
            result["risk_level"],
            reasons
        ))

        connection.commit()


def get_recent_scans(limit=10):

    with get_connection() as connection:
        rows = connection.execute("""
            SELECT id, url, status, risk_score,
                   risk_level, reasons, scanned_at
            FROM scan_history
            ORDER BY id DESC
            LIMIT ?
        """, (limit,)).fetchall()

        return [dict(row) for row in rows]


def get_statistics():

    with get_connection() as connection:
        row = connection.execute("""
            SELECT
                COUNT(*) AS total,
                SUM(CASE WHEN risk_level IN ('High', 'Medium')
                    THEN 1 ELSE 0 END) AS threats,
                SUM(CASE WHEN risk_level = 'Low'
                    THEN 1 ELSE 0 END) AS safe
            FROM scan_history
        """).fetchone()

        return {
            "total": row["total"] or 0,
            "threats": row["threats"] or 0,
            "safe": row["safe"] or 0
        }

def get_analytics():

    with get_connection() as connection:

        risk_rows = connection.execute("""
            SELECT risk_level, COUNT(*) AS total
            FROM scan_history
            GROUP BY risk_level
        """).fetchall()

        daily_rows = connection.execute("""
            SELECT
                DATE(scanned_at) AS scan_date,
                COUNT(*) AS total
            FROM scan_history
            WHERE scanned_at >= datetime('now', 'localtime', '-6 days')
            GROUP BY DATE(scanned_at)
            ORDER BY scan_date
        """).fetchall()

        risk_distribution = {
            "Low": 0,
            "Medium": 0,
            "High": 0
        }

        for row in risk_rows:
            risk_distribution[row["risk_level"]] = row["total"]

        return {
            "risk_distribution": risk_distribution,
            "daily_scans": [
                {
                    "date": row["scan_date"],
                    "total": row["total"]
                }
                for row in daily_rows
            ]
        }
