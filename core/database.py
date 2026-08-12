import sqlite3
from pathlib import Path
from datetime import datetime

DB_PATH = Path(__file__).resolve().parent.parent / "data" / "phishsentry.db"

def _connect():
    con = sqlite3.connect(DB_PATH)
    con.row_factory = sqlite3.Row
    return con

def init_db():
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    with _connect() as con:
        con.execute("""
            CREATE TABLE IF NOT EXISTS scans (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                created_at TEXT NOT NULL,
                scan_type TEXT NOT NULL,
                target TEXT NOT NULL,
                risk_score INTEGER NOT NULL,
                severity TEXT NOT NULL,
                verdict TEXT NOT NULL,
                ml_probability REAL NOT NULL
            )
        """)
        con.commit()

def add_scan(scan_type, target, risk_score, severity, verdict, ml_probability):
    created_at = datetime.now().isoformat(timespec="seconds")
    with _connect() as con:
        cur = con.execute(
            """INSERT INTO scans
               (created_at, scan_type, target, risk_score, severity, verdict, ml_probability)
               VALUES (?, ?, ?, ?, ?, ?, ?)""",
            (created_at, scan_type, target[:500], int(risk_score), severity, verdict, float(ml_probability))
        )
        con.commit()
        return cur.lastrowid

def history(limit=100):
    with _connect() as con:
        rows = con.execute(
            """SELECT id, created_at, scan_type, target, risk_score, severity, verdict, ml_probability
               FROM scans ORDER BY id DESC LIMIT ?""",
            (int(limit),)
        ).fetchall()
        return [dict(r) for r in rows]

def stats():
    with _connect() as con:
        total = con.execute("SELECT COUNT(*) FROM scans").fetchone()[0]
        threats = con.execute("SELECT COUNT(*) FROM scans WHERE risk_score >= 60").fetchone()[0]
        avg = con.execute("SELECT COALESCE(AVG(risk_score), 0) FROM scans").fetchone()[0]
        critical = con.execute("SELECT COUNT(*) FROM scans WHERE severity='Critical'").fetchone()[0]
    return {
        "total_scans": total,
        "threats_detected": threats,
        "average_risk": round(avg, 1),
        "critical_alerts": critical
    }
