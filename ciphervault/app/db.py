"""SQLite helpers: connection per request, schema init, activity logging, time utils."""
import sqlite3
from datetime import datetime, timedelta, timezone
from pathlib import Path

from flask import current_app, g, request

SCHEMA_PATH = Path(__file__).resolve().parent.parent / "database" / "schema.sql"


def utcnow() -> datetime:
    return datetime.now(timezone.utc).replace(microsecond=0)


def iso(dt: datetime) -> str:
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ")


def now_iso() -> str:
    return iso(utcnow())


def parse_iso(value: str | None):
    if not value:
        return None
    return datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)


def in_minutes(minutes: int) -> str:
    return iso(utcnow() + timedelta(minutes=minutes))


def connect(path: str) -> sqlite3.Connection:
    conn = sqlite3.connect(path, timeout=15)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    return conn


def get_db() -> sqlite3.Connection:
    if "db" not in g:
        g.db = connect(current_app.config["DATABASE_PATH"])
    return g.db


def close_db(_exc=None):
    db = g.pop("db", None)
    if db is not None:
        db.close()


def init_db(path: str) -> None:
    Path(path).parent.mkdir(parents=True, exist_ok=True)
    conn = connect(path)
    try:
        conn.execute("PRAGMA journal_mode = WAL")
        conn.executescript(SCHEMA_PATH.read_text(encoding="utf-8"))
        conn.commit()
    finally:
        conn.close()


def client_ip() -> str:
    return (request.remote_addr or "")[:45] if request else ""


def log_activity(user_id, action: str, detail: str = "") -> None:
    db = get_db()
    db.execute(
        "INSERT INTO activity_log (user_id, action, detail, ip_address) VALUES (?, ?, ?, ?)",
        (user_id, action, detail[:300], client_ip()),
    )
    db.commit()
