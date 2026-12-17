"""SQLite persistence layer for users and anonymized password audit telemetry."""

from __future__ import annotations

import json
import os
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timezone
from typing import Any, Iterator

from werkzeug.security import check_password_hash, generate_password_hash

DEFAULT_DB_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "passguard.db")


@contextmanager
def get_connection(db_path: str = DEFAULT_DB_PATH) -> Iterator[sqlite3.Connection]:
    conn = sqlite3.connect(db_path)
    conn.row_factory = sqlite3.Row
    try:
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def init_db(db_path: str = DEFAULT_DB_PATH) -> None:
    """Create tables if they do not already exist."""
    with get_connection(db_path) as conn:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT UNIQUE NOT NULL,
                email TEXT UNIQUE NOT NULL,
                password_hash TEXT NOT NULL,
                created_at TEXT NOT NULL
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS audit_logs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER,
                password_length INTEGER NOT NULL,
                entropy_bits REAL NOT NULL,
                effective_entropy_bits REAL NOT NULL,
                score INTEGER NOT NULL,
                rating TEXT NOT NULL,
                has_upper INTEGER NOT NULL,
                has_lower INTEGER NOT NULL,
                has_digit INTEGER NOT NULL,
                has_symbol INTEGER NOT NULL,
                issue_tags TEXT NOT NULL,
                checked_at TEXT NOT NULL,
                FOREIGN KEY (user_id) REFERENCES users (id)
            )
            """
        )
        conn.commit()


def create_user(username: str, email: str, password: str, db_path: str = DEFAULT_DB_PATH) -> tuple[bool, str]:
    """Register a user with a salted PBKDF2/scrypt hash (plaintext is never stored)."""
    username = username.strip()
    email = email.strip().lower()
    if len(username) < 3:
        return False, "Username must be at least 3 characters."
    if "@" not in email or "." not in email:
        return False, "Please enter a valid email address."
    if len(password) < 8:
        return False, "Account password must be at least 8 characters."

    password_hash = generate_password_hash(password, method="pbkdf2:sha256:600000")
    now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")

    try:
        with get_connection(db_path) as conn:
            conn.execute(
                "INSERT INTO users (username, email, password_hash, created_at) VALUES (?, ?, ?, ?)",
                (username, email, password_hash, now),
            )
            conn.commit()
        return True, "Account created securely with salted PBKDF2-SHA256 hashing."
    except sqlite3.IntegrityError:
        return False, "Username or email is already registered."


def verify_user(identifier: str, password: str, db_path: str = DEFAULT_DB_PATH) -> dict[str, Any] | None:
    """Authenticate by username or email."""
    ident = identifier.strip()
    with get_connection(db_path) as conn:
        row = conn.execute(
            "SELECT * FROM users WHERE username = ? OR email = ?",
            (ident, ident.lower()),
        ).fetchone()
    if row and check_password_hash(row["password_hash"], password):
        return dict(row)
    return None


def log_audit(
    analysis: dict[str, Any],
    user_id: int | None = None,
    db_path: str = DEFAULT_DB_PATH,
) -> int:
    """Record anonymized password strength metrics (never stores plaintext password)."""
    now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    tags = json.dumps(analysis.get("issue_tags", []))
    with get_connection(db_path) as conn:
        cur = conn.execute(
            """
            INSERT INTO audit_logs (
                user_id, password_length, entropy_bits, effective_entropy_bits,
                score, rating, has_upper, has_lower, has_digit, has_symbol,
                issue_tags, checked_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                user_id,
                int(analysis["length"]),
                float(analysis["entropy_bits"]),
                float(analysis["effective_entropy_bits"]),
                int(analysis["score"]),
                str(analysis["rating"]),
                1 if analysis["has_upper"] else 0,
                1 if analysis["has_lower"] else 0,
                1 if analysis["has_digit"] else 0,
                1 if analysis["has_symbol"] else 0,
                tags,
                now,
            ),
        )
        conn.commit()
        return int(cur.lastrowid)


def get_dashboard_stats(user_id: int | None = None, db_path: str = DEFAULT_DB_PATH) -> dict[str, Any]:
    """Aggregate audit metrics for the analytics dashboard."""
    with get_connection(db_path) as conn:
        summary = conn.execute(
            """
            SELECT
                COUNT(*) AS total_checks,
                COALESCE(ROUND(AVG(score), 1), 0) AS avg_score,
                COALESCE(ROUND(AVG(effective_entropy_bits), 1), 0) AS avg_entropy,
                COALESCE(ROUND(AVG(password_length), 1), 0) AS avg_length
            FROM audit_logs
            """
        ).fetchone()

        rating_rows = conn.execute(
            "SELECT rating, COUNT(*) AS count FROM audit_logs GROUP BY rating"
        ).fetchall()

        all_tags_rows = conn.execute("SELECT issue_tags FROM audit_logs").fetchall()

        if user_id is not None:
            recent_rows = conn.execute(
                """
                SELECT a.*, COALESCE(u.username, 'Guest') AS username
                FROM audit_logs a
                LEFT JOIN users u ON a.user_id = u.id
                WHERE a.user_id = ?
                ORDER BY a.id DESC LIMIT 15
                """,
                (user_id,),
            ).fetchall()
        else:
            recent_rows = conn.execute(
                """
                SELECT a.*, COALESCE(u.username, 'Guest') AS username
                FROM audit_logs a
                LEFT JOIN users u ON a.user_id = u.id
                ORDER BY a.id DESC LIMIT 15
                """
            ).fetchall()

    rating_counts = {
        "Critical": 0,
        "Weak": 0,
        "Fair": 0,
        "Strong": 0,
        "Very Strong": 0,
    }
    for r in rating_rows:
        rating_counts[r["rating"]] = r["count"]

    issue_counts: dict[str, int] = {}
    for row in all_tags_rows:
        for tag in json.loads(row["issue_tags"]):
            issue_counts[tag] = issue_counts.get(tag, 0) + 1

    recent_logs = []
    for row in recent_rows:
        item = dict(row)
        item["issue_tags"] = json.loads(item["issue_tags"])
        recent_logs.append(item)

    return {
        "total_checks": summary["total_checks"],
        "avg_score": summary["avg_score"],
        "avg_entropy": summary["avg_entropy"],
        "avg_length": summary["avg_length"],
        "rating_counts": rating_counts,
        "issue_counts": issue_counts,
        "recent_logs": recent_logs,
    }


def get_backend_snapshot(db_path: str = DEFAULT_DB_PATH) -> dict[str, Any]:
    """Return live SQLite rows for the Backend Data Inspector view."""
    with get_connection(db_path) as conn:
        users = [
            dict(r)
            for r in conn.execute(
                "SELECT id, username, email, password_hash, created_at FROM users ORDER BY id DESC LIMIT 20"
            ).fetchall()
        ]
        logs = [
            dict(r)
            for r in conn.execute(
                """
                SELECT id, user_id, password_length, entropy_bits, effective_entropy_bits,
                       score, rating, issue_tags, checked_at
                FROM audit_logs
                ORDER BY id DESC LIMIT 25
                """
            ).fetchall()
        ]
        user_count = conn.execute("SELECT COUNT(*) FROM users").fetchone()[0]
        log_count = conn.execute("SELECT COUNT(*) FROM audit_logs").fetchone()[0]

    return {
        "db_path": db_path,
        "user_count": user_count,
        "log_count": log_count,
        "users": users,
        "audit_logs": logs,
    }
