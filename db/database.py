"""
Database module — SQLite backend for BugHunter AI
Stores sessions, findings, scan history, and AI analysis results.
"""

from __future__ import annotations

import sqlite3
import json
import os
from datetime import datetime

from config import _has_symlink_or_reparse_ancestor, _is_symlink_or_reparse

_DEFAULT_DB_PATH = os.path.join(os.path.dirname(os.path.dirname(__file__)), "bughunter.db")
DB_PATH = os.environ.get("BUGHUNTER_DB_PATH") or _DEFAULT_DB_PATH
_INITIALIZED_PATHS: set[str] = set()


def _validate_db_path(path: str) -> str:
    abs_path = os.path.abspath(os.fspath(path))
    if _is_symlink_or_reparse(abs_path) or _has_symlink_or_reparse_ancestor(abs_path):
        raise ValueError("Refusing to open SQLite database through symlink or reparse point.")
    parent = os.path.dirname(abs_path)
    if parent:
        os.makedirs(parent, exist_ok=True)
        if _is_symlink_or_reparse(abs_path) or _has_symlink_or_reparse_ancestor(abs_path):
            raise ValueError("Refusing to open SQLite database through symlink or reparse point.")
    return abs_path


def set_db_path(path: str) -> str:
    """Point DB_PATH to an explicit file path and initialize schema."""
    global DB_PATH
    DB_PATH = _validate_db_path(path)
    init_db()
    return DB_PATH


def get_conn():
    safe_path = _validate_db_path(DB_PATH)
    conn = sqlite3.connect(safe_path, timeout=10.0)
    conn.row_factory = sqlite3.Row
    return conn


def _ensure_db():
    safe_path = _validate_db_path(DB_PATH)
    if safe_path not in _INITIALIZED_PATHS or not os.path.exists(safe_path):
        init_db()


def init_db():
    safe_path = _validate_db_path(DB_PATH)
    conn = get_conn()
    try:
        c = conn.cursor()
        c.execute("PRAGMA journal_mode=WAL;")

        c.execute("""
            CREATE TABLE IF NOT EXISTS sessions (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                target TEXT NOT NULL,
                created_at TEXT DEFAULT (datetime('now')),
                notes TEXT
            )
        """)

        c.execute("""
            CREATE TABLE IF NOT EXISTS findings (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                session_id INTEGER,
                vuln_type TEXT,
                severity TEXT,
                title TEXT,
                description TEXT,
                url TEXT,
                parameter TEXT,
                payload TEXT,
                evidence TEXT,
                cvss_score REAL,
                created_at TEXT DEFAULT (datetime('now')),
                FOREIGN KEY (session_id) REFERENCES sessions(id)
            )
        """)

        c.execute("""
            CREATE TABLE IF NOT EXISTS scan_history (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                session_id INTEGER,
                module TEXT,
                target TEXT,
                result TEXT,
                created_at TEXT DEFAULT (datetime('now')),
                FOREIGN KEY (session_id) REFERENCES sessions(id)
            )
        """)

        c.execute("""
            CREATE TABLE IF NOT EXISTS exploit_cache (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                query TEXT,
                source TEXT,
                result TEXT,
                cached_at TEXT DEFAULT (datetime('now'))
            )
        """)

        conn.commit()
        _INITIALIZED_PATHS.add(safe_path)
    finally:
        conn.close()


def new_session(target: str, notes: str = "") -> int:
    _ensure_db()
    conn = get_conn()
    try:
        c = conn.cursor()
        c.execute("INSERT INTO sessions (target, notes) VALUES (?, ?)", (target, notes))
        conn.commit()
        return c.lastrowid
    finally:
        conn.close()


def add_finding(session_id: int, vuln_type: str, severity: str, title: str,
                description: str, url: str, parameter: str = "", payload: str = "",
                evidence: str = "", cvss_score: float = 0.0) -> int:
    _ensure_db()
    conn = get_conn()
    try:
        c = conn.cursor()
        c.execute("""
            INSERT INTO findings
            (session_id, vuln_type, severity, title, description, url, parameter, payload, evidence, cvss_score)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """, (session_id, vuln_type, severity, title, description, url, parameter, payload, evidence, cvss_score))
        conn.commit()
        return c.lastrowid
    finally:
        conn.close()


def log_scan(session_id: int, module: str, target: str, result: dict):
    _ensure_db()
    conn = get_conn()
    try:
        c = conn.cursor()
        c.execute("""
            INSERT INTO scan_history (session_id, module, target, result)
            VALUES (?, ?, ?, ?)
        """, (session_id, module, target, json.dumps(result)))
        conn.commit()
    finally:
        conn.close()


def get_findings(session_id: int) -> list:
    _ensure_db()
    conn = get_conn()
    try:
        c = conn.cursor()
        c.execute("SELECT * FROM findings WHERE session_id=? ORDER BY cvss_score DESC", (session_id,))
        return [dict(r) for r in c.fetchall()]
    finally:
        conn.close()


def get_sessions() -> list:
    _ensure_db()
    conn = get_conn()
    try:
        c = conn.cursor()
        c.execute("SELECT s.*, COUNT(f.id) as finding_count FROM sessions s LEFT JOIN findings f ON f.session_id=s.id GROUP BY s.id ORDER BY s.created_at DESC")
        return [dict(r) for r in c.fetchall()]
    finally:
        conn.close()


def cache_exploit(query: str, source: str, result: dict):
    _ensure_db()
    conn = get_conn()
    try:
        c = conn.cursor()
        c.execute("INSERT INTO exploit_cache (query, source, result) VALUES (?, ?, ?)",
                  (query, source, json.dumps(result)))
        conn.commit()
    finally:
        conn.close()


def get_cached_exploit(query: str, source: str) -> dict | None:
    _ensure_db()
    conn = get_conn()
    try:
        c = conn.cursor()
        c.execute("""
            SELECT result FROM exploit_cache
            WHERE query=? AND source=?
            AND cached_at > datetime('now', '-1 hour')
            ORDER BY cached_at DESC LIMIT 1
        """, (query, source))
        row = c.fetchone()
        if row:
            return json.loads(row["result"])
        return None
    finally:
        conn.close()
