from __future__ import annotations

import json
import os
import sqlite3
import time
from pathlib import Path
from typing import Any


class Store:
    """SQLite persistence for resumable scans and run/artifact cleanup ledgers."""

    def __init__(self, path: str | Path) -> None:
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._init_db()

    def _connect(self) -> sqlite3.Connection:
        c = sqlite3.connect(str(self.path), timeout=30.0)
        c.execute("PRAGMA journal_mode=WAL")
        return c

    def _init_db(self) -> None:
        with self._connect() as c:
            c.executescript(
                """
                CREATE TABLE IF NOT EXISTS scans (
                    url TEXT NOT NULL,
                    opts_hash TEXT NOT NULL,
                    ts REAL NOT NULL,
                    verdict TEXT NOT NULL,
                    result_json TEXT NOT NULL,
                    PRIMARY KEY (url, opts_hash)
                );
                CREATE TABLE IF NOT EXISTS runs (
                    run_id TEXT PRIMARY KEY,
                    ts REAL NOT NULL,
                    action TEXT NOT NULL,
                    note TEXT,
                    result_json TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS artifacts (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    run_id TEXT NOT NULL,
                    target TEXT NOT NULL,
                    kind TEXT NOT NULL,
                    locator TEXT NOT NULL,
                    cleaned INTEGER NOT NULL,
                    note TEXT,
                    ts REAL NOT NULL
                );
                """
            )
        try:
            os.chmod(self.path, 0o600)
        except OSError:
            pass

    def save_scan(self, url: str, opts_hash: str, result: dict[str, Any]) -> None:
        with self._connect() as c:
            c.execute("INSERT OR REPLACE INTO scans (url, opts_hash, ts, verdict, result_json) VALUES (?,?,?,?,?)",
                      (url, opts_hash, time.time(), result.get("cve_verdict", ""), json.dumps(result, default=str)))

    def get_scan(self, url: str, opts_hash: str, max_age_s: float = 86400.0) -> dict[str, Any] | None:
        with self._connect() as c:
            row = c.execute("SELECT ts, result_json FROM scans WHERE url=? AND opts_hash=?",
                            (url, opts_hash)).fetchone()
        if not row:
            return None
        ts, blob = row
        if time.time() - ts > max_age_s or time.time() < ts:
            return None
        r = json.loads(blob)
        if r.get("cve_verdict") == "ERROR":
            return None
        r["from_cache"] = True
        return r

    def save_run(self, run_id: str, action: str, note: str, result: dict[str, Any]) -> None:
        with self._connect() as c:
            c.execute("INSERT OR REPLACE INTO runs (run_id, ts, action, note, result_json) VALUES (?,?,?,?,?)",
                      (run_id, time.time(), action, note, json.dumps(result, default=str)))

    def record_artifact(self, run_id: str, target: str, kind: str, locator: str,
                        cleaned: bool, note: str = "") -> None:
        with self._connect() as c:
            c.execute("INSERT INTO artifacts (run_id, target, kind, locator, cleaned, note, ts) VALUES (?,?,?,?,?,?,?)",
                      (run_id, target, kind, locator, int(bool(cleaned)), note, time.time()))

    def list_artifacts(self, run_id: str) -> list[dict[str, Any]]:
        with self._connect() as c:
            rows = c.execute("SELECT target, kind, locator, cleaned, note, ts FROM artifacts WHERE run_id=? ORDER BY id",
                             (run_id,)).fetchall()
        return [{"target": r[0], "kind": r[1], "locator": r[2],
                 "cleaned": bool(r[3]), "note": r[4], "ts": r[5]} for r in rows]
