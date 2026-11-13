"""Verdict cache (SQLite), so re-running on an unchanged repository makes no model calls.

A verdict is keyed by a hash of the code at the trace hops, the trace and route (the seed
bundle), the rule's version, the prompt version and both model ids. Code-triage answers are
kept in a second table keyed the same way on the candidate's payload. Only answers the model
actually gave are stored: budget stops, refusals and invalid output are retried next time.
The file holds verdicts and code quotes, never credentials.
"""
from __future__ import annotations

import hashlib
import json
import os
import sqlite3
import threading
import time
from typing import Optional

SCHEMA = 1


def key(*parts: str) -> str:
    return hashlib.sha256("\x1f".join(parts).encode("utf-8")).hexdigest()


class Cache:
    def __init__(self, path: Optional[str]):
        self.path = path
        self._lock = threading.Lock()
        self._db = None
        self.hits = 0
        if path:
            os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
            self._db = sqlite3.connect(path, check_same_thread=False)
            self._db.execute("CREATE TABLE IF NOT EXISTS meta (k TEXT PRIMARY KEY, v TEXT)")
            self._db.execute("CREATE TABLE IF NOT EXISTS verdicts (k TEXT PRIMARY KEY, v TEXT, ts REAL)")
            self._db.execute("CREATE TABLE IF NOT EXISTS answers (k TEXT PRIMARY KEY, v TEXT, ts REAL)")
            row = self._db.execute("SELECT v FROM meta WHERE k = 'schema'").fetchone()
            if row is None:
                self._db.execute("INSERT INTO meta VALUES ('schema', ?)", (str(SCHEMA),))
            elif row[0] != str(SCHEMA):
                self._db.execute("DELETE FROM verdicts")
                self._db.execute("DELETE FROM answers")
                self._db.execute("UPDATE meta SET v = ? WHERE k = 'schema'", (str(SCHEMA),))
            self._db.commit()

    def _get(self, table: str, k: str) -> Optional[dict]:
        if self._db is None:
            return None
        with self._lock:
            row = self._db.execute(f"SELECT v FROM {table} WHERE k = ?", (k,)).fetchone()
        if row is None:
            return None
        try:
            self.hits += 1
            return json.loads(row[0])
        except ValueError:
            return None

    def _put(self, table: str, k: str, value) -> None:
        if self._db is None:
            return
        with self._lock:
            self._db.execute(f"INSERT OR REPLACE INTO {table} VALUES (?, ?, ?)", (k, json.dumps(value), time.time()))
            self._db.commit()

    def get(self, k: str) -> Optional[dict]:
        return self._get("verdicts", k)

    def put(self, k: str, value: dict) -> None:
        self._put("verdicts", k, value)

    def get_answer(self, k: str):
        return self._get("answers", k)

    def put_answer(self, k: str, value) -> None:
        self._put("answers", k, value)

    def close(self):
        if self._db is not None:
            with self._lock:
                self._db.close()
                self._db = None
