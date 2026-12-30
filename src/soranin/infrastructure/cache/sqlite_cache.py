"""SQLite-backed TTL cache for HTTP and OSINT provider responses."""

from __future__ import annotations

import contextlib
import hashlib
import json
import sqlite3
import threading
import time
from pathlib import Path
from typing import Any


class SQLiteCache:
    """Thread-safe local SQLite cache implementing CachePort."""

    def __init__(self, db_path: Path, default_ttl_seconds: int = 86_400) -> None:
        self._db_path = db_path
        self._default_ttl_seconds = max(1, default_ttl_seconds)
        self._lock = threading.Lock()
        self._init_db()

    def _init_db(self) -> None:
        self._db_path.parent.mkdir(parents=True, exist_ok=True)
        with self._lock, contextlib.closing(sqlite3.connect(self._db_path)) as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS response_cache (
                    cache_key TEXT PRIMARY KEY,
                    payload TEXT NOT NULL,
                    expires_at REAL NOT NULL
                )
                """
            )
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_response_cache_expires ON response_cache(expires_at)"
            )
            conn.commit()

    @staticmethod
    def _hash_key(raw_key: str) -> str:
        return hashlib.sha256(raw_key.encode("utf-8")).hexdigest()

    def get(self, key: str) -> dict[str, Any] | None:
        hashed = self._hash_key(key)
        now = time.time()
        with self._lock, contextlib.closing(sqlite3.connect(self._db_path)) as conn:
            row = conn.execute(
                "SELECT payload, expires_at FROM response_cache WHERE cache_key = ?",
                (hashed,),
            ).fetchone()
            if row is None:
                return None
            payload_str, expires_at = row
            if float(expires_at) <= now:
                conn.execute("DELETE FROM response_cache WHERE cache_key = ?", (hashed,))
                conn.commit()
                return None
            try:
                loaded = json.loads(payload_str)
            except json.JSONDecodeError:
                return None
            return loaded if isinstance(loaded, dict) else None

    def set(self, key: str, value: dict[str, Any], ttl_seconds: int | None = None) -> None:
        hashed = self._hash_key(key)
        ttl = self._default_ttl_seconds if ttl_seconds is None else max(1, ttl_seconds)
        expires_at = time.time() + ttl
        payload = json.dumps(value, ensure_ascii=False)
        with self._lock, contextlib.closing(sqlite3.connect(self._db_path)) as conn:
            conn.execute(
                """
                INSERT INTO response_cache (cache_key, payload, expires_at)
                VALUES (?, ?, ?)
                ON CONFLICT(cache_key) DO UPDATE SET
                    payload = excluded.payload,
                    expires_at = excluded.expires_at
                """,
                (hashed, payload, expires_at),
            )
            conn.commit()

    def prune_expired(self) -> int:
        now = time.time()
        with self._lock, contextlib.closing(sqlite3.connect(self._db_path)) as conn:
            cursor = conn.execute(
                "DELETE FROM response_cache WHERE expires_at <= ?",
                (now,),
            )
            conn.commit()
            return int(cursor.rowcount)


__all__ = ["SQLiteCache"]
