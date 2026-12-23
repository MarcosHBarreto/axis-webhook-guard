"""Versioned HMAC-SHA256 signatures with bounded replay tracking."""
from __future__ import annotations

import hashlib
import hmac
import re
import sqlite3
import threading
import time
from dataclasses import dataclass
from typing import Protocol

_HEADER = re.compile(r"t=(0|[1-9][0-9]{0,15}),v1=([a-f0-9]{64})", re.ASCII)


class VerificationError(ValueError):
    """Malformed, expired, invalid, or previously seen webhook."""


@dataclass(frozen=True)
class Verification:
    timestamp: int
    fingerprint: str


class ReplayStore(Protocol):
    def claim(self, fingerprint: str, expires_at: int, now: int) -> bool:
        """Atomically record a new fingerprint; return False if already present."""
        ...


def _digest(secret: bytes, timestamp: int, body: bytes) -> str:
    if not isinstance(secret, bytes) or len(secret) < 32:
        raise ValueError("secret must be at least 32 bytes")
    if not isinstance(body, bytes):
        raise TypeError("body must be raw bytes")
    return hmac.new(secret, str(timestamp).encode("ascii") + b"." + body, hashlib.sha256).hexdigest()


def sign(secret: bytes, body: bytes, *, timestamp: int | None = None) -> str:
    """Create an AXIS signature header from the exact transmitted bytes."""
    timestamp = int(time.time()) if timestamp is None else timestamp
    if type(timestamp) is not int or not 0 <= timestamp < 10**16:
        raise ValueError("timestamp must be a nonnegative Unix integer")
    return f"t={timestamp},v1={_digest(secret, timestamp, body)}"


def verify(secret: bytes, body: bytes, header: str, *, tolerance: int = 300,
           replay_store: ReplayStore | None = None, now: int | None = None) -> Verification:
    """Validate authenticity and freshness; optionally claim the signature once."""
    now = int(time.time()) if now is None else now
    if type(tolerance) is not int or tolerance <= 0:
        raise ValueError("tolerance must be a positive integer")
    match = _HEADER.fullmatch(header) if isinstance(header, str) else None
    if not match:
        raise VerificationError("malformed signature")
    timestamp, signature = int(match[1]), match[2]
    if abs(now - timestamp) > tolerance:
        raise VerificationError("timestamp outside tolerance")
    expected = _digest(secret, timestamp, body)
    if not hmac.compare_digest(expected, signature):
        raise VerificationError("invalid signature")
    fingerprint = hashlib.sha256(header.encode("ascii")).hexdigest()
    if replay_store is not None and not replay_store.claim(fingerprint, timestamp + tolerance, now):
        raise VerificationError("replayed signature")
    return Verification(timestamp, fingerprint)


class MemoryReplayStore:
    """Thread-safe single-process replay store; cleared on process restart."""
    def __init__(self) -> None:
        self._entries: dict[str, int] = {}
        self._lock = threading.Lock()

    def claim(self, fingerprint: str, expires_at: int, now: int) -> bool:
        with self._lock:
            self._entries = {key: expiry for key, expiry in self._entries.items() if expiry >= now}
            if fingerprint in self._entries:
                return False
            self._entries[fingerprint] = expires_at
            return True


class SQLiteReplayStore:
    """Persistent, atomic replay store for processes sharing one local file."""
    def __init__(self, path: str) -> None:
        if path == ":memory:" or not path:
            raise ValueError("use a persistent SQLite file")
        self.path = path
        with sqlite3.connect(path) as db:
            db.execute("CREATE TABLE IF NOT EXISTS replay (fingerprint TEXT PRIMARY KEY, expires_at INTEGER NOT NULL)")
            db.execute("CREATE INDEX IF NOT EXISTS replay_expiry ON replay(expires_at)")

    def claim(self, fingerprint: str, expires_at: int, now: int) -> bool:
        with sqlite3.connect(self.path, timeout=10) as db:
            db.execute("BEGIN IMMEDIATE")
            db.execute("DELETE FROM replay WHERE expires_at < ?", (now,))
            row = db.execute("INSERT OR IGNORE INTO replay VALUES (?, ?)", (fingerprint, expires_at))
            return row.rowcount == 1
