"""Durable burn-before-sign counter for the experimental SHRINCS runner.

A separately retained floor is required to detect restored database backups.
Loss of that floor requires stateless signing. This store contains no secret key.
The caller pins the capacity derived from its signing key. After a reservation,
persist the new floor in that independent store before invoking the signer.
"""
from __future__ import annotations

import os
from pathlib import Path
import sqlite3


class CounterError(ValueError):
    pass


class StatefulCounter:
    def __init__(self, path: Path, key_id: str, *, capacity: int):
        self.path = Path(path)
        if type(key_id) is not str or len(key_id) != 64 or any(c not in "0123456789abcdef" for c in key_id):
            raise CounterError("key_id must be a SHA256 hex digest")
        if type(capacity) is not int or not 0 <= capacity < 2**63:
            raise CounterError("unsupported trusted signing-key capacity")
        self.key_id = key_id
        self.capacity = capacity

    @classmethod
    def create(cls, path: Path, key_id: str, capacity: int) -> "StatefulCounter":
        path = Path(path)
        # Validate all trusted inputs before creating an unrecoverable empty file.
        store = cls(path, key_id, capacity=capacity)
        path.parent.mkdir(parents=True, exist_ok=True)
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        os.close(fd)
        with sqlite3.connect(path) as db:
            db.execute("PRAGMA synchronous=FULL")
            db.execute("CREATE TABLE state (singleton INTEGER PRIMARY KEY CHECK(singleton=1), "
                       "key_id TEXT NOT NULL, "
                       "capacity INTEGER NOT NULL CHECK(typeof(capacity)='integer' AND capacity >= 0), "
                       "next_counter INTEGER NOT NULL CHECK(typeof(next_counter)='integer' "
                       "AND next_counter >= 0 AND next_counter <= capacity))")
            db.execute("INSERT INTO state VALUES (1, ?, ?, 0)", (key_id, capacity))
        # The database creation and containing directory must both reach storage.
        if hasattr(os, "O_DIRECTORY"):
            directory = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
            try:
                os.fsync(directory)
            finally:
                os.close(directory)
        return store

    def reserve(self, trusted_floor: int) -> int | None:
        if type(trusted_floor) is not int or not 0 <= trusted_floor < 2**63:
            raise CounterError("an external monotonic floor is required")
        # mode=rw prevents a missing database from silently becoming a fresh counter.
        uri = self.path.resolve().as_uri() + "?mode=rw"
        try:
            with sqlite3.connect(uri, uri=True, timeout=30, isolation_level=None) as db:
                db.execute("PRAGMA synchronous=FULL")
                db.execute("BEGIN IMMEDIATE")
                row = db.execute("SELECT key_id, capacity, next_counter FROM state WHERE singleton=1").fetchone()
                if row is None or row[0] != self.key_id:
                    raise CounterError("counter belongs to a different key or is incomplete")
                _, capacity, counter = row
                # SQLite INTEGER affinity alone also admits REAL/TEXT values.
                # Keep read-time checks even for legacy or damaged schemas.
                if type(capacity) is not int or type(counter) is not int:
                    raise CounterError("counter metadata must contain exact integers")
                if capacity != self.capacity:
                    raise CounterError("counter capacity differs from the trusted signing-key capacity")
                if not 0 <= counter <= capacity or counter < trusted_floor:
                    raise CounterError("counter rollback detected; use stateless recovery")
                if counter == capacity:
                    db.execute("COMMIT")
                    return None
                db.execute("UPDATE state SET next_counter=? WHERE singleton=1", (counter + 1,))
                # Commit before handing the index to the signer. Crashes burn the index.
                db.execute("COMMIT")
                return counter
        except sqlite3.Error as exc:
            raise CounterError("counter store unavailable; use stateless recovery") from exc
