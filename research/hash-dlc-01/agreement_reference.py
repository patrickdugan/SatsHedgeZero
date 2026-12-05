"""HD-02C: single-decree agreement model with a trusted crash-only acceptor layer.

This is a Paxos-style reference, NOT Byzantine consensus. Acceptor identities,
responses and durable storage are assumed trustworthy. A Byzantine proposer
must not bypass the trusted coordinator. No production signing keys.
"""
import sqlite3
from contextlib import closing
from dataclasses import dataclass

class NoQuorum(RuntimeError):
    pass

@dataclass(frozen=True)
class Promise:
    accepted_view: int | None
    value: bytes | None

@dataclass(frozen=True)
class Decision:
    key: str
    view: int
    value: bytes
    voters: tuple[str, ...]

class Acceptor:
    def __init__(self, identity, path):
        self.identity = identity
        self.path = str(path)
        with closing(self.connect()) as db:
            db.execute("CREATE TABLE IF NOT EXISTS slots (key TEXT PRIMARY KEY, promised INTEGER NOT NULL, accepted INTEGER, value BLOB)")

    def connect(self):
        db = sqlite3.connect(self.path, isolation_level=None, timeout=30)
        db.execute("PRAGMA synchronous=FULL")
        return db

    def _transaction(self, key, view, value=None):
        if type(view) is not int or view < 0 or not isinstance(key, str) or not key:
            raise ValueError("invalid key or view")
        if value is not None and not isinstance(value, bytes):
            raise TypeError("bytes required")
        with closing(self.connect()) as db:
            db.execute("BEGIN IMMEDIATE")
            try:
                row = db.execute("SELECT promised, accepted, value FROM slots WHERE key=?", (key,)).fetchone()
                promised, accepted, old = row if row else (-1, None, None)
                if view < promised or (value is not None and accepted == view and old != value):
                    db.execute("ROLLBACK")
                    return None
                if value is None:
                    db.execute("INSERT OR REPLACE INTO slots VALUES (?,?,?,?)", (key,view,accepted,old))
                else:
                    db.execute("INSERT OR REPLACE INTO slots VALUES (?,?,?,?)", (key,view,view,value))
                db.execute("COMMIT")
                return Promise(accepted,old) if value is None else True
            except BaseException:
                if db.in_transaction:
                    db.execute("ROLLBACK")
                raise

    def prepare(self, key, view):
        return self._transaction(key, view)

    def accept(self, key, view, value):
        if not isinstance(value, bytes):
            raise TypeError("bytes required")
        return self._transaction(key, view, value)

class Coordinator:
    """Correct coordinator; globally unique view per proposal is an assumption."""
    def __init__(self, replicas):
        self.replicas = tuple(replicas)
        if len(self.replicas) != 4 or len({r.identity for r in self.replicas}) != 4:
            raise ValueError("four distinct fixed members required")
        self.q = 3

    def decide(self, key, view, proposed, *, after_prepare=None, after_accept=None):
        if not isinstance(proposed, bytes):
            raise TypeError("bytes required")
        promises = []
        for r in self.replicas:
            try:
                p = r.prepare(key,view)
                if p is not None:
                    promises.append(p)
            except (OSError, sqlite3.Error):
                continue
        if len(promises) < self.q:
            raise NoQuorum("prepare")
        prior = [p for p in promises if p.accepted_view is not None]
        value = proposed
        if prior:
            highest = max(p.accepted_view for p in prior)
            values = {p.value for p in prior if p.accepted_view == highest}
            if len(values) != 1:
                raise NoQuorum("inconsistent prior view")
            value = values.pop()
        if after_prepare:
            after_prepare()
        votes = []
        for r in self.replicas:
            try:
                if r.accept(key,view,value):
                    votes.append(r.identity)
                    if after_accept:
                        after_accept(len(votes))
            except (OSError, sqlite3.Error):
                continue
        if len(votes) < self.q:
            raise NoQuorum("accept")
        return Decision(key,view,value,tuple(votes))
