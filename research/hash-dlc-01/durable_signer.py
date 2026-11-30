"""HD-02: durable one-time reservation. Research only.

Trust boundary: an independently administered, non-rollback SQLite authority.
All copies of a key MUST use the same authority. Restoring the authority or
using the raw seed outside this interface defeats the guarantee.
"""
import sqlite3
from contextlib import closing
from hash_dlc import LamportSigner, key_id

class ReservationAuthority:
    def __init__(self, path):
        self.path = str(path)
        with closing(self.connect()) as db:
            db.execute("CREATE TABLE IF NOT EXISTS reservations (kid TEXT PRIMARY KEY, message BLOB NOT NULL)")

    def connect(self):
        db = sqlite3.connect(self.path, timeout=30, isolation_level=None)
        db.execute("PRAGMA synchronous=FULL")
        return db

    def reserve(self, kid, message):
        if not isinstance(message, bytes):
            raise TypeError("message must be bytes")
        db = self.connect()
        try:
            db.execute("BEGIN IMMEDIATE")
            row = db.execute("SELECT message FROM reservations WHERE kid=?", (kid,)).fetchone()
            if row is None:
                db.execute("INSERT INTO reservations VALUES (?,?)", (kid, message))
            elif row[0] != message:
                raise ValueError("key reserved for another message")
            db.execute("COMMIT")
        except BaseException:
            if db.in_transaction:
                db.execute("ROLLBACK")
            raise
        finally:
            db.close()

class DurableSigner:
    def __init__(self, seed, authority):
        self._signer = LamportSigner(seed)
        self.authority = authority
        self.public = self._signer.public
        self.kid = key_id(self.public)

    def sign(self, message, *, after_reserve=None):
        # Commit before deriving or releasing the signature.
        self.authority.reserve(self.kid, message)
        if after_reserve is not None:
            after_reserve()
        return self._signer.sign(message)
