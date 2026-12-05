"""Regtest-only persistent delivery for an already sealed PQSB artifact.

The outbox never invokes a signer. Each submission uses the exact bytes sealed
by VaultStore. A process lock serializes RPC operations, while an attempted-send
record is committed with synchronous=FULL before the RPC begins. Interrupted
attempts remain ambiguous until a trusted node is reconciled.

The reference observer walks a bounded active-chain ancestry from a pinned tip,
so it works without txindex and never interprets an arbitrary RPC exception as
proof that a transaction is absent. This is intentionally a private-regtest
observer; a production index must retain the same block/tip identity checks.
The operator must authenticate the node, keep the independent key fence outside
the vault rollback domain, and apply a separate confirmation-depth policy.
"""
from __future__ import annotations

from contextlib import contextmanager
import fcntl
import hashlib
import json
import os
from pathlib import Path
import sqlite3
from typing import Iterator

from custody import (CustodyError, MAX_ARTIFACT_BYTES, VaultStore, _hex32,
                     _new_file, _sync_parent, _transaction, digest)


class DeliveryError(CustodyError):
    """Delivery cannot proceed with the available persisted or node state."""


class DeliveryBusy(DeliveryError):
    """Another live worker owns this outbox's RPC operation."""


class SnapshotChanged(DeliveryError):
    """The node's active tip changed while an observation was collected."""


class _Reader:
    def __init__(self, raw: bytes):
        self.raw, self.at = raw, 0

    def read(self, size: int) -> bytes:
        if size < 0 or self.at + size > len(self.raw):
            raise DeliveryError("truncated Bitcoin transaction")
        value = self.raw[self.at:self.at + size]
        self.at += size
        return value

    def compact(self) -> tuple[int, bytes]:
        lead = self.read(1)
        if lead[0] < 253:
            return lead[0], lead
        size = {253: 2, 254: 4, 255: 8}[lead[0]]
        tail = self.read(size)
        value = int.from_bytes(tail, "little")
        if value < {2: 253, 4: 65536, 8: 2**32}[size]:
            raise DeliveryError("noncanonical Bitcoin compact size")
        return value, lead + tail

    def variable(self) -> bytes:
        size, prefix = self.compact()
        return prefix + self.read(size)


def bitcoin_txid(raw: bytes) -> str:
    """Hash canonical transaction framing without its witness.

    This checks framing and txid identity. The custody adapter remains responsible
    for Bitcoin consensus, the spend template, the fee and the PQSB witness.
    """
    if type(raw) is not bytes or not 0 < len(raw) <= MAX_ARTIFACT_BYTES:
        raise DeliveryError("a bounded serialized Bitcoin transaction is required")
    reader = _Reader(raw)
    base = bytearray(reader.read(4))
    count, encoded = reader.compact()
    witness = count == 0
    if witness:
        if reader.read(1) != b"\x01":
            raise DeliveryError("unsupported transaction witness flag")
        count, encoded = reader.compact()
    if not 0 < count <= len(raw) // 41:
        raise DeliveryError("invalid transaction input count")
    base.extend(encoded)
    for _ in range(count):
        base.extend(reader.read(36))
        base.extend(reader.variable())
        base.extend(reader.read(4))
    outputs, encoded = reader.compact()
    if not 0 < outputs <= len(raw) // 9:
        raise DeliveryError("invalid transaction output count")
    base.extend(encoded)
    for _ in range(outputs):
        base.extend(reader.read(8))
        base.extend(reader.variable())
    if witness:
        has_witness = False
        for _ in range(count):
            items, _encoded = reader.compact()
            if items > len(raw) - reader.at:
                raise DeliveryError("invalid transaction witness count")
            has_witness |= items != 0
            for _ in range(items):
                reader.variable()
        if not has_witness:
            raise DeliveryError("superfluous witness serialization")
    base.extend(reader.read(4))
    if reader.at != len(raw):
        raise DeliveryError("trailing transaction bytes")
    return hashlib.sha256(hashlib.sha256(base).digest()).digest()[::-1].hex()


_STATES = {"queued", "attempting", "unknown", "submitted", "mempool", "missing", "confirmed"}
_FIELDS = ("binding", "txid", "artifact_hash", "artifact", "state", "attempts", "last_error",
           "confirmation_height", "confirmation_blockhash", "tip_height", "tip_blockhash")


class DeliveryStore:
    """One immutable, adapter-validated transaction and its delivery observations.

    Node objects provide ``call(method, *params)``. ``broadcast`` returns an
    unknown state for any send exception, because a client exception cannot
    establish whether the node accepted the bytes. A later call reconciles the
    transaction before any identical-byte retry. Outbox rollback can lose audit
    history; the separately retained custody fence still prevents a new signature.
    """

    def __init__(self, path: Path, vault: VaultStore, *, max_scan_blocks: int = 4096):
        self.path, self.vault = Path(path), vault
        if self.path.resolve() in (vault.path.resolve(), vault.fence.path.resolve()):
            raise DeliveryError("outbox needs its own storage path")
        if type(max_scan_blocks) is not int or not 1 <= max_scan_blocks <= 100_000:
            raise DeliveryError("invalid private-regtest observation bound")
        self.max_scan_blocks = max_scan_blocks

    @classmethod
    def create(cls, path: Path, vault: VaultStore, *, expected_txid: str | None = None,
               max_scan_blocks: int = 4096) -> "DeliveryStore":
        store = cls(path, vault, max_scan_blocks=max_scan_blocks)
        # Disclosure is committed independently before the witness enters outbox storage.
        raw = vault.release("broadcaster")
        txid = bitcoin_txid(raw)
        if expected_txid is not None and (not _hex32(expected_txid) or expected_txid != txid):
            raise DeliveryError("adapter txid differs from the sealed transaction")
        _new_file(store.path)
        with _transaction(store.path) as db:
            db.execute("CREATE TABLE delivery (singleton INTEGER PRIMARY KEY CHECK(singleton=1), "
                       "version INTEGER NOT NULL, binding TEXT NOT NULL, txid TEXT NOT NULL, "
                       "artifact_hash TEXT NOT NULL, artifact BLOB NOT NULL, state TEXT NOT NULL, "
                       "attempts INTEGER NOT NULL, last_error TEXT, confirmation_height INTEGER, "
                       "confirmation_blockhash TEXT, tip_height INTEGER, tip_blockhash TEXT)")
            db.execute("INSERT INTO delivery VALUES (1,1,?,?,?,?, 'queued',0,NULL,NULL,NULL,NULL,NULL)",
                       (vault.binding.fingerprint, txid, digest(raw), raw))
            db.execute("CREATE TABLE events (number INTEGER PRIMARY KEY, kind TEXT NOT NULL, detail TEXT NOT NULL)")
            db.execute("INSERT INTO events(kind,detail) VALUES('enqueued',?)", (txid,))
        _sync_parent(store.path)
        return store

    @contextmanager
    def _operation(self) -> Iterator[None]:
        # flock survives our SQLite commits, excludes other live RPC workers, and
        # is released by the kernel on process death. Existing-file open only.
        try:
            fd = os.open(self.path, os.O_RDWR | getattr(os, "O_NOFOLLOW", 0))
        except OSError as exc:
            raise DeliveryError("outbox is unavailable") from exc
        try:
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError as exc:
                raise DeliveryBusy("an outbox operation is already running") from exc
            yield
        finally:
            os.close(fd)

    def _read(self, db: sqlite3.Connection) -> dict:
        result = db.execute("SELECT version," + ",".join(_FIELDS) + " FROM delivery WHERE singleton=1").fetchone()
        if result is None or result[0] != 1:
            raise DeliveryError("unsupported or missing outbox schema")
        row = dict(zip(_FIELDS, result[1:]))
        if row["binding"] != self.vault.binding.fingerprint:
            raise DeliveryError("outbox belongs to a different trusted binding")
        if (not _hex32(row["txid"]) or not _hex32(row["artifact_hash"])
                or type(row["artifact"]) is not bytes or digest(row["artifact"]) != row["artifact_hash"]
                or bitcoin_txid(row["artifact"]) != row["txid"]):
            raise DeliveryError("outbox transaction or digest is corrupted")
        if row["state"] not in _STATES or type(row["attempts"]) is not int or row["attempts"] < 0:
            raise DeliveryError("invalid delivery state")
        if row["state"] == "queued" and row["attempts"] != 0:
            raise DeliveryError("queued state has a prior attempt")
        if row["state"] in {"attempting", "unknown", "submitted"} and row["attempts"] == 0:
            raise DeliveryError("attempt state has no persisted attempt")
        if row["last_error"] is not None and (type(row["last_error"]) is not str or len(row["last_error"]) > 100):
            raise DeliveryError("invalid delivery error metadata")
        for height_key, hash_key in (("confirmation_height", "confirmation_blockhash"),
                                     ("tip_height", "tip_blockhash")):
            height, blockhash = row[height_key], row[hash_key]
            if (height is None) != (blockhash is None):
                raise DeliveryError("incomplete block identity")
            if height is not None and (type(height) is not int or not 0 <= height < 2**32 or not _hex32(blockhash)):
                raise DeliveryError("invalid block identity")
        if (row["state"] == "confirmed") != (row["confirmation_height"] is not None):
            raise DeliveryError("confirmation state has no matching block identity")
        if row["confirmation_height"] is not None and (
                row["confirmation_height"] == 0 or row["tip_height"] is None
                or row["confirmation_height"] > row["tip_height"]):
            raise DeliveryError("confirmation lies outside the observed active chain")
        vault_status = self.vault.status()
        if (vault_status["artifact_sha256"] != row["artifact_hash"] or not vault_status["key_burned"]
                or vault_status["first_audience"] is None):
            raise DeliveryError("outbox differs from sealed custody state")
        self.vault.fence.check(self.vault.binding, vault_status["plan_sha256"], row["artifact_hash"])
        return row

    def _load(self) -> dict:
        with _transaction(self.path) as db:
            return self._read(db)

    def _write(self, changes: dict, kind: str, detail: dict) -> None:
        allowed = set(_FIELDS) - {"binding", "txid", "artifact_hash", "artifact"}
        if not changes or not set(changes) <= allowed:
            raise DeliveryError("invalid outbox update")
        with _transaction(self.path) as db:
            self._read(db)
            assignments = ",".join(key + "=?" for key in changes)
            db.execute("UPDATE delivery SET " + assignments + " WHERE singleton=1", tuple(changes.values()))
            db.execute("INSERT INTO events(kind,detail) VALUES (?,?)",
                       (kind, json.dumps(detail, sort_keys=True, separators=(",", ":"))))
            self._read(db)

    @staticmethod
    def _public(row: dict) -> dict:
        confirmation = None if row["confirmation_height"] is None else {
            "height": row["confirmation_height"], "blockhash": row["confirmation_blockhash"]}
        tip = None if row["tip_height"] is None else {
            "height": row["tip_height"], "blockhash": row["tip_blockhash"]}
        return {"schema": "pqsb01-reserve-delivery-v1", "network": "regtest", "state": row["state"],
                "txid": row["txid"], "artifact_sha256": row["artifact_hash"], "attempts": row["attempts"],
                "last_error": row["last_error"], "confirmation": confirmation, "tip": tip}

    def status(self) -> dict:
        with _transaction(self.path) as db:
            result = self._public(self._read(db))
            result["events"] = [{"kind": kind, "detail": detail} for kind, detail in
                                db.execute("SELECT kind,detail FROM events ORDER BY number").fetchall()]
        return result

    def _tip(self, node) -> dict:
        info = node.call("getblockchaininfo")
        if not isinstance(info, dict) or info.get("chain") != "regtest":
            raise DeliveryError("node must report the enrolled regtest network")
        height, blockhash = info.get("blocks"), info.get("bestblockhash")
        if type(height) is not int or not 0 <= height < 2**32 or not _hex32(blockhash):
            raise DeliveryError("node returned an invalid active tip")
        genesis = node.call("getblockhash", 0)
        if genesis != self.vault.binding.chain_genesis:
            raise DeliveryError("node genesis differs from the trusted custody binding")
        if node.call("getblockhash", height) != blockhash:
            raise SnapshotChanged("node tip moved while its identity was read")
        return {"height": height, "blockhash": blockhash}

    @staticmethod
    def _check_transaction(observed, row: dict, blockhash: str | None = None) -> None:
        if not isinstance(observed, dict) or observed.get("txid") != row["txid"]:
            raise DeliveryError("node reported a substituted transaction identifier")
        try:
            raw = bytes.fromhex(observed["hex"])
        except (KeyError, TypeError, ValueError) as exc:
            raise DeliveryError("node omitted valid transaction bytes") from exc
        if raw != row["artifact"] or bitcoin_txid(raw) != row["txid"]:
            raise DeliveryError("node transaction differs from the exact sealed artifact")
        if blockhash is None:
            if observed.get("blockhash") is not None or observed.get("confirmations", 0) != 0:
                raise SnapshotChanged("transaction left the observed mempool")
        elif observed.get("blockhash") != blockhash or observed.get("confirmations", 0) < 1:
            raise SnapshotChanged("transaction is outside the observed active block")

    def _observe(self, node, row: dict) -> dict:
        before = self._tip(node)
        mempool = node.call("getrawmempool")
        if type(mempool) is not list or any(not _hex32(item) for item in mempool) or len(set(mempool)) != len(mempool):
            raise DeliveryError("node returned an invalid mempool inventory")
        confirmation = None
        if row["txid"] in mempool:
            observed = node.call("getrawtransaction", row["txid"], True)
            self._check_transaction(observed, row)
            state = "mempool"
        else:
            state = "missing"
            height, blockhash = before["height"], before["blockhash"]
            for _ in range(self.max_scan_blocks):
                block = node.call("getblock", blockhash, 1)
                if (not isinstance(block, dict) or block.get("hash") != blockhash or block.get("height") != height
                        or type(block.get("tx")) is not list or any(not _hex32(txid) for txid in block["tx"])):
                    raise DeliveryError("node returned a malformed block ancestry")
                if row["txid"] in block["tx"]:
                    if height == 0:
                        raise DeliveryError("funded reserve transaction cannot appear in genesis")
                    observed = node.call("getrawtransaction", row["txid"], True, blockhash)
                    self._check_transaction(observed, row, blockhash)
                    confirmation = {"height": height, "blockhash": blockhash}
                    state = "confirmed"
                    break
                if height == 0:
                    if blockhash != self.vault.binding.chain_genesis or block.get("previousblockhash") is not None:
                        raise DeliveryError("observed ancestry terminates at a different genesis")
                    break
                previous = block.get("previousblockhash")
                if not _hex32(previous):
                    raise DeliveryError("node omitted a required ancestor block")
                height, blockhash = height - 1, previous
            else:
                raise DeliveryError("observation exceeded its explicit block-scan bound")
        after = self._tip(node)
        if after != before:
            raise SnapshotChanged("node active tip changed during reconciliation")
        return {"state": state, "confirmation": confirmation, "tip": after}

    def _reconcile(self, node) -> dict:
        row = self._load()
        observation = self._observe(node, row)
        confirmation, tip = observation["confirmation"], observation["tip"]
        old_anchor = None if row["confirmation_height"] is None else {
            "height": row["confirmation_height"], "blockhash": row["confirmation_blockhash"]}
        detached = old_anchor is not None and old_anchor != confirmation
        # VaultStore's old height-only observation is a compatibility mirror. The
        # outbox records the actual block identity and repairs this mirror on replay.
        vault_height = self.vault.status()["confirmed_height"]
        if vault_height is not None and (confirmation is None or detached or vault_height != confirmation["height"]):
            self.vault.observe_reorg()
            vault_height = None
        if confirmation is not None and vault_height != confirmation["height"]:
            self.vault.observe_confirmation(row["artifact_hash"], confirmation["height"])
        changes = {"state": observation["state"], "last_error": None,
                   "confirmation_height": None if confirmation is None else confirmation["height"],
                   "confirmation_blockhash": None if confirmation is None else confirmation["blockhash"],
                   "tip_height": tip["height"], "tip_blockhash": tip["blockhash"]}
        self._write(changes, "reconciled", {"state": observation["state"], "tip": tip,
                    "confirmation": confirmation, "detached_confirmation": old_anchor if detached else None})
        return self.status()

    def reconcile(self, node) -> dict:
        """Observe txid against a pinned active-chain snapshot; never sign or send."""
        with self._operation():
            return self._reconcile(node)

    def broadcast(self, node) -> dict:
        """Submit sealed bytes, resolving previous ambiguity before an exact retry."""
        with self._operation():
            row = self._load()
            if row["state"] != "queued":
                current = self._reconcile(node)
                if current["state"] in {"mempool", "confirmed"}:
                    return current
                row = self._load()
            tip = self._tip(node)
            raw = self.vault.release("broadcaster")
            if raw != row["artifact"]:
                raise DeliveryError("custody replay differs from queued artifact")
            attempt = row["attempts"] + 1
            self._write({"state": "attempting", "attempts": attempt, "last_error": None,
                         "tip_height": tip["height"], "tip_blockhash": tip["blockhash"]},
                        "send_attempted", {"attempt": attempt, "txid": row["txid"], "tip": tip})
            try:
                returned_txid = node.call("sendrawtransaction", raw.hex())
            except Exception as exc:
                # Error strings can contain remote or wallet data; persist only
                # the exception's class, while conservatively retaining ambiguity.
                self._write({"state": "unknown", "last_error": type(exc).__name__[:100]},
                            "send_unknown", {"attempt": attempt})
                return self.status()
            if returned_txid != row["txid"]:
                self._write({"state": "unknown", "last_error": "mismatched_txid"},
                            "send_unknown", {"attempt": attempt})
                raise DeliveryError("sendrawtransaction returned a different transaction identifier")
            self._write({"state": "submitted", "last_error": None}, "send_returned", {"attempt": attempt})
            return self.status()
