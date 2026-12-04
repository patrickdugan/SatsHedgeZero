"""PQSB-01 custody lifecycle experiment.

This module stores public bindings, plans and opaque, adapter-validated artifacts.
It has no signing algorithm, Bitcoin verifier, key store or network client. A
separately retained fence must be outside the vault database's rollback domain.
The local SQLite fence supplied here only models that storage contract.
"""
from __future__ import annotations

from contextlib import contextmanager
from dataclasses import asdict, dataclass
import hashlib
import json
import os
from pathlib import Path
import sqlite3
from typing import Callable, Iterator

DOMAIN = b"SHZ/PQSB01/Custody/v1\0"
MAX_ARTIFACT_BYTES = 4_000_000


class CustodyError(ValueError):
    """The requested action cannot preserve the one-release experiment's rules."""


def digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _hex32(value: str) -> bool:
    return (type(value) is str and len(value) == 64
            and all(c in "0123456789abcdef" for c in value))


def _canonical(value: dict) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":")).encode()


def _new_file(path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    os.close(fd)


def _sync_parent(path: Path) -> None:
    if not hasattr(os, "O_DIRECTORY"):
        raise CustodyError("this storage experiment requires POSIX directory fsync")
    fd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


@contextmanager
def _transaction(path: Path) -> Iterator[sqlite3.Connection]:
    # Opening a missing store must never create a fresh, unused key record.
    try:
        with sqlite3.connect(path.resolve().as_uri() + "?mode=rw", uri=True,
                             isolation_level=None, timeout=15) as db:
            db.execute("PRAGMA synchronous=FULL")
            db.execute("BEGIN IMMEDIATE")
            try:
                yield db
            except BaseException:
                db.execute("ROLLBACK")
                raise
            else:
                db.execute("COMMIT")
    except sqlite3.Error as exc:
        raise CustodyError("custody store is unavailable or malformed") from exc


@dataclass(frozen=True)
class VaultBinding:
    key_id: str
    funding_txid: str
    funding_vout: int
    witness_script_sha256: str
    chain_genesis: str
    deployment: str
    network: str = "regtest"

    def __post_init__(self) -> None:
        for name in ("key_id", "funding_txid", "witness_script_sha256",
                     "chain_genesis", "deployment"):
            if not _hex32(getattr(self, name)):
                raise CustodyError(f"{name} must be a SHA256-sized lowercase hex value")
        if type(self.funding_vout) is not int or not 0 <= self.funding_vout < 2**32:
            raise CustodyError("funding output index is invalid")
        if self.network != "regtest":
            raise CustodyError("this lifecycle experiment accepts regtest bindings")

    @property
    def fingerprint(self) -> str:
        return digest(DOMAIN + b"binding\0" + _canonical(asdict(self)))


class IndependentFence:
    """A durable compare-and-set record retained separately from the vault DB.

    Restoring both stores to old copies defeats this experiment. Production use
    needs an independently monotone service or hardware-backed store with the
    same claim/seal/expose contract, and a trusted enrollment for each key_id.
    """

    def __init__(self, path: Path):
        self.path = Path(path)

    @classmethod
    def create(cls, path: Path) -> "IndependentFence":
        path = Path(path)
        _new_file(path)
        with _transaction(path) as db:
            db.execute("CREATE TABLE keys (key_id TEXT PRIMARY KEY, binding TEXT NOT NULL, "
                       "plan TEXT, artifact TEXT, first_audience TEXT)")
        _sync_parent(path)
        return cls(path)

    def enroll(self, binding: VaultBinding) -> None:
        with _transaction(self.path) as db:
            prior = db.execute("SELECT binding FROM keys WHERE key_id=?", (binding.key_id,)).fetchone()
            if prior is not None:
                raise CustodyError("key enrollment already exists; reopen its original vault")
            db.execute("INSERT INTO keys(key_id,binding) VALUES (?,?)",
                       (binding.key_id, binding.fingerprint))

    def claim(self, binding: VaultBinding, plan: str) -> None:
        if not _hex32(plan):
            raise CustodyError("invalid plan digest")
        with _transaction(self.path) as db:
            row = self._read(db, binding)
            if row[1] is not None:
                raise CustodyError("key has been reserved; replay its cached artifact")
            db.execute("UPDATE keys SET plan=? WHERE key_id=?", (plan, binding.key_id))
        # Claim commits before any signer callback starts. The claim is never cleared.

    def seal(self, binding: VaultBinding, plan: str, artifact: str) -> None:
        if not _hex32(artifact):
            raise CustodyError("invalid artifact digest")
        with _transaction(self.path) as db:
            row = self._read(db, binding)
            if row[1] != plan or row[2] not in (None, artifact):
                raise CustodyError("fence conflicts with cached artifact")
            db.execute("UPDATE keys SET artifact=? WHERE key_id=?", (artifact, binding.key_id))

    def expose(self, binding: VaultBinding, plan: str, artifact: str, audience: str) -> None:
        if audience not in ("counterparty", "watchtower", "broadcaster", "operator_export"):
            raise CustodyError("unknown disclosure audience")
        with _transaction(self.path) as db:
            row = self._read(db, binding)
            if row[1] != plan or row[2] != artifact:
                raise CustodyError("fence differs from cached signing decision")
            if row[3] is None:
                db.execute("UPDATE keys SET first_audience=? WHERE key_id=?",
                           (audience, binding.key_id))

    def check(self, binding: VaultBinding, plan: str, artifact: str | None = None) -> None:
        with _transaction(self.path) as db:
            row = self._read(db, binding)
            if row[1] != plan or (artifact is not None and row[2] != artifact):
                raise CustodyError("independent fence detected stale or substituted state")

    def status(self, binding: VaultBinding) -> dict:
        with _transaction(self.path) as db:
            row = self._read(db, binding)
        return {"claimed": row[1] is not None, "plan_sha256": row[1],
                "artifact_sha256": row[2], "first_audience": row[3]}

    @staticmethod
    def _read(db: sqlite3.Connection, binding: VaultBinding) -> tuple:
        row = db.execute("SELECT binding,plan,artifact,first_audience FROM keys WHERE key_id=?",
                         (binding.key_id,)).fetchone()
        if row is None or row[0] != binding.fingerprint:
            raise CustodyError("key or funding binding differs from enrollment")
        for item in row[1:3]:
            if item is not None and not _hex32(item):
                raise CustodyError("malformed fence digest")
        if row[2] is not None and row[1] is None:
            raise CustodyError("malformed fence order")
        if row[3] is not None and (row[2] is None or row[3] not in
                ("counterparty", "watchtower", "broadcaster", "operator_export")):
            raise CustodyError("malformed exposure record")
        return row


class VaultStore:
    def __init__(self, path: Path, fence: IndependentFence, binding: VaultBinding):
        self.path, self.fence, self.binding = Path(path), fence, binding
        if self.path.resolve() == fence.path.resolve():
            raise CustodyError("vault and fence need separate storage paths")

    @classmethod
    def create(cls, path: Path, fence: IndependentFence, binding: VaultBinding) -> "VaultStore":
        store = cls(path, fence, binding)
        _new_file(store.path)
        # An incomplete creation remains unusable. Enrollment never resets an old key.
        fence.enroll(binding)
        with _transaction(store.path) as db:
            db.execute("CREATE TABLE vault (singleton INTEGER PRIMARY KEY CHECK(singleton=1), "
                       "binding TEXT NOT NULL, plan TEXT, artifact BLOB, artifact_hash TEXT, "
                       "confirmed_height INTEGER)")
            db.execute("INSERT INTO vault(singleton,binding) VALUES(1,?)", (binding.fingerprint,))
            db.execute("CREATE TABLE events (number INTEGER PRIMARY KEY, kind TEXT NOT NULL, "
                       "detail TEXT NOT NULL)")
        _sync_parent(store.path)
        return store

    def plan_hash(self, exact_template: bytes) -> str:
        if type(exact_template) is not bytes or not 0 < len(exact_template) <= MAX_ARTIFACT_BYTES:
            raise CustodyError("a bounded exact transaction template is required")
        return digest(DOMAIN + b"plan\0" + bytes.fromhex(self.binding.fingerprint) + exact_template)

    def generate_once(self, exact_template: bytes,
                      signer: Callable[[bytes], bytes],
                      validator: Callable[[bytes, bytes], bool]) -> str:
        """Call a local signer once, then cache exactly one adapter-validated result.

        The adapter binds the output transaction to the template, funding UTXO,
        script, nonce policy and recipient amounts. This wrapper checks custody
        state only. A failure after claiming burns the key for new signing.
        """
        plan = self.plan_hash(exact_template)
        with _transaction(self.path) as db:
            row = self._read(db)
            if row[1] is not None:
                raise CustodyError("vault already reserved; use release for exact replay")
            # The external store prevents a restored vault from making another signature.
            self.fence.claim(self.binding, plan)
            db.execute("UPDATE vault SET plan=? WHERE singleton=1", (plan,))
            db.execute("INSERT INTO events(kind,detail) VALUES('reserved',?)", (plan,))
        artifact = signer(exact_template)
        if type(artifact) is not bytes or not 0 < len(artifact) <= MAX_ARTIFACT_BYTES:
            raise CustodyError("signer returned an invalid artifact; key remains reserved")
        if validator(exact_template, artifact) is not True:
            raise CustodyError("adapter rejected artifact; key remains reserved")
        artifact_hash = digest(artifact)
        with _transaction(self.path) as db:
            row = self._read(db)
            if row[1] != plan or row[2] is not None:
                raise CustodyError("vault changed while signer was running")
            self.fence.check(self.binding, plan)
            db.execute("UPDATE vault SET artifact=?,artifact_hash=? WHERE singleton=1",
                       (artifact, artifact_hash))
            db.execute("INSERT INTO events(kind,detail) VALUES('cached',?)", (artifact_hash,))
        self.fence.seal(self.binding, plan, artifact_hash)
        return artifact_hash

    def resume_seal(self) -> str:
        """Recover only the cache-to-fence commit gap, with the existing bytes."""
        with _transaction(self.path) as db:
            row = self._read(db, require_artifact=True)
            self.fence.check(self.binding, row[1])
            self.fence.seal(self.binding, row[1], row[3])
        return row[3]

    def release(self, audience: str) -> bytes:
        """Persist disclosure before bytes leave custody; retries return identical bytes."""
        with _transaction(self.path) as db:
            row = self._read(db, require_artifact=True)
            self.fence.expose(self.binding, row[1], row[3], audience)
            db.execute("INSERT INTO events(kind,detail) VALUES('released',?)", (audience,))
        return row[2]

    def observe_confirmation(self, artifact_hash: str, height: int) -> None:
        if type(height) is not int or not 0 < height < 2**32:
            raise CustodyError("invalid confirmation height")
        with _transaction(self.path) as db:
            row = self._read(db, require_artifact=True)
            if artifact_hash != row[3]:
                raise CustodyError("confirmation names a different artifact")
            self.fence.check(self.binding, row[1], row[3])
            if self.fence.status(self.binding)["first_audience"] is None:
                raise CustodyError("record disclosure before confirmation")
            db.execute("UPDATE vault SET confirmed_height=? WHERE singleton=1", (height,))
            db.execute("INSERT INTO events(kind,detail) VALUES('confirmation_observed',?)", (str(height),))

    def observe_reorg(self) -> None:
        with _transaction(self.path) as db:
            row = self._read(db, require_artifact=True)
            if row[4] is None:
                raise CustodyError("vault has no confirmation to detach")
            self.fence.check(self.binding, row[1], row[3])
            db.execute("UPDATE vault SET confirmed_height=NULL WHERE singleton=1")
            db.execute("INSERT INTO events(kind,detail) VALUES('reorg_observed',?)", (row[3],))

    def status(self) -> dict:
        with _transaction(self.path) as db:
            row = self._read(db)
            events = db.execute("SELECT kind,detail FROM events ORDER BY number").fetchall()
        independent = self.fence.status(self.binding)
        if row[1] != independent["plan_sha256"]:
            raise CustodyError("vault rollback detected against independent fence")
        return {"binding_sha256": self.binding.fingerprint,
                "plan_sha256": row[1], "artifact_sha256": row[3],
                "confirmed_height": row[4], "key_burned": independent["claimed"],
                "first_audience": independent["first_audience"],
                "events": [{"kind": kind, "detail": detail} for kind, detail in events]}

    def _read(self, db: sqlite3.Connection, require_artifact: bool = False) -> tuple:
        row = db.execute("SELECT binding,plan,artifact,artifact_hash,confirmed_height "
                         "FROM vault WHERE singleton=1").fetchone()
        if row is None or row[0] != self.binding.fingerprint:
            raise CustodyError("vault binding differs from trusted enrollment")
        if row[1] is not None and not _hex32(row[1]):
            raise CustodyError("malformed transaction plan")
        if row[2] is not None:
            if (row[1] is None or type(row[2]) is not bytes
                    or not 0 < len(row[2]) <= MAX_ARTIFACT_BYTES
                    or digest(row[2]) != row[3]):
                raise CustodyError("cached bytes are incomplete or corrupted")
        elif row[3] is not None or row[4] is not None:
            raise CustodyError("artifact metadata has no bytes")
        if row[4] is not None and (type(row[4]) is not int or not 0 < row[4] < 2**32):
            raise CustodyError("malformed confirmation height")
        if require_artifact and row[2] is None:
            raise CustodyError("reserved key has no recoverable cached artifact")
        return row


def required_child_fee(parent_vbytes: int, parent_fee_sats: int, child_vbytes: int,
                       target_sats_per_kvb: int) -> int:
    """Package fee arithmetic for an already fixed parent and independent child.

    Return the additional fee that reaches the selected aggregate fee rate. Node
    policy, ancestry limits, a spendable output and the child's own relay fee must
    be checked by the actual wallet adapter.
    """
    values = (parent_vbytes, parent_fee_sats, child_vbytes, target_sats_per_kvb)
    if any(type(v) is not int for v in values):
        raise CustodyError("fee planning requires exact integer units")
    if not 0 < parent_vbytes <= 1_000_000 or not 0 < child_vbytes <= 1_000_000:
        raise CustodyError("invalid transaction size")
    if not 0 <= parent_fee_sats <= 2_100_000_000_000_000 or not 0 < target_sats_per_kvb <= 10**12:
        raise CustodyError("invalid fee or target rate")
    required = ((parent_vbytes + child_vbytes) * target_sats_per_kvb + 999) // 1000
    return max(0, required - parent_fee_sats)


def demo_receipt() -> dict:
    """Exercise custody transitions with public synthetic data and return a receipt."""
    import tempfile
    with tempfile.TemporaryDirectory(prefix="pqsb-custody-") as tmp:
        folder = Path(tmp)
        fence = IndependentFence.create(folder / "independent" / "fence.sqlite")
        binding = VaultBinding("a" * 64, "b" * 64, 0, "c" * 64, "d" * 64, "e" * 64)
        vault = VaultStore.create(folder / "vault.sqlite", fence, binding)
        calls = []
        template = b"SYNTHETIC: payout=95000, fee=5000, nonce-mode=random256-op-return"

        def signer(plan: bytes) -> bytes:
            calls.append(digest(plan))
            return b"SYNTHETIC_VALIDATED_ARTIFACT:" + plan

        artifact_hash = vault.generate_once(template, signer,
            lambda plan, artifact: artifact == b"SYNTHETIC_VALIDATED_ARTIFACT:" + plan)
        delivered = vault.release("counterparty")
        rejected = []
        for name, candidate in [("second-CET", b"second-CET"), ("RBF", b"fee-replacement"),
                                ("same-template-regrind", template)]:
            try:
                vault.generate_once(candidate, signer, lambda _p, _a: True)
            except CustodyError:
                rejected.append(name)
        first = vault.release("broadcaster")
        vault.observe_confirmation(artifact_hash, 200)
        vault.observe_reorg()
        replay = vault.release("broadcaster")
        return {"schema": "pqsb01-custody-demo-v1", "artifact_kind": "synthetic_bytes",
                "cryptographic_signature_generated": False, "bitcoin_consensus_checked": False,
                "network_calls": 0, "signer_calls": len(calls),
                "counterparty_received_exact_cached_artifact": delivered == first,
                "reorg_rebroadcast_identical": replay == first,
                "rejected_new_signing": rejected,
                "cpfp_example": {"parent_vbytes": 1103, "parent_fee_sats": 1103,
                                 "child_vbytes": 150, "target_sats_per_kvb": 5000,
                                 "required_child_fee_sats": required_child_fee(1103, 1103, 150, 5000)},
                "final_state": vault.status(),
                "source_sha256": digest(Path(__file__).read_bytes()),
                "scope": "Durable lifecycle model with an independently retained local fence; "
                         "simultaneous restoration of both stores remains outside its guarantee."}


if __name__ == "__main__":
    import argparse
    parser = argparse.ArgumentParser(description="Run the public, synthetic custody lifecycle demo")
    parser.add_argument("--receipt", type=Path)
    options = parser.parse_args()
    output = json.dumps(demo_receipt(), indent=2, sort_keys=True) + "\n"
    if options.receipt:
        options.receipt.parent.mkdir(parents=True, exist_ok=True)
        options.receipt.write_text(output)
        print(options.receipt)
    else:
        print(output, end="")
