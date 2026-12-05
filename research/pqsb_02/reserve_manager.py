"""Reserve enrollment and settlement metadata around the PQSB-01 durable signer."""
from dataclasses import asdict
import json
from pathlib import Path

from custody import CustodyError, VaultBinding, VaultStore, _hex32, _new_file, _sync_parent, _transaction, digest

PARAMETERS = {"level": 64, "commitments": 79, "positions": 9, "pins": 4, "arrangement_cutoff": 120}


class Registry:
    def __init__(self, directory, fence):
        self.directory, self.fence = Path(directory), fence
        self.path = self.directory / "registry.sqlite"

    @classmethod
    def create(cls, directory, fence):
        registry = cls(directory, fence)
        _new_file(registry.path)
        with _transaction(registry.path) as db:
            db.execute("""CREATE TABLE reserves (
                pool TEXT PRIMARY KEY, txid TEXT NOT NULL, vout INTEGER NOT NULL,
                enrollment TEXT NOT NULL, statement TEXT, template TEXT,
                UNIQUE(txid,vout))""")
        _sync_parent(registry.path)
        return registry

    def _vault(self, binding):
        return VaultStore(self.directory / f"{binding.key_id}.sqlite", self.fence, binding)

    def enroll(self, binding, sats, script):
        if type(sats) is not int or not 0 < sats <= 21_000_000 * 100_000_000:
            raise CustodyError("invalid confirmed funding value")
        if script != bytes.fromhex("0020" + binding.witness_script_sha256):
            raise CustodyError("funding script does not match the enrolled witness script")
        record = {"binding": asdict(binding), "sats": sats, "script": script.hex(),
                  "scheme": "pqsb_segwit", "parameters": PARAMETERS}
        with _transaction(self.path) as db:
            identity = (binding.key_id, binding.funding_txid, binding.funding_vout)
            if db.execute("SELECT 1 FROM reserves WHERE pool=? OR (txid=? AND vout=?)", identity).fetchone():
                raise CustodyError("reserve commitment pool or outpoint already enrolled")
            db.execute("INSERT INTO reserves(pool,txid,vout,enrollment) VALUES (?,?,?,?)",
                       (*identity, json.dumps(record, sort_keys=True)))
            VaultStore.create(self._vault(binding).path, self.fence, binding)
        return self.open(binding.key_id)

    def open(self, pool):
        with _transaction(self.path) as db:
            row = db.execute("SELECT enrollment,statement,template FROM reserves WHERE pool=?", (pool,)).fetchone()
        if row is None:
            raise CustodyError("reserve is absent from the local registry")
        record = json.loads(row[0])
        binding = VaultBinding(**record["binding"])
        if binding.key_id != pool:
            raise CustodyError("reserve pool does not match its enrollment")
        return self._vault(binding), record, row[1:]

    def authorize(self, pool, plan, instruction, signer, validator):
        vault, record, _ = self.open(pool)
        if (not _hex32(instruction["statement_sha256"]) or digest(plan) != instruction["template_sha256"]
                or instruction["deployment"] != vault.binding.deployment):
            raise CustodyError("settlement instruction differs from the verified template or deployment")
        amounts = [instruction[name] for name in ("payout_sats", "rollover_sats", "fee_sats")]
        if any(type(n) is not int or n < 0 for n in amounts) or sum(amounts) != record["sats"]:
            raise CustodyError("settlement does not conserve the registered reserve")
        decision = (instruction["statement_sha256"], instruction["template_sha256"])
        with _transaction(self.path) as db:
            prior = db.execute("SELECT statement,template FROM reserves WHERE pool=?", (pool,)).fetchone()
            if prior not in ((None, None), decision):
                raise CustodyError("another settlement statement is pinned for this reserve")
            db.execute("UPDATE reserves SET statement=?, template=? WHERE pool=?", (*decision, pool))
        return vault.generate_once(plan, signer, validator)
