"""Experimental byte-level statement ABI, not a proof verifier."""
from dataclasses import dataclass, fields
from hashlib import sha384
import struct

MAGIC = b"LIGHTNINGER/PQ/STATEMENT/V1\x00"
HEADER = struct.Struct("<BQQQI")  # network, epoch, first sequence, last sequence, row count
GENESIS = {
    0: bytes.fromhex("0f9188f13cb7b2c71f2a335e3a4fc328bf5beb436012afca590b1a11466e2206"),
    1: bytes.fromhex("00000000da84f2bafbbc53dee25a72ae507ff4914b867c565be350b0da8bf043"),
}
ROOTS = (
    "contract_id", "program_id", "verifier_config_id", "policy_id",
    "old_state", "new_state", "batch_root", "auth_root", "oracle_root",
    "old_nullifier", "new_nullifier", "spent_outputs",
)
SIZE = len(MAGIC) + HEADER.size + 64 + 48 * len(ROOTS)


@dataclass(frozen=True)
class Statement:
    network: int
    epoch: int
    first_seq: int
    last_seq: int
    row_count: int
    genesis: bytes
    settlement_txid: bytes  # display order; never hash the assertion's own txid here
    contract_id: bytes
    program_id: bytes
    verifier_config_id: bytes
    policy_id: bytes
    old_state: bytes
    new_state: bytes
    batch_root: bytes
    auth_root: bytes
    oracle_root: bytes
    old_nullifier: bytes
    new_nullifier: bytes
    spent_outputs: bytes

    def encode(self) -> bytes:
        for name, width in (("network", 8), ("epoch", 64),
                            ("first_seq", 64), ("last_seq", 64), ("row_count", 32)):
            n = getattr(self, name)
            if type(n) is not int or not 0 <= n < 2**width:
                raise ValueError(name)
        if self.network not in GENESIS or self.genesis != GENESIS[self.network]:
            raise ValueError("network/genesis mismatch")
        if self.epoch == 0 or self.first_seq > self.last_seq or self.row_count == 0:
            raise ValueError("epoch/sequence/count")
        for name, width in (("genesis", 32), ("settlement_txid", 32),
                            *((n, 48) for n in ROOTS)):
            value = getattr(self, name)
            if type(value) is not bytes or len(value) != width or not any(value):
                raise ValueError(name)
        return (MAGIC + HEADER.pack(self.network, self.epoch, self.first_seq,
                                    self.last_seq, self.row_count)
                + self.genesis + self.settlement_txid
                + b"".join(getattr(self, n) for n in ROOTS))

    def digest(self) -> bytes:
        return sha384(self.encode()).digest()

    @classmethod
    def decode(cls, data: bytes):
        if type(data) is not bytes or len(data) != SIZE or not data.startswith(MAGIC):
            raise ValueError("invalid statement framing")
        i = len(MAGIC)
        header = HEADER.unpack_from(data, i)
        i += HEADER.size
        genesis, txid = data[i:i+32], data[i+32:i+64]
        i += 64
        roots = [data[i+48*j:i+48*(j+1)] for j in range(len(ROOTS))]
        value = cls(*header, genesis, txid, *roots)
        if value.encode() != data:
            raise ValueError("noncanonical statement")
        return value


def require_expected(encoded: bytes, expected: Statement) -> Statement:
    """Only compare against independently derived and pinned statement bytes."""
    candidate = Statement.decode(encoded)
    if encoded != expected.encode():
        raise ValueError("public statement mismatch")
    return candidate


# Deliberately no proof acceptance API, fake verifier or legacy fallback.
