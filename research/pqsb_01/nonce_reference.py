"""PQSB SegWit reference search with an OS-generated 256-bit OP_RETURN nonce.

The transaction skeleton stays fixed. Each trial obtains 32 fresh bytes through
the operating system CSPRNG, which is the implementation's entropy assumption.
The optimization caches SHA-256 state before hashOutputs in each BIP143 preimage.
All hits are reconstructed and checked by the unmodified upstream implementation.
"""
from __future__ import annotations

import hashlib
import secrets
import struct
import time

OP_RETURN_PREFIX = b"\x6a\x20"


def append_nonce(tx) -> int:
    tx.outputs.append((0, OP_RETURN_PREFIX + bytes(32)))
    return len(tx.outputs) - 1


def set_nonce(tx, index: int, nonce: bytes) -> None:
    if len(nonce) != 32:
        raise ValueError("nonce must contain exactly 32 bytes")
    value, script = tx.outputs[index]
    if value != 0 or len(script) != 34 or script[:2] != OP_RETURN_PREFIX:
        raise ValueError("nonce output must be a zero-value OP_RETURN push of 32 bytes")
    tx.outputs[index] = (0, OP_RETURN_PREFIX + nonce)


class DigestCache:
    """One immutable transaction skeleton; update only its last nonce output."""

    def __init__(self, lock, tx, amount: int, nonce_index: int):
        if nonce_index != len(tx.outputs) - 1:
            raise ValueError("this cache requires the nonce to be the final output")
        set_nonce(tx, nonce_index, bytes(32))
        self.tx, self.amount, self.nonce_index = tx, amount, nonce_index
        self.lock = lock
        self.skeleton = tx.serialize(False)
        self.outputs_prefix = hashlib.sha256(tx.outputs_bytes()[:-32])
        self.prefixes = []
        self.suffixes = []
        for at in lock.codes:
            pre = tx.bip143_preimage(0, lock.script[at:], amount)
            self.prefixes.append(hashlib.sha256(pre[:-40]))
            self.suffixes.append(pre[-8:])

    def digests(self, nonce: bytes, wanted=None):
        if len(nonce) != 32:
            raise ValueError("nonce must contain exactly 32 bytes")
        h = self.outputs_prefix.copy()
        h.update(nonce)
        outputs_hash = hashlib.sha256(h.digest()).digest()
        values = {}
        for i in range(len(self.prefixes)) if wanted is None else wanted:
            h = self.prefixes[i].copy()
            h.update(outputs_hash + self.suffixes[i])
            values[i] = int.from_bytes(hashlib.sha256(h.digest()).digest(), "big")
        return values

    def assert_unchanged(self) -> None:
        # Compare the complete unsigned skeleton with its nonce erased.
        value, script = self.tx.outputs[self.nonce_index]
        try:
            set_nonce(self.tx, self.nonce_index, bytes(32))
            if self.tx.serialize(False) != self.skeleton:
                raise ValueError("transaction changed after digest cache construction")
        finally:
            self.tx.outputs[self.nonce_index] = (value, script)


def search(lock, tx, amount: int, max_trials: int = 2_000_000,
           timeout_seconds: float = 120.0):
    """Return solution and measured search work, leaving a hit's nonce in tx."""
    from qsb2 import predicate as pr
    if max_trials < 1 or timeout_seconds <= 0:
        raise ValueError("trial and time budgets must be positive")
    nonce_index = append_nonce(tx)
    cache = DigestCache(lock, tx, amount, nonce_index)
    first = min(range(lock.h), key=lambda i: lock.D[i])
    n, prefixes = pr.near_keys(lock._table()[1], pr.bounds(lock.D[first])[1])
    shift = 256 - 8 * n
    start = time.perf_counter()
    trials, candidates = 0, 0
    solution = None
    for trials in range(1, max_trials + 1):
        nonce = secrets.token_bytes(32)
        z = cache.digests(nonce, (first, first + 1))
        if (z[first] - z[first + 1]) % pr.N >> shift in prefixes:
            candidates += 1
            set_nonce(tx, nonce_index, nonce)
            # The source verifier recomputes all BIP143 hashes from the full tx.
            hit = lock.try_tx(tx, amount)
            if hit and lock.items_ok(tx, amount, hit):
                solution = hit
                break
        if trials % 1024 == 0 and time.perf_counter() - start >= timeout_seconds:
            break
    cache.assert_unchanged()
    elapsed = time.perf_counter() - start
    return solution, {
        "nonce_mode": "op_return_os_random_256", "nonce_bits": 256,
        "random_source": "secrets.token_bytes(32), fresh call per trial",
        "rng_assumption": "operating-system CSPRNG supplies independent pseudorandom bytes",
        "locktime_varied": False, "sequence_varied": False,
        "nonce_output_index": nonce_index, "trials": trials,
        "first_position_candidates": candidates, "search_seconds": elapsed,
        "trials_per_second": trials / elapsed, "found": solution is not None,
        "max_trials": max_trials, "timeout_seconds": timeout_seconds,
    }


def digest_parity(lock, tx, amount: int, count: int = 256) -> dict:
    """Check cached hashes against full BIP143 serialization on public vectors."""
    from qsb2.tx import parse_tx
    t = parse_tx(tx.serialize(False))
    idx = append_nonce(t)
    cache = DigestCache(lock, t, amount, idx)
    checks = 0
    for i in range(count):
        nonce = hashlib.sha256(b"SHZ/PQSB/digest-parity/v1" + struct.pack("<I", i)).digest()
        set_nonce(t, idx, nonce)
        actual = cache.digests(nonce)
        expected = lock.digests(t, amount)
        for j, value in enumerate(expected):
            if actual[j] != value:
                raise AssertionError(f"cached BIP143 mismatch at vector {i}, context {j}")
            checks += 1
    cache.assert_unchanged()
    return {"vectors": count, "hash_contexts": len(lock.codes),
            "exact_digest_comparisons": checks, "all_equal": True,
            "vector_nonces": "deterministic public test vectors; excluded from signing timing"}

