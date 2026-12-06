#!/usr/bin/env python3
"""PQ-DLC-05: Beneficiary-controlled oracle-gated dual-pool P2WSH scripts and immediate collateral recovery.

Reuses:
  - PQ-DLC-02 shared-verifier front-cosig machinery (`pq_dlc_02_study.py`)
  - PQ-DLC-03/04 multi-input/single-input BIP143 verification & search (`split_collateral.py`)
  - PQ-DLC-05 `oracle_tranche.py` (`tranches`, `oracle_gate`)
  - PQSB-01 durable SQLite `IndependentFence` + `VaultStore` (strictly per-trader local fences —
    NO trusted settlement service!)

Implements:
  1. Strict Bitcoin Script opcode parser (`parse_script_opcodes`) extracting consensus non-push
     opcounts and true `OP_CODESEPARATOR` offsets (skipping pushdata payloads so random `0xab`
     bytes inside 32-byte SHA-256 oracle commitments are NEVER misparsed).
  2. Standalone 3-of-4 SHA-256 oracle gate toy P2WSH script for exhaustive 16-mask Core 31.1 tests.
  3. Phase 1 integrated script (`shared_script_oracle_gated_front_cosig`): 16-op, 149-byte 3-of-4
     oracle gate directly after `OP_IF` and before `<pub_settle> OP_CHECKSIGVERIFY`, with optional
     settlement maturity CLTV (`+2` ops).
  4. Phase 3 immediate collateral recovery scripts (3 authorization conditions: opposing trader wins,
     original owner wins -> immediate recovery without CLTV wait, oracle unavailable -> timelocked
     owner refund), sharing ONE owner PQSB commitment pool across recovery & refund under one local
     monotone fence:
       - Design 3A (`shared_script_immediate_recovery_nested`): `+35` ops, `+301` B over ungated.
       - Design 3C (`shared_script_immediate_recovery_shared_gate`): shared 20-op 3-of-4 oracle gate
         + altstack branch binding (`+29` ops, `+298` B over ungated — saves 6 counted ops & 3 bytes!).

Scope & trust boundary:
  - Removes the trusted settlement signing service from transaction authorization, conditional on
    exclusive PQSB pool ownership, honest oracle release timing/anti-equivocation (<= 1 equivocator
    in 3-of-4 quorum), and underlying PQSB script/hash security.
  - Reduced-work smoke DER lengths (`D=(59,)*8`) validate exact consensus, relay policy, BIP143
    digests, witness shapes, and local fences — NOT production PQSB security levels.
  - Ordinary `SIGHASH_ALL` only; standard P2WSH (`<= 201` ops, `<= 3,600` B, `<= 100` witness items).
  - Private regtest with fresh synthetic secrets only; production custody remains disabled.
"""
from __future__ import annotations

from dataclasses import dataclass
import hashlib
import json
from pathlib import Path
import secrets
import sys
from typing import Any

HERE = Path(__file__).resolve().parent
RESEARCH = HERE.parent
for folder in (
    HERE,
    RESEARCH / "pq_dlc_04",
    RESEARCH / "pq_dlc_03",
    RESEARCH / "pq_dlc_01",
    RESEARCH / "pqsb_01",
    RESEARCH / "pqsb_02",
):
    if str(folder) not in sys.path:
        sys.path.insert(0, str(folder))

from custody import CustodyError, IndependentFence, VaultBinding, VaultStore, digest as custody_digest
import oracle_tranche as ot
from pq_dlc_02_study import (
    MAX_OPS,
    MAX_STANDARD_SCRIPT_BYTES,
    MAX_STANDARD_WITNESS_ITEMS,
    OP_0,
    OP_2DROP,
    OP_ADD,
    OP_CHECKLOCKTIMEVERIFY,
    OP_CHECKSIG,
    OP_CHECKSIGVERIFY,
    OP_CODESEPARATOR,
    OP_DROP,
    OP_ELSE,
    OP_ENDIF,
    OP_EQUALVERIFY,
    OP_FROMALTSTACK,
    OP_HASH160,
    OP_IF,
    OP_OVER,
    OP_PICK,
    OP_RIPEMD160,
    OP_ROLL,
    OP_SIZE,
    OP_TOALTSTACK,
    push_bytes,
    push_num,
)
import split_collateral as sc
import split_model as sm

OP_1 = 0x51
OP_3 = 0x53
OP_4 = 0x54
OP_VERIFY = 0x69
OP_DUP = 0x76
OP_ROT = 0x7B
OP_SWAP = 0x7C
OP_EQUAL = 0x87
OP_GREATERTHANOREQUAL = 0xA2
OP_SHA256 = 0xA8


# --------------------------------------------------------------------------- Strict Bitcoin Script Parser

def parse_script_opcodes(script: bytes) -> dict[str, Any]:
    """Parse raw Bitcoin Script bytes strictly per consensus pushdata rules.

    Returns:
      - `counted_ops`: number of non-push opcodes (> OP_16 = 0x60) outside pushdata payloads
      - `codesep_offsets`: byte offsets IMMEDIATELY AFTER each real `OP_CODESEPARATOR` (0xab)
      - `push_0xab_bytes`: count of literal `0xab` bytes appearing safely INSIDE push payloads
      - `total_bytes`: len(script)
    """
    i = 0
    n = len(script)
    counted_ops = 0
    codesep_offsets: list[int] = []
    push_0xab_bytes = 0

    while i < n:
        op = script[i]
        i += 1
        if 1 <= op <= 75:
            if i + op > n:
                raise ValueError(f"Truncated direct push of {op} bytes at offset {i - 1}")
            push_0xab_bytes += script[i : i + op].count(OP_CODESEPARATOR)
            i += op
        elif op == 0x4C:  # OP_PUSHDATA1
            if i + 1 > n:
                raise ValueError("Truncated OP_PUSHDATA1 length")
            ln = script[i]
            i += 1
            if i + ln > n:
                raise ValueError("Truncated OP_PUSHDATA1 payload")
            push_0xab_bytes += script[i : i + ln].count(OP_CODESEPARATOR)
            i += ln
        elif op == 0x4D:  # OP_PUSHDATA2
            if i + 2 > n:
                raise ValueError("Truncated OP_PUSHDATA2 length")
            ln = int.from_bytes(script[i : i + 2], "little")
            i += 2
            if i + ln > n:
                raise ValueError("Truncated OP_PUSHDATA2 payload")
            push_0xab_bytes += script[i : i + ln].count(OP_CODESEPARATOR)
            i += ln
        elif op == 0x4E:  # OP_PUSHDATA4
            if i + 4 > n:
                raise ValueError("Truncated OP_PUSHDATA4 length")
            ln = int.from_bytes(script[i : i + 4], "little")
            i += 4
            if i + ln > n:
                raise ValueError("Truncated OP_PUSHDATA4 payload")
            push_0xab_bytes += script[i : i + ln].count(OP_CODESEPARATOR)
            i += ln
        elif op > 0x60:
            counted_ops += 1
            if op == OP_CODESEPARATOR:
                codesep_offsets.append(i)

    return {
        "counted_ops": counted_ops,
        "codesep_offsets": codesep_offsets,
        "push_0xab_bytes": push_0xab_bytes,
        "total_bytes": n,
    }


def _shared_front_cosig_tail(n: int, limits: tuple[int, ...], k: int) -> bytes:
    """Identical shared PQSB pick/pin/cleanup/4-check loop from PQ-DLC-02 `shared_script_front_cosig`."""
    h = len(limits)
    below: list[tuple[str, int]] = []
    for i in reversed(range(h)):
        if i < k:
            below.append(("tag", i))
        below.extend([("T", i), ("A", i), ("H", i), ("B", i), ("idx", i)])

    pool, top = n, 0
    depth = lambda label: top + pool + len(below) - 1 - below.index(label)

    s = bytearray()
    for i in range(h):
        if i < k:
            s += push_num(depth(("idx", i))) + bytes([OP_PICK])
        else:
            s += push_num(depth(("idx", i))) + bytes([OP_ROLL])
            below.remove(("idx", i))
        s += bytes([OP_ROLL])
        pool -= 1
        top = 1
        s += push_num(depth(("H", i))) + bytes([OP_PICK, OP_HASH160, OP_EQUALVERIFY])
        top = 0
        if i < k:
            s += push_num(depth(("idx", i))) + bytes([OP_ROLL])
            below.remove(("idx", i))
            if i:
                s += push_num(i) + bytes([OP_ADD])
            s += bytes([OP_ROLL])
            pool -= 1
            top = 1
            s += push_num(depth(("tag", i))) + bytes([OP_ROLL, OP_RIPEMD160, OP_EQUALVERIFY])
            below.remove(("tag", i))
            top = 0
    s += bytes([OP_2DROP]) * (pool // 2) + bytes([OP_DROP]) * (pool % 2)
    for i in range(h):
        s += bytes([OP_OVER]) + push_num(3) + bytes([OP_PICK, OP_CHECKSIGVERIFY])
        s += push_num(3) + bytes([OP_PICK, OP_SIZE]) + push_num(limits[i])
        s += bytes([OP_EQUALVERIFY, OP_OVER, OP_CHECKSIGVERIFY])
        last_op = OP_CHECKSIG if i == h - 1 else OP_CHECKSIGVERIFY
        s += bytes([OP_CODESEPARATOR, OP_CHECKSIGVERIFY, last_op])
    return bytes(s)


def _validate_oracle_hashes(hashes: list[bytes]) -> None:
    if len(hashes) != 4 or any(type(x) is not bytes or len(x) != 32 for x in hashes) or len(set(hashes)) != 4:
        raise ValueError("Four distinct 32-byte SHA-256 oracle commitments required")


# --------------------------------------------------------------------------- Standalone Gate Toy P2WSH

def build_standalone_oracle_gate_script(hashes: list[bytes]) -> bytes:
    """Standalone toy P2WSH script wrapping `oracle_gate(hashes)` + `OP_1` (clean stack true)."""
    _validate_oracle_hashes(hashes)
    return ot.oracle_gate(hashes) + bytes([OP_1])


# --------------------------------------------------------------------------- Phase 1: Direct Oracle-Gated Dual-Pool

def shared_script_oracle_gated_front_cosig(
    coms_settle: list[bytes],
    pub_settle: bytes,
    coms_refund: list[bytes],
    pub_refund: bytes,
    oracle_hashes_settle: list[bytes],
    limits: tuple[int, ...],
    k: int,
    expiry: int,
    maturity_cltv: int | None = None,
) -> bytes:
    """Phase 1 integrated dual-pool front-cosig script with 16-op, 149-byte 3-of-4 SHA-256 oracle gate.

    Witness stacks (bottom -> top):
      - Settlement (`OP_IF`, beneficiary): `[...pqsb_groups..., cosig_settle, s0, s1, s2, s3, b"\\x01", script]`
      - Refund (`OP_ELSE`, original owner): `[...pqsb_groups..., cosig_refund, b"", script]`

    Optional `maturity_cltv`: inserts `<maturity_cltv> OP_CLTV OP_DROP` (+2 ops) at top of `OP_IF`
    to enforce earliest settlement inclusion on-chain even if oracles release early.
    """
    n_s, n_r = len(coms_settle), len(coms_refund)
    if n_r > n_s:
        raise ValueError("expects len(coms_settle) >= len(coms_refund)")
    if not set(coms_settle).isdisjoint(coms_refund):
        raise ValueError("settlement and refund commitment pools must be disjoint")
    _validate_oracle_hashes(oracle_hashes_settle)
    if maturity_cltv is not None and not (0 < maturity_cltv < expiry):
        raise ValueError("maturity_cltv must satisfy 0 < maturity_cltv < expiry")

    s = bytearray()
    s += bytes([OP_IF])
    if maturity_cltv is not None:
        s += push_num(maturity_cltv) + bytes([OP_CHECKLOCKTIMEVERIFY, OP_DROP])
    s += ot.oracle_gate(oracle_hashes_settle)
    s += push_bytes(pub_settle) + bytes([OP_CHECKSIGVERIFY])
    for j in range(n_s, 0, -1):
        s += push_bytes(coms_settle[j - 1])
    s += bytes([OP_ELSE])
    s += push_num(expiry) + bytes([OP_CHECKLOCKTIMEVERIFY, OP_DROP])
    s += push_bytes(pub_refund) + bytes([OP_CHECKSIGVERIFY])
    s += bytes([OP_0]) * (n_s - n_r)
    for j in range(n_r, 0, -1):
        s += push_bytes(coms_refund[j - 1])
    s += bytes([OP_ENDIF])
    s += _shared_front_cosig_tail(n_s, limits, k)
    return bytes(s)


# --------------------------------------------------------------------------- Phase 3: Immediate Collateral Recovery

def shared_oracle_gate_body() -> bytes:
    """Shared 20-opcode, 24-byte 3-of-4 SHA-256 verifier consuming `[s0, s1, s2, s3, h0, h1, h2, h3]`.

    Requires `h3` on top of stack and `s0` deepest among the 8 items; verifies >= 3 preimages match
    and leaves the underlying stack cleanly intact (e.g., `[..., cosig]`).
    """
    return bytes(
        [
            # Slot 3: [s0, s1, s2, s3, h0, h1, h2, h3] -> 4 ROLL moves s3 on top
            OP_4, OP_ROLL, OP_SHA256, OP_EQUAL,
            # Slot 2: [s0, s1, s2, h0, h1, h2, b3] -> SWAP -> 4 ROLL moves s2 on top
            OP_SWAP, OP_4, OP_ROLL, OP_SHA256, OP_EQUAL, OP_ADD,
            # Slot 1: [s0, s1, h0, h1, sum2] -> SWAP -> 3 ROLL moves s1 on top
            OP_SWAP, OP_3, OP_ROLL, OP_SHA256, OP_EQUAL, OP_ADD,
            # Slot 0: [s0, h0, sum3] -> SWAP -> ROT moves s0 on top
            OP_SWAP, OP_ROT, OP_SHA256, OP_EQUAL, OP_ADD,
            # Threshold >= 3
            OP_3, OP_GREATERTHANOREQUAL, OP_VERIFY,
        ]
    )


def shared_script_immediate_recovery_shared_gate(
    coms_settle: list[bytes],
    pub_settle: bytes,
    coms_owner: list[bytes],
    pub_owner: bytes,
    oracle_hashes_settle: list[bytes],
    oracle_hashes_recover: list[bytes],
    limits: tuple[int, ...],
    k: int,
    expiry: int,
    maturity_cltv: int | None = None,
) -> bytes:
    """Phase 3 Design 3C (Optimal Shared Oracle Gate): 3 authorization paths, 2 commitment pools.

    Authorization conditions on Vault R_X (owner X, opposing beneficiary Y):
      1. Beneficiary Y wins (`oracle_sel=1, branch_sel=1`): 3-of-4 `oracle_hashes_settle` + Y's pool.
      2. Original owner X wins (`oracle_sel=1, branch_sel=0`): 3-of-4 `oracle_hashes_recover` + X's pool (IMMEDIATE, no CLTV wait!).
      3. Oracle unavailable (`oracle_sel=0`): `<expiry> OP_CLTV OP_DROP` + X's SAME pool (one-disclosure safe under X's single local fence!).

    Overhead vs ungated front-cosig: +29 counted ops, +298 bytes (+13 ops, +149 B vs Phase 1).
    Saves 6 counted ops and 3 bytes vs Design 3A (nested gates) while never duplicating `coms_owner`.

    Witness stacks (bottom -> top):
      - Beneficiary settle:        `[...groups..., cosig_Y, sY0, sY1, sY2, sY3, b"\\x01", b"\\x01", script]`
      - Owner immediate recovery:  `[...groups..., cosig_X, sX0, sX1, sX2, sX3, b"",      b"\\x01", script]`
      - Owner timelocked refund:   `[...groups..., cosig_X, b"", script]`
    """
    n_s, n_r = len(coms_settle), len(coms_owner)
    if n_r > n_s:
        raise ValueError("expects len(coms_settle) >= len(coms_owner)")
    if not set(coms_settle).isdisjoint(coms_owner):
        raise ValueError("beneficiary and owner commitment pools must be disjoint")
    _validate_oracle_hashes(oracle_hashes_settle)
    _validate_oracle_hashes(oracle_hashes_recover)
    if not set(oracle_hashes_settle).isdisjoint(oracle_hashes_recover):
        raise ValueError("all 8 oracle commitments across opposing outcomes must be distinct")
    if maturity_cltv is not None and not (0 < maturity_cltv < expiry):
        raise ValueError("maturity_cltv must satisfy 0 < maturity_cltv < expiry")

    s = bytearray()
    # Outer dispatch: oracle-attested (settle OR immediate recovery) vs timelocked refund
    s += bytes([OP_IF])
    if maturity_cltv is not None:
        s += push_num(maturity_cltv) + bytes([OP_CHECKLOCKTIMEVERIFY, OP_DROP])
    s += bytes([OP_DUP, OP_TOALTSTACK])
    s += bytes([OP_IF])
    for h_bytes in oracle_hashes_settle:
        s += push_bytes(h_bytes)
    s += bytes([OP_ELSE])
    for h_bytes in oracle_hashes_recover:
        s += push_bytes(h_bytes)
    s += bytes([OP_ENDIF])
    s += shared_oracle_gate_body()
    s += bytes([OP_FROMALTSTACK])
    s += bytes([OP_ELSE])
    s += push_num(expiry) + bytes([OP_CHECKLOCKTIMEVERIFY, OP_DROP, OP_0])
    s += bytes([OP_ENDIF])

    # Pool dispatch: branch_sel=1 -> beneficiary pool; branch_sel=0 -> shared owner pool (recovery OR refund)
    s += bytes([OP_IF])
    s += push_bytes(pub_settle) + bytes([OP_CHECKSIGVERIFY])
    for j in range(n_s, 0, -1):
        s += push_bytes(coms_settle[j - 1])
    s += bytes([OP_ELSE])
    s += push_bytes(pub_owner) + bytes([OP_CHECKSIGVERIFY])
    s += bytes([OP_0]) * (n_s - n_r)
    for j in range(n_r, 0, -1):
        s += push_bytes(coms_owner[j - 1])
    s += bytes([OP_ENDIF])
    s += _shared_front_cosig_tail(n_s, limits, k)
    return bytes(s)


def shared_script_immediate_recovery_nested(
    coms_settle: list[bytes],
    pub_settle: bytes,
    coms_owner: list[bytes],
    pub_owner: bytes,
    oracle_hashes_settle: list[bytes],
    oracle_hashes_recover: list[bytes],
    limits: tuple[int, ...],
    k: int,
    expiry: int,
    maturity_cltv: int | None = None,
) -> bytes:
    """Phase 3 Design 3A (Nested Oracle Gates — baseline comparison): +35 ops, +301 bytes over ungated.

    Witness stacks (bottom -> top):
      - Beneficiary settle:        `[...groups..., cosig_Y, sY0, sY1, sY2, sY3, b"\\x01", script]`
      - Owner immediate recovery:  `[...groups..., cosig_X, sX0, sX1, sX2, sX3, b"\\x01", b"", script]`
      - Owner timelocked refund:   `[...groups..., cosig_X, b"", b"", script]`
    """
    n_s, n_r = len(coms_settle), len(coms_owner)
    if n_r > n_s:
        raise ValueError("expects len(coms_settle) >= len(coms_owner)")
    if not set(coms_settle).isdisjoint(coms_owner):
        raise ValueError("beneficiary and owner commitment pools must be disjoint")
    _validate_oracle_hashes(oracle_hashes_settle)
    _validate_oracle_hashes(oracle_hashes_recover)
    if not set(oracle_hashes_settle).isdisjoint(oracle_hashes_recover):
        raise ValueError("all 8 oracle commitments across opposing outcomes must be distinct")

    s = bytearray()
    s += bytes([OP_IF])
    if maturity_cltv is not None:
        s += push_num(maturity_cltv) + bytes([OP_CHECKLOCKTIMEVERIFY, OP_DROP])
    s += ot.oracle_gate(oracle_hashes_settle)
    s += push_bytes(pub_settle) + bytes([OP_CHECKSIGVERIFY])
    for j in range(n_s, 0, -1):
        s += push_bytes(coms_settle[j - 1])
    s += bytes([OP_ELSE])
    s += bytes([OP_IF])
    if maturity_cltv is not None:
        s += push_num(maturity_cltv) + bytes([OP_CHECKLOCKTIMEVERIFY, OP_DROP])
    s += ot.oracle_gate(oracle_hashes_recover)
    s += bytes([OP_ELSE])
    s += push_num(expiry) + bytes([OP_CHECKLOCKTIMEVERIFY, OP_DROP])
    s += bytes([OP_ENDIF])
    s += push_bytes(pub_owner) + bytes([OP_CHECKSIGVERIFY])
    s += bytes([OP_0]) * (n_s - n_r)
    for j in range(n_r, 0, -1):
        s += push_bytes(coms_owner[j - 1])
    s += bytes([OP_ENDIF])
    s += _shared_front_cosig_tail(n_s, limits, k)
    return bytes(s)


# --------------------------------------------------------------------------- Simulated Independent Hash Oracles

class IndependentHashOracles:
    """Four independent oracles, each generating 2 fresh 32-byte random preimages (outcome A, outcome B).

    Each honest oracle persists an anti-equivocation decision before releasing its preimage.
    Faulty equivocation can only be triggered explicitly via `release_faulty_equivocation(...)`
    for negative-case testing.
    """

    def __init__(self, event_id: str, deterministic_seed: bytes | None = None) -> None:
        self.event_id = event_id
        self._secrets_a: list[bytes] = []
        self._secrets_b: list[bytes] = []
        if deterministic_seed is None:
            for _ in range(4):
                self._secrets_a.append(secrets.token_bytes(32))
                self._secrets_b.append(secrets.token_bytes(32))
        else:
            # Public deterministic test-vector mode ONLY (explicitly flagged in receipts)
            for i in range(4):
                self._secrets_a.append(hashlib.sha256(deterministic_seed + b":A:" + bytes([i])).digest())
                self._secrets_b.append(hashlib.sha256(deterministic_seed + b":B:" + bytes([i])).digest())

        self.hashes_a: list[bytes] = [hashlib.sha256(x).digest() for x in self._secrets_a]
        self.hashes_b: list[bytes] = [hashlib.sha256(x).digest() for x in self._secrets_b]
        if len(set(self.hashes_a + self.hashes_b)) != 8:
            raise AssertionError("All 8 oracle commitment hashes must be distinct")
        self._decided: list[str | None] = [None, None, None, None]

    def release_slot(self, oracle_idx: int, outcome: str) -> bytes:
        if outcome not in ("A", "B"):
            raise ValueError(f"Unknown outcome: {outcome!r}")
        if not 0 <= oracle_idx < 4:
            raise ValueError(f"Invalid oracle index: {oracle_idx}")
        prior = self._decided[oracle_idx]
        if prior is not None and prior != outcome:
            raise RuntimeError(f"Honest oracle {oracle_idx} anti-equivocation blocked conflicting release {outcome} after {prior}")
        self._decided[oracle_idx] = outcome
        return self._secrets_a[oracle_idx] if outcome == "A" else self._secrets_b[oracle_idx]

    def release_quorum_witness_slots(self, outcome: str, active_indices: tuple[int, ...]) -> list[bytes]:
        """Return the 4 ordered witness slots `[slot0, slot1, slot2, slot3]` with `b''` for absent oracles."""
        active = set(active_indices)
        return [self.release_slot(i, outcome) if i in active else b"" for i in range(4)]

    def release_faulty_equivocation_slots(self, outcome: str, active_indices: tuple[int, ...]) -> list[bytes]:
        """Explicitly bypass honest anti-equivocation ONLY to test faulty-quorum negative cases."""
        active = set(active_indices)
        src = self._secrets_a if outcome == "A" else self._secrets_b
        return [src[i] if i in active else b"" for i in range(4)]


# --------------------------------------------------------------------------- Oracle Tranche Vault & Local Per-Trader Fences

class OracleTrancheVault:
    """Beneficiary-controlled oracle-gated dual-pool P2WSH vault (supports Phase 1 & Phase 3 modes)."""

    def __init__(
        self,
        *,
        owner: str,
        beneficiary: str,
        coms_settle: list[bytes],
        pub_settle: bytes,
        coms_owner: list[bytes],
        pub_owner: bytes,
        oracle_hashes_settle: list[bytes],
        limits: tuple[int, ...],
        k: int,
        expiry: int,
        mode: str = "direct_gated",
        oracle_hashes_recover: list[bytes] | None = None,
        maturity_cltv: int | None = None,
    ) -> None:
        if mode not in ("direct_gated", "immediate_recovery_shared", "immediate_recovery_nested"):
            raise ValueError(f"Unsupported mode: {mode!r}")
        self.owner = owner
        self.beneficiary = beneficiary
        self.coms_settle = list(coms_settle)
        self.pub_settle = pub_settle
        self.coms_owner = list(coms_owner)
        self.pub_owner = pub_owner
        self.oracle_hashes_settle = list(oracle_hashes_settle)
        self.oracle_hashes_recover = list(oracle_hashes_recover) if oracle_hashes_recover is not None else None
        self.limits = tuple(limits)
        self.h = len(self.limits)
        self.k = int(k)
        self.expiry = int(expiry)
        self.maturity_cltv = maturity_cltv
        self.mode = mode

        if mode == "direct_gated":
            self.script = shared_script_oracle_gated_front_cosig(
                self.coms_settle, self.pub_settle, self.coms_owner, self.pub_owner,
                self.oracle_hashes_settle, self.limits, self.k, self.expiry, maturity_cltv=maturity_cltv,
            )
        elif mode == "immediate_recovery_shared":
            assert self.oracle_hashes_recover is not None
            self.script = shared_script_immediate_recovery_shared_gate(
                self.coms_settle, self.pub_settle, self.coms_owner, self.pub_owner,
                self.oracle_hashes_settle, self.oracle_hashes_recover,
                self.limits, self.k, self.expiry, maturity_cltv=maturity_cltv,
            )
        else:
            assert self.oracle_hashes_recover is not None
            self.script = shared_script_immediate_recovery_nested(
                self.coms_settle, self.pub_settle, self.coms_owner, self.pub_owner,
                self.oracle_hashes_settle, self.oracle_hashes_recover,
                self.limits, self.k, self.expiry, maturity_cltv=maturity_cltv,
            )

        self.spk = sc.p2wsh_spk(self.script)
        self.script_sha256 = hashlib.sha256(self.script).hexdigest()
        parsed = parse_script_opcodes(self.script)
        self.counted_ops: int = parsed["counted_ops"]
        self.codes: list[int] = [0] + parsed["codesep_offsets"]
        self.push_0xab_bytes: int = parsed["push_0xab_bytes"]

        # Verify strictly against standard P2WSH consensus/policy limits & upstream parser
        assert len(self.codes) == self.h + 1, f"Expected {self.h + 1} CODESEPARATOR slots, got {len(self.codes)}"
        assert self.counted_ops <= MAX_OPS, f"Counted ops {self.counted_ops} exceeds {MAX_OPS}"
        assert len(self.script) <= MAX_STANDARD_SCRIPT_BYTES, f"Script size {len(self.script)} exceeds {MAX_STANDARD_SCRIPT_BYTES}"

    def cross_check_upstream_separators(self) -> bool:
        """Cross-check our parsed CODESEPARATOR offsets against pinned qsb2.script.separators_after."""
        sc.ensure_pqsb_on_path()
        from qsb2.script import separators_after

        up = [0] + separators_after(self.script)
        return up == self.codes

    def digests(self, tx, input_index: int, amount: int) -> list[int]:
        """Compute all h+1 SIGHASH_ALL BIP143 digests from the actual compiled script & parsed CODESEPARATORs."""
        return [tx.bip143_digest(input_index, self.script[at:], amount) for at in self.codes]

    def verify_bip143_parity(self, tx, input_index: int, amount: int) -> dict[str, Any]:
        inps = [(inp.outpoint(), amount, inp.sequence) for inp in tx.inputs]
        outs = [(val, spk) for val, spk in tx.outputs]
        q_digs = self.digests(tx, input_index, amount)
        small_checked = 0
        for pos, at in enumerate(self.codes):
            code = self.script[at:]
            ref_bytes = sc.bip143_sighash_ref(tx.version, inps, outs, tx.locktime, input_index, code, sm.ALL)
            ref = int.from_bytes(ref_bytes, "big")
            if q_digs[pos] != ref:
                raise AssertionError(f"BIP143 mismatch at codesep {pos} (offset {at}): {q_digs[pos]:x} != {ref:x}")
            if len(code) < 253:
                stx = sm.Tx(
                    version=tx.version,
                    inputs=tuple(sm.Input(o, a, sq) for o, a, sq in inps),
                    outputs=tuple(outs),
                    locktime=tx.locktime,
                )
                assert ref_bytes == sm.sighash(stx, input_index, code, sm.ALL)
                small_checked += 1
        return {
            "codesep_offsets": list(self.codes),
            "digests_compared": len(self.codes),
            "small_codesep_cross_checked_with_split_model": small_checked,
            "push_0xab_bytes_safely_skipped": self.push_0xab_bytes,
            "all_exact_match": True,
        }

    def verify_branch_ownership(self, branch: str, pool: sc.PoolSecrets) -> bool:
        if branch == "settle":
            return pool.lock.coms == self.coms_settle and pool.lock.pub == self.pub_settle
        if branch in ("refund", "immediate_recovery"):
            return pool.lock.coms == self.coms_owner and pool.lock.pub == self.pub_owner
        raise ValueError(f"Unknown branch: {branch!r}")

    def build_witness(
        self,
        *,
        branch: str,
        pool: sc.PoolSecrets,
        tx,
        input_index: int,
        amount: int,
        sol: list[tuple[int, int]],
        oracle_slots: list[bytes] | None = None,
    ) -> tuple[list[bytes], int]:
        """Construct the exact P2WSH witness stack for `settle`, `refund`, or `immediate_recovery`."""
        sc.ensure_pqsb_on_path()
        from qsb2 import ecc, p2wsh_pins as pins, predicate as pr
        from qsb2.script import encode_num

        if not self.verify_branch_ownership(branch, pool):
            raise ValueError(f"Pool secrets do not match {branch} branch")
        branch_lock = pool.lock
        dig = self.digests(tx, input_index, amount)
        got = pins.picks(branch_lock.n, branch_lock.k, [j for j, _ in sol])
        if not got:
            raise ValueError("Pins unsatisfied by solution")
        idx, tags = got
        arr = pins.arrangements(branch_lock.n, branch_lock.h, branch_lock.k, [j for j, _ in sol], tags)
        if arr > branch_lock.cutoff:
            raise ValueError(f"Arrangements {arr} exceeds cutoff {branch_lock.cutoff}")

        groups = []
        for i, (j, e) in enumerate(sol):
            res = pr.items(dig[i + 1], dig[i], branch_lock.s[j], e)
            if res is None:
                raise ValueError("Degenerate zero-key item")
            t_sig, pub_a, pub_b = res
            if len(t_sig) != self.limits[i]:
                raise ValueError(f"Short sig length {len(t_sig)} != limit {self.limits[i]}")
            groups.append(
                ([branch_lock.tags[tags[i]]] if i < branch_lock.k else [])
                + [t_sig, pub_a, branch_lock.openings[j], pub_b, encode_num(idx[i])]
            )
        flat = [item for grp in reversed(groups) for item in grp]
        # Front-cosig executes BEFORE any OP_CODESEPARATOR -> signs dig[0]
        cosig = ecc.der(*ecc.sign(branch_lock.key, dig[0]))

        if self.mode == "direct_gated":
            if branch == "settle":
                if oracle_slots is None or len(oracle_slots) != 4:
                    raise ValueError("Settlement branch requires 4 ordered oracle witness slots")
                wit = flat + [cosig] + list(oracle_slots) + [b"\x01", self.script]
            elif branch == "refund":
                if oracle_slots is not None:
                    raise ValueError("Refund branch must not supply oracle slots")
                wit = flat + [cosig, b"", self.script]
            else:
                raise ValueError(f"Branch {branch!r} unsupported in direct_gated mode")
        elif self.mode == "immediate_recovery_shared":
            if branch == "settle":
                if oracle_slots is None or len(oracle_slots) != 4:
                    raise ValueError("Settlement branch requires 4 oracle slots")
                wit = flat + [cosig] + list(oracle_slots) + [b"\x01", b"\x01", self.script]
            elif branch == "immediate_recovery":
                if oracle_slots is None or len(oracle_slots) != 4:
                    raise ValueError("Immediate recovery branch requires 4 oracle slots")
                wit = flat + [cosig] + list(oracle_slots) + [b"", b"\x01", self.script]
            elif branch == "refund":
                if oracle_slots is not None:
                    raise ValueError("Refund branch must not supply oracle slots")
                wit = flat + [cosig, b"", self.script]
            else:
                raise ValueError(f"Unknown branch: {branch!r}")
        else:  # immediate_recovery_nested
            if branch == "settle":
                if oracle_slots is None or len(oracle_slots) != 4:
                    raise ValueError("Settlement branch requires 4 oracle slots")
                wit = flat + [cosig] + list(oracle_slots) + [b"\x01", self.script]
            elif branch == "immediate_recovery":
                if oracle_slots is None or len(oracle_slots) != 4:
                    raise ValueError("Immediate recovery branch requires 4 oracle slots")
                wit = flat + [cosig] + list(oracle_slots) + [b"\x01", b"", self.script]
            elif branch == "refund":
                if oracle_slots is not None:
                    raise ValueError("Refund branch must not supply oracle slots")
                wit = flat + [cosig, b"", b"", self.script]
            else:
                raise ValueError(f"Unknown branch: {branch!r}")

        assert len(wit) <= MAX_STANDARD_WITNESS_ITEMS, f"Witness items {len(wit)} > {MAX_STANDARD_WITNESS_ITEMS}"
        return wit, arr


# --------------------------------------------------------------------------- Exclusive Per-Trader Local Custody

@dataclass
class TraderPrivateKeyring:
    """Exclusive secret material held ONLY by Trader A or Trader B (ZERO central settlement service!).

    Trader A holds:
      - `own_owner_pool`: A's refund/immediate-recovery pool on Vault R_A
      - `opposing_settle_pool`: A's beneficiary settlement pool on Vault R_B
    Trader B holds the mirror pair. Neither trader ever sees the other's secrets!
    """

    trader: str  # "A" or "B"
    own_owner_pool: sc.PoolSecrets
    opposing_settle_pool: sc.PoolSecrets


class TraderLocalStore:
    """Independent per-trader durable SQLite one-disclosure fences (NO trusted settlement service!).

    Enforces strict one-disclosure per pool:
      - `own_pool_fence`: guards `own_owner_pool` on Trader's own vault R_X.
        In Phase 3, BOTH immediate recovery AND timelocked refund claim THIS SAME single local fence,
        guaranteeing at most ONE witness is ever disclosed from `own_owner_pool`!
      - `opposing_settle_fence`: guards `opposing_settle_pool` on opposing vault R_Y.
    """

    def __init__(
        self,
        *,
        root_dir: Path,
        trader: str,
        contract_label: str,
        funding_txid: str,
        own_vout: int,
        opposing_vout: int,
        own_vault: OracleTrancheVault,
        opposing_vault: OracleTrancheVault,
        chain_genesis: str,
    ) -> None:
        self.trader = trader
        self.root_dir = Path(root_dir) / f"trader_{trader}_{contract_label}"
        self.root_dir.mkdir(parents=True, exist_ok=True)
        self.funding_txid = funding_txid
        self.own_vout = own_vout
        self.opposing_vout = opposing_vout
        self.own_vault = own_vault
        self.opposing_vault = opposing_vault

        # Fence 1: Trader's own vault owner pool (shared by immediate recovery & timelocked refund in Phase 3!)
        self.own_binding = VaultBinding(
            key_id=custody_digest(f"SHZ/PQ-DLC-05/trader-{trader}/own-pool/".encode() + bytes.fromhex(own_vault.script_sha256)),
            funding_txid=funding_txid,
            funding_vout=own_vout,
            witness_script_sha256=own_vault.script_sha256,
            chain_genesis=chain_genesis,
            deployment=custody_digest(f"pq-dlc-05/{contract_label}/trader-{trader}/own".encode()),
        )
        self.own_fence = IndependentFence.create(self.root_dir / "own_pool_fence.sqlite")
        self.own_store = VaultStore.create(self.root_dir / "own_pool_vault.sqlite", self.own_fence, self.own_binding)

        # Fence 2: Trader's beneficiary settlement pool on opposing vault
        self.settle_binding = VaultBinding(
            key_id=custody_digest(f"SHZ/PQ-DLC-05/trader-{trader}/settle-opposing/".encode() + bytes.fromhex(opposing_vault.script_sha256)),
            funding_txid=funding_txid,
            funding_vout=opposing_vout,
            witness_script_sha256=opposing_vault.script_sha256,
            chain_genesis=chain_genesis,
            deployment=custody_digest(f"pq-dlc-05/{contract_label}/trader-{trader}/settle".encode()),
        )
        self.settle_fence = IndependentFence.create(self.root_dir / "opposing_settle_fence.sqlite")
        self.settle_store = VaultStore.create(self.root_dir / "opposing_settle_vault.sqlite", self.settle_fence, self.settle_binding)

    def statuses(self) -> dict[str, Any]:
        return {
            "own_owner_pool": self.own_fence.status(self.own_binding),
            "opposing_settle_pool": self.settle_fence.status(self.settle_binding),
        }


def generate_four_disjoint_pools(
    *,
    n_pool: int,
    c: int,
    cutoff: int,
    limits: tuple[int, ...],
    global_seen_coms: set[bytes],
) -> tuple[TraderPrivateKeyring, TraderPrivateKeyring]:
    """Independently generate 4 fresh disjoint pools and partition secrets strictly between Trader A & Trader B."""
    sc.ensure_pqsb_on_path()
    from qsb2 import p2wsh_pins as pins

    pools: list[sc.PoolSecrets] = []
    for role in ("A_owner_on_RA", "A_settle_on_RB", "B_owner_on_RB", "B_settle_on_RA"):
        while True:
            lk = pins.PinLock.generate(limits, n_pool, c, cutoff)
            cset = set(lk.coms)
            if len(cset) == n_pool and cset.isdisjoint(global_seen_coms):
                global_seen_coms |= cset
                pools.append(sc.PoolSecrets(role=role, lock=lk))
                break

    a_own, a_set, b_own, b_set = pools
    ring_a = TraderPrivateKeyring(trader="A", own_owner_pool=a_own, opposing_settle_pool=a_set)
    ring_b = TraderPrivateKeyring(trader="B", own_owner_pool=b_own, opposing_settle_pool=b_set)
    return ring_a, ring_b


def sign_tranche_spend(
    *,
    store: VaultStore,
    vault: OracleTrancheVault,
    branch: str,
    pool: sc.PoolSecrets,
    funding_txid: str,
    vout: int,
    amount_sats: int,
    dest_spk: bytes,
    fee_sats: int,
    locktime: int,
    verifier: Path,
    oracle_slots: list[bytes] | None = None,
    max_trials: int = 1_000_000,
    timeout_seconds: float = 120.0,
) -> tuple[bytes, dict[str, Any]]:
    """Sign a single-input SIGHASH_ALL tranche spend under the trader's local one-disclosure fence."""
    sc.ensure_pqsb_on_path()
    from qsb2.tx import Input, Tx

    out_sats = amount_sats - fee_sats
    if out_sats < 330:
        raise ValueError(f"Output {out_sats} below P2WSH dust floor")

    plan = json.dumps(
        {
            "schema": "shz-pq-dlc-05/tranche-spend/v1",
            "mode": vault.mode,
            "branch": branch,
            "input": {"txid": funding_txid, "vout": vout, "amount": amount_sats},
            "output": {"amount": out_sats, "spk": dest_spk.hex()},
            "fee": fee_sats,
            "locktime": locktime,
            "sighash": "SIGHASH_ALL",
        },
        sort_keys=True,
        separators=(",", ":"),
    ).encode()

    holder: dict[str, Any] = {"calls": 0}

    def _signer(_plan: bytes) -> bytes:
        holder["calls"] += 1
        tx = Tx(2, locktime)
        tx.inputs.append(Input(funding_txid, vout, sequence=0xFFFFFFFE))
        tx.outputs.append((out_sats, dest_spk))
        sol, s_meta = sc.search_single_branch(
            vault,
            branch,
            pool,
            tx,
            0,
            amount_sats,
            max_trials=max_trials,
            timeout_seconds=timeout_seconds,
        )
        if sol is None:
            raise RuntimeError(f"Single-input tranche search failed ({branch}): {s_meta}")
        parity = vault.verify_bip143_parity(tx, 0, amount_sats)
        wit, arr = vault.build_witness(
            branch=branch,
            pool=pool,
            tx=tx,
            input_index=0,
            amount=amount_sats,
            sol=sol,
            oracle_slots=oracle_slots,
        )
        tx.inputs[0].witness = wit
        raw = tx.serialize()
        holder["meta"] = {
            "mode": vault.mode,
            "branch": branch,
            "script_ops": vault.counted_ops,
            "script_bytes": len(vault.script),
            "arrangements": arr,
            "witness_items": len(wit),
            "raw_bytes": len(raw),
            "output_sats": out_sats,
            "fee_sats": fee_sats,
            "locktime": locktime,
            "search": s_meta,
            "bip143_parity": parity,
            "upstream_codesep_match": vault.cross_check_upstream_separators(),
            "artifact_sha256": custody_digest(raw),
            "signer_calls": holder["calls"],
        }
        return raw

    def _validator(_plan: bytes, art: bytes) -> bool:
        return sc.verify_consensus_input(verifier, art.hex(), vault.spk, amount_sats, 0)

    store.generate_once(plan, _signer, _validator)
    raw = store.release("broadcaster")
    return raw, holder["meta"]
