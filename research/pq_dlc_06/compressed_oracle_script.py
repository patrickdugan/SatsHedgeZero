#!/usr/bin/env python3
"""PQ-DLC-06: Compressed Single-SHA256 Oracle-Gated Dual-Pool Scripts & Immediate Recovery (Design 6A).

Preserves PQ-DLC-05's direct-gate and Design 3C implementations untouched in `research/pq_dlc_05/`
and introduces compressed 1-hash oracle verification (`OP_SHA256 <32B H> OP_EQUALVERIFY` = 2 ops, 35 B)
powered by the 3-of-4 threshold secret-release oracle (`threshold_oracle.py`):

  - Compressed Direct Gated (`+2` ops, `+35` B over ungated front-cosig; saves 14 ops & 114 B vs PQ-DLC-05 Phase 1)
  - Compressed Direct Gated + Maturity CLTV (`+4` ops, `+41` B over ungated)
  - Compressed Immediate Collateral Recovery Design 6A (`+7` ops, `+73` B over ungated; saves 22 ops & 225 B
    vs PQ-DLC-05 Design 3C, and beats shared-gate Design 6C by 5 ops when the gate is compressed to 2 ops!)
  - Compressed Immediate Recovery Design 6A + Maturity CLTV (`+11` ops, `+85` B over ungated)

Preserves ordinary SIGHASH_ALL, standard P2WSH limits (<= 201 ops, <= 3,600 B, <= 100 witness items),
independent per-trader local one-disclosure fences, and strict pre-funding adversarial-pool validation.
"""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
import sys
from typing import Any

HERE = Path(__file__).resolve().parent
RESEARCH = HERE.parent
for folder in (
    HERE,
    RESEARCH / "pq_dlc_05",
    RESEARCH / "pq_dlc_04",
    RESEARCH / "pq_dlc_03",
    RESEARCH / "pq_dlc_01",
    RESEARCH / "pqsb_01",
    RESEARCH / "pqsb_02",
):
    if str(folder) not in sys.path:
        sys.path.insert(0, str(folder))

from custody import digest as custody_digest
import oracle_tranche_script as ots
from pq_dlc_02_study import (
    MAX_OPS,
    MAX_STANDARD_SCRIPT_BYTES,
    MAX_STANDARD_WITNESS_ITEMS,
    OP_0,
    OP_CHECKLOCKTIMEVERIFY,
    OP_CHECKSIGVERIFY,
    OP_DROP,
    OP_ELSE,
    OP_ENDIF,
    OP_EQUALVERIFY,
    OP_FROMALTSTACK,
    OP_IF,
    OP_TOALTSTACK,
    push_bytes,
    push_num,
)
import split_collateral as sc
import split_model as sm

OP_DUP = 0x76
OP_SWAP = 0x7C
OP_SHA256 = 0xA8


def compressed_oracle_gate(hash32: bytes) -> bytes:
    """Single-hash threshold oracle gate: `OP_SHA256 <32B H> OP_EQUALVERIFY` (2 counted ops, 35 bytes)."""
    if type(hash32) is not bytes or len(hash32) != 32:
        raise ValueError("32-byte SHA-256 commitment required")
    return bytes([OP_SHA256]) + push_bytes(hash32) + bytes([OP_EQUALVERIFY])


def _validate_compressed_pools(
    coms_settle: list[bytes],
    pub_settle: bytes,
    coms_owner: list[bytes],
    pub_owner: bytes,
) -> None:
    if len(coms_owner) > len(coms_settle):
        raise ValueError("expects len(coms_settle) >= len(coms_owner)")
    if len(set(coms_settle)) != len(coms_settle) or len(set(coms_owner)) != len(coms_owner):
        raise ValueError("duplicate commitment inside a pool")
    if any(type(c) is not bytes or len(c) != 20 for c in coms_settle + coms_owner):
        raise ValueError("every commitment must be 20 bytes (HASH160)")
    if not set(coms_settle).isdisjoint(coms_owner):
        raise ValueError("settlement and owner commitment pools must be strictly disjoint")
    for pub in (pub_settle, pub_owner):
        if type(pub) is not bytes or len(pub) != 33 or pub[0] not in (0x02, 0x03):
            raise ValueError("valid 33-byte compressed ECDSA pubkey required")
    if pub_settle == pub_owner:
        raise ValueError("settlement and owner cosig pubkeys must be distinct")


def shared_script_compressed_direct(
    coms_settle: list[bytes],
    pub_settle: bytes,
    coms_owner: list[bytes],
    pub_owner: bytes,
    hash_settle: bytes,
    limits: tuple[int, ...],
    k: int,
    expiry: int,
    maturity_cltv: int | None = None,
) -> bytes:
    """Compressed 2-branch dual-pool front-cosig script (+2 ops, +35 B over ungated; +4 ops w/ maturity CLTV).

    Witness stacks (bottom -> top):
      - Beneficiary settle (`OP_IF`):  `[...groups..., cosig_settle, S_settle, b"\\x01", script]`
      - Owner refund (`OP_ELSE`):      `[...groups..., cosig_owner, b"", script]`
    """
    _validate_compressed_pools(coms_settle, pub_settle, coms_owner, pub_owner)
    if maturity_cltv is not None and not (0 < maturity_cltv < expiry):
        raise ValueError("maturity_cltv must satisfy 0 < maturity_cltv < expiry")

    n_s, n_r = len(coms_settle), len(coms_owner)
    s = bytearray()
    s += bytes([OP_IF])
    if maturity_cltv is not None:
        s += push_num(maturity_cltv) + bytes([OP_CHECKLOCKTIMEVERIFY, OP_DROP])
    s += compressed_oracle_gate(hash_settle)
    s += push_bytes(pub_settle) + bytes([OP_CHECKSIGVERIFY])
    for j in range(n_s, 0, -1):
        s += push_bytes(coms_settle[j - 1])
    s += bytes([OP_ELSE])
    s += push_num(expiry) + bytes([OP_CHECKLOCKTIMEVERIFY, OP_DROP])
    s += push_bytes(pub_owner) + bytes([OP_CHECKSIGVERIFY])
    s += bytes([OP_0]) * (n_s - n_r)
    for j in range(n_r, 0, -1):
        s += push_bytes(coms_owner[j - 1])
    s += bytes([OP_ENDIF])
    s += ots._shared_front_cosig_tail(n_s, limits, k)
    return bytes(s)


def shared_script_compressed_imm_rec_6a(
    coms_settle: list[bytes],
    pub_settle: bytes,
    coms_owner: list[bytes],
    pub_owner: bytes,
    hash_settle: bytes,
    hash_recover: bytes,
    limits: tuple[int, ...],
    k: int,
    expiry: int,
    maturity_cltv: int | None = None,
) -> bytes:
    """Compressed Immediate Collateral Recovery — Design 6A (Nested 2-op Gates + Shared Owner Pool).

    Marginal overhead over ungated front-cosig: ONLY +7 counted ops, +73 bytes!
    (Saves 22 counted ops & 225 bytes vs PQ-DLC-05 Design 3C, and saves 5 ops vs Design 6C shared-gate!)

    Authorization paths on Vault R_X (owner X, beneficiary Y):
      1. Beneficiary Y wins:       `[...groups..., cosig_Y, S_Y, b"\\x01", script]`          (outer OP_IF)
      2. Owner X immediate rec.:   `[...groups..., cosig_X, S_X, b"\\x01", b"", script]`     (outer OP_ELSE -> inner OP_IF; ZERO CLTV wait!)
      3. Owner X timelocked ref.:  `[...groups..., cosig_X, b"", b"", script]`              (outer OP_ELSE -> inner OP_ELSE; CLTV expiry)
    """
    _validate_compressed_pools(coms_settle, pub_settle, coms_owner, pub_owner)
    if type(hash_settle) is not bytes or len(hash_settle) != 32 or type(hash_recover) is not bytes or len(hash_recover) != 32:
        raise ValueError("Two 32-byte SHA-256 commitments required")
    if hash_settle == hash_recover:
        raise ValueError("Opposing outcome commitments must be distinct")
    if maturity_cltv is not None and not (0 < maturity_cltv < expiry):
        raise ValueError("maturity_cltv must satisfy 0 < maturity_cltv < expiry")

    n_s, n_r = len(coms_settle), len(coms_owner)
    s = bytearray()
    s += bytes([OP_IF])
    if maturity_cltv is not None:
        s += push_num(maturity_cltv) + bytes([OP_CHECKLOCKTIMEVERIFY, OP_DROP])
    s += compressed_oracle_gate(hash_settle)
    s += push_bytes(pub_settle) + bytes([OP_CHECKSIGVERIFY])
    for j in range(n_s, 0, -1):
        s += push_bytes(coms_settle[j - 1])
    s += bytes([OP_ELSE])
    s += bytes([OP_IF])
    if maturity_cltv is not None:
        s += push_num(maturity_cltv) + bytes([OP_CHECKLOCKTIMEVERIFY, OP_DROP])
    s += compressed_oracle_gate(hash_recover)
    s += bytes([OP_ELSE])
    s += push_num(expiry) + bytes([OP_CHECKLOCKTIMEVERIFY, OP_DROP])
    s += bytes([OP_ENDIF])
    s += push_bytes(pub_owner) + bytes([OP_CHECKSIGVERIFY])
    s += bytes([OP_0]) * (n_s - n_r)
    for j in range(n_r, 0, -1):
        s += push_bytes(coms_owner[j - 1])
    s += bytes([OP_ENDIF])
    s += ots._shared_front_cosig_tail(n_s, limits, k)
    return bytes(s)


def shared_script_compressed_imm_rec_6c(
    coms_settle: list[bytes],
    pub_settle: bytes,
    coms_owner: list[bytes],
    pub_owner: bytes,
    hash_settle: bytes,
    hash_recover: bytes,
    limits: tuple[int, ...],
    k: int,
    expiry: int,
) -> bytes:
    """Comparison variant Design 6C (Shared 2-op Gate): +12 ops, +78 B over ungated (dominated by Design 6A by 5 ops!)."""
    _validate_compressed_pools(coms_settle, pub_settle, coms_owner, pub_owner)
    if hash_settle == hash_recover:
        raise ValueError("Opposing outcome commitments must be distinct")
    n_s, n_r = len(coms_settle), len(coms_owner)
    s = bytearray()
    s += bytes([OP_IF, OP_DUP, OP_TOALTSTACK, OP_IF])
    s += push_bytes(hash_settle)
    s += bytes([OP_ELSE])
    s += push_bytes(hash_recover)
    s += bytes([OP_ENDIF, OP_SWAP, OP_SHA256, OP_EQUALVERIFY, OP_FROMALTSTACK, OP_ELSE])
    s += push_num(expiry) + bytes([OP_CHECKLOCKTIMEVERIFY, OP_DROP, OP_0, OP_ENDIF])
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
    s += ots._shared_front_cosig_tail(n_s, limits, k)
    return bytes(s)


def verify_prefunding_compressed_contract(
    *,
    vault_a: "CompressedTrancheVault",
    vault_b: "CompressedTrancheVault",
    ring_a: ots.TraderPrivateKeyring,
    ring_b: ots.TraderPrivateKeyring,
    hash_a: bytes,
    hash_b: bytes,
) -> dict[str, Any]:
    """Strict adversarial pre-funding verification gate defending against malicious counterparty pool generation."""
    if hash_a == hash_b or len(hash_a) != 32 or len(hash_b) != 32:
        raise ValueError("Distinct 32-byte opposing oracle hashes required")
    all_sets = [
        set(vault_a.coms_settle),
        set(vault_a.coms_owner),
        set(vault_b.coms_settle),
        set(vault_b.coms_owner),
    ]
    union_coms = set().union(*all_sets)
    if len(union_coms) != sum(len(x) for x in all_sets):
        raise ValueError("All 4 commitment pools across both risk tranches must be pairwise disjoint")
    pubs = {vault_a.pub_settle, vault_a.pub_owner, vault_b.pub_settle, vault_b.pub_owner}
    if len(pubs) != 4:
        raise ValueError("All 4 ECDSA cosig public keys must be distinct")
    # Ownership & isolation checks (neither trader holds the other's secrets)
    assert vault_a.verify_branch_ownership("refund", ring_a.own_owner_pool)
    assert vault_b.verify_branch_ownership("settle", ring_a.opposing_settle_pool)
    assert vault_b.verify_branch_ownership("refund", ring_b.own_owner_pool)
    assert vault_a.verify_branch_ownership("settle", ring_b.opposing_settle_pool)
    assert not vault_a.verify_branch_ownership("settle", ring_a.opposing_settle_pool)
    assert not vault_b.verify_branch_ownership("settle", ring_b.opposing_settle_pool)
    assert vault_a.counted_ops <= MAX_OPS and len(vault_a.script) <= MAX_STANDARD_SCRIPT_BYTES
    assert vault_b.counted_ops <= MAX_OPS and len(vault_b.script) <= MAX_STANDARD_SCRIPT_BYTES
    return {
        "four_pools_pairwise_disjoint": True,
        "total_distinct_commitments": len(union_coms),
        "four_distinct_cosig_pubkeys": True,
        "standardness_verified": True,
        "exclusive_ownership_verified": True,
    }


class CompressedTrancheVault:
    """Beneficiary-controlled single-SHA256 oracle-gated P2WSH vault (direct or Design 6A immediate recovery)."""

    def __init__(
        self,
        *,
        owner: str,
        beneficiary: str,
        coms_settle: list[bytes],
        pub_settle: bytes,
        coms_owner: list[bytes],
        pub_owner: bytes,
        hash_settle: bytes,
        limits: tuple[int, ...],
        k: int,
        expiry: int,
        mode: str = "compressed_imm_rec_6a",
        hash_recover: bytes | None = None,
        maturity_cltv: int | None = None,
    ) -> None:
        if mode not in ("compressed_direct", "compressed_imm_rec_6a"):
            raise ValueError(f"Unsupported mode: {mode!r}")
        self.owner = owner
        self.beneficiary = beneficiary
        self.coms_settle = list(coms_settle)
        self.pub_settle = pub_settle
        self.coms_owner = list(coms_owner)
        self.pub_owner = pub_owner
        self.hash_settle = hash_settle
        self.hash_recover = hash_recover
        self.limits = tuple(limits)
        self.h = len(self.limits)
        self.k = int(k)
        self.expiry = int(expiry)
        self.maturity_cltv = maturity_cltv
        self.mode = mode

        if mode == "compressed_direct":
            self.script = shared_script_compressed_direct(
                self.coms_settle, self.pub_settle, self.coms_owner, self.pub_owner,
                self.hash_settle, self.limits, self.k, self.expiry, maturity_cltv=maturity_cltv,
            )
        else:
            assert self.hash_recover is not None
            self.script = shared_script_compressed_imm_rec_6a(
                self.coms_settle, self.pub_settle, self.coms_owner, self.pub_owner,
                self.hash_settle, self.hash_recover, self.limits, self.k, self.expiry, maturity_cltv=maturity_cltv,
            )

        self.spk = sc.p2wsh_spk(self.script)
        self.script_sha256 = hashlib.sha256(self.script).hexdigest()
        parsed = ots.parse_script_opcodes(self.script)
        self.counted_ops: int = parsed["counted_ops"]
        self.codes: list[int] = [0] + parsed["codesep_offsets"]
        self.push_0xab_bytes: int = parsed["push_0xab_bytes"]

        assert len(self.codes) == self.h + 1
        assert self.counted_ops <= MAX_OPS
        assert len(self.script) <= MAX_STANDARD_SCRIPT_BYTES

    def cross_check_upstream_separators(self) -> bool:
        sc.ensure_pqsb_on_path()
        from qsb2.script import separators_after
        return ([0] + separators_after(self.script)) == self.codes

    def digests(self, tx, input_index: int, amount: int) -> list[int]:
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
                raise AssertionError(f"BIP143 mismatch at codesep {pos}")
            if len(code) < 253:
                stx = sm.Tx(tx.version, tuple(sm.Input(o, a, sq) for o, a, sq in inps), tuple(outs), tx.locktime)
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
        raise ValueError(branch)

    def build_witness(
        self,
        *,
        branch: str,
        pool: sc.PoolSecrets,
        tx,
        input_index: int,
        amount: int,
        sol: list[tuple[int, int]],
        oracle_secret: bytes | None = None,
    ) -> tuple[list[bytes], int]:
        sc.ensure_pqsb_on_path()
        from qsb2 import ecc, p2wsh_pins as pins, predicate as pr
        from qsb2.script import encode_num

        if not self.verify_branch_ownership(branch, pool):
            raise ValueError(f"Pool does not match {branch} branch")
        lk = pool.lock
        dig = self.digests(tx, input_index, amount)
        got = pins.picks(lk.n, lk.k, [j for j, _ in sol])
        if not got:
            raise ValueError("Pins unsatisfied")
        idx, tags = got
        arr = pins.arrangements(lk.n, lk.h, lk.k, [j for j, _ in sol], tags)
        if arr > lk.cutoff:
            raise ValueError(f"Arrangements {arr} > cutoff {lk.cutoff}")

        groups = []
        for i, (j, e) in enumerate(sol):
            res = pr.items(dig[i + 1], dig[i], lk.s[j], e)
            if res is None:
                raise ValueError("Zero-key degenerate item")
            t_sig, pub_a, pub_b = res
            if len(t_sig) != self.limits[i]:
                raise ValueError(f"Short sig length {len(t_sig)} != {self.limits[i]}")
            groups.append(
                ([lk.tags[tags[i]]] if i < lk.k else [])
                + [t_sig, pub_a, lk.openings[j], pub_b, encode_num(idx[i])]
            )
        flat = [item for grp in reversed(groups) for item in grp]
        cosig = ecc.der(*ecc.sign(lk.key, dig[0]))

        if self.mode == "compressed_direct":
            if branch == "settle":
                if oracle_secret is None or len(oracle_secret) != 32:
                    raise ValueError("32-byte reconstructed oracle secret required")
                wit = flat + [cosig, oracle_secret, b"\x01", self.script]
            elif branch == "refund":
                if oracle_secret is not None:
                    raise ValueError("Refund branch must not supply oracle secret")
                wit = flat + [cosig, b"", self.script]
            else:
                raise ValueError(f"Unsupported branch {branch!r}")
        else:  # compressed_imm_rec_6a
            if branch == "settle":
                if oracle_secret is None or len(oracle_secret) != 32:
                    raise ValueError("32-byte reconstructed oracle secret required")
                wit = flat + [cosig, oracle_secret, b"\x01", self.script]
            elif branch == "immediate_recovery":
                if oracle_secret is None or len(oracle_secret) != 32:
                    raise ValueError("32-byte reconstructed oracle secret required")
                wit = flat + [cosig, oracle_secret, b"\x01", b"", self.script]
            elif branch == "refund":
                if oracle_secret is not None:
                    raise ValueError("Refund branch must not supply oracle secret")
                wit = flat + [cosig, b"", b"", self.script]
            else:
                raise ValueError(f"Unknown branch {branch!r}")

        assert len(wit) <= MAX_STANDARD_WITNESS_ITEMS
        return wit, arr


def sign_compressed_tranche_spend(
    *,
    store,
    vault: CompressedTrancheVault,
    branch: str,
    pool: sc.PoolSecrets,
    funding_txid: str,
    vout: int,
    amount_sats: int,
    dest_spk: bytes,
    fee_sats: int,
    locktime: int,
    verifier: Path,
    oracle_secret: bytes | None = None,
    max_trials: int = 1_000_000,
    timeout_seconds: float = 120.0,
) -> tuple[bytes, dict[str, Any]]:
    sc.ensure_pqsb_on_path()
    from qsb2.tx import Input, Tx

    out_sats = amount_sats - fee_sats
    if out_sats < 330:
        raise ValueError("Output below P2WSH dust floor")

    plan = json.dumps(
        {
            "schema": "shz-pq-dlc-06/compressed-tranche-spend/v1",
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
            vault, branch, pool, tx, 0, amount_sats, max_trials=max_trials, timeout_seconds=timeout_seconds
        )
        if sol is None:
            raise RuntimeError(f"Search failed for {branch}: {s_meta}")
        parity = vault.verify_bip143_parity(tx, 0, amount_sats)
        wit, arr = vault.build_witness(
            branch=branch, pool=pool, tx=tx, input_index=0, amount=amount_sats, sol=sol, oracle_secret=oracle_secret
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
