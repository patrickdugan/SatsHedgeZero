#!/usr/bin/env python3
"""PQ-DLC-03: Split-collateral dual-pool vaults, atomic two-input SIGHASH_ALL CETs, and fences.

Reuses PQ-DLC-02's shared-verifier dual-pool P2WSH scripts (`shared_script_altstack` and
`shared_script_front_cosig`), pinned EspressoSystems/PQSB (`944bc932`), and PQSB-01's durable
SQLite `IndependentFence` + `VaultStore`.

Scope & trust boundary:
  - Uses reduced-work smoke parameters (e.g. 74/8/6 with D=(59,)*8) for CPU/regtest testing,
    NOT production security levels.
  - Settlement signer & oracle retain PQ-DLC-01 trust assumptions (not a trustless DLC settlement
    design; ordinary ECDSA cosignatures are not quantum-resistant substitutes for PQSB authority).
  - Never enables SIGHASH_ALL|ANYONECANPAY (0x81) in custody; strict SIGHASH_ALL exact-CET only.
  - Private regtest with ephemeral synthetic secrets only; production custody remains disabled.
"""
from __future__ import annotations

from dataclasses import dataclass
import hashlib
import json
import os
from pathlib import Path
import secrets
import subprocess
import sys
import time
from typing import Any

HERE = Path(__file__).resolve().parent
RESEARCH = HERE.parent
for folder in (HERE, RESEARCH / "pq_dlc_01", RESEARCH / "pqsb_01", RESEARCH / "pqsb_02"):
    if str(folder) not in sys.path:
        sys.path.insert(0, str(folder))

from custody import CustodyError, IndependentFence, VaultBinding, VaultStore, digest as custody_digest
from nonce_reference import append_nonce, set_nonce
from pq_dlc_02_study import (
    MAX_OPS,
    MAX_STANDARD_SCRIPT_BYTES,
    shared_script_altstack,
    shared_script_front_cosig,
)
import split_model as sm

UPSTREAM_PQSB_COMMIT = "944bc932151ea61bfd4774b6855a36a2b96b62bb"
DEFAULT_PQSB_APP = Path(os.path.expanduser("~/pq-gpu-03/work/pqsb-app"))
DEFAULT_VERIFIER = Path(os.path.expanduser("~/.cache/pqsb02-verifier/release/qsb_verify"))


def ensure_pqsb_on_path(pqsb_app: Path | None = None) -> Path:
    app = (pqsb_app or DEFAULT_PQSB_APP).resolve()
    if str(app) not in sys.path:
        sys.path.insert(0, str(app))
    return app


def verify_consensus_input(
    verifier_bin: Path,
    spend_hex: str,
    prev_spk: bytes,
    prev_value_sats: int,
    input_index: int,
) -> bool:
    """Invoke libbitcoinconsensus (`qsb_verify`) on a specific input index."""
    res = subprocess.run(
        [str(verifier_bin)],
        input=f"{prev_spk.hex()} {prev_value_sats} {spend_hex} {input_index}\n",
        capture_output=True,
        text=True,
        check=True,
        timeout=30,
    )
    out = res.stdout.strip()
    if out not in ("0", "1"):
        raise RuntimeError(f"Unexpected qsb_verify output: {out!r}")
    return out == "1"


def count_nonpush_ops(script: bytes) -> int:
    """Count Bitcoin Script non-push opcodes (> OP_16 = 0x60)."""
    ops = 0
    i = 0
    n = len(script)
    while i < n:
        op = script[i]
        i += 1
        if 1 <= op <= 75:
            i += op
        elif op == 0x4C:
            ln = script[i]
            i += 1 + ln
        elif op == 0x4D:
            ln = int.from_bytes(script[i : i + 2], "little")
            i += 2 + ln
        elif op == 0x4E:
            ln = int.from_bytes(script[i : i + 4], "little")
            i += 4 + ln
        elif op > 0x60:
            ops += 1
    return ops


def p2wsh_spk(witness_script: bytes) -> bytes:
    return b"\x00\x20" + hashlib.sha256(witness_script).digest()


# --------------------------------------------------------------------------- Isolated secret roles

@dataclass
class PoolSecrets:
    """Private opening/signing secrets for a single PQSB PinLock pool."""
    role: str
    lock: Any  # qsb2.p2wsh_pins.PinLock

    @property
    def pool_id(self) -> str:
        return hashlib.sha256(b"".join(self.lock.coms) + self.lock.pub).hexdigest()


@dataclass
class ContributorSecrets:
    """Refund-only secret material held exclusively by Contributor A or Contributor B."""
    owner: str  # "A" or "B"
    refund_pool: PoolSecrets


@dataclass
class SettlementSignerSecrets:
    """Settlement-only secret material held by the settlement mechanism (zero refund keys)."""
    settle_pool_a: PoolSecrets
    settle_pool_b: PoolSecrets


@dataclass(frozen=True)
class ContractTerms:
    """Authenticated, fixed terms verified by both contributors prior to funding."""
    contract_id: str
    collateral_a_sats: int
    collateral_b_sats: int
    cet_fee_sats: int
    refund_fee_sats: int
    expiry_height: int
    recipient_spk_a: bytes
    recipient_spk_b: bytes
    payout_outcome_a: tuple[int, int]  # (to_A, to_B)
    payout_outcome_b: tuple[int, int]  # (to_A, to_B)
    vault_a_script_sha256: str
    vault_b_script_sha256: str

    def digest_hex(self) -> str:
        body = {
            "contract_id": self.contract_id,
            "collateral_a_sats": self.collateral_a_sats,
            "collateral_b_sats": self.collateral_b_sats,
            "cet_fee_sats": self.cet_fee_sats,
            "refund_fee_sats": self.refund_fee_sats,
            "expiry_height": self.expiry_height,
            "recipient_spk_a": self.recipient_spk_a.hex(),
            "recipient_spk_b": self.recipient_spk_b.hex(),
            "payout_outcome_a": list(self.payout_outcome_a),
            "payout_outcome_b": list(self.payout_outcome_b),
            "vault_a_script_sha256": self.vault_a_script_sha256,
            "vault_b_script_sha256": self.vault_b_script_sha256,
        }
        return hashlib.sha256(json.dumps(body, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


# --------------------------------------------------------------------------- Multi-input Dual-Pool Vault

class SplitDualPoolVault:
    """Shared-verifier dual-pool P2WSH vault with explicit multi-input BIP143 indexing.

    Supports both PQ-DLC-02 shared-verifier architectures:
      - `altstack`: OP_TOALTSTACK / OP_FROMALTSTACK cosig after shared loop (cosig at bottom of witness)
      - `front_cosig`: OP_CHECKSIGVERIFY inside OP_IF/OP_ELSE before shared loop (cosig directly below selector)
    """

    def __init__(
        self,
        *,
        owner: str,
        coms_settle: list[bytes],
        pub_settle: bytes,
        coms_refund: list[bytes],
        pub_refund: bytes,
        limits: tuple[int, ...],
        k: int,
        expiry: int,
        architecture: str = "altstack",
    ) -> None:
        from qsb2.script import separators_after

        if architecture not in ("altstack", "front_cosig"):
            raise ValueError(f"Unsupported architecture: {architecture}")
        if not set(coms_settle).isdisjoint(coms_refund):
            raise ValueError("Settlement and refund commitment pools must be disjoint")
        self.owner = owner
        self.coms_settle = list(coms_settle)
        self.pub_settle = pub_settle
        self.coms_refund = list(coms_refund)
        self.pub_refund = pub_refund
        self.limits = tuple(limits)
        self.h = len(self.limits)
        self.k = int(k)
        self.expiry = int(expiry)
        self.architecture = architecture

        builder = shared_script_altstack if architecture == "altstack" else shared_script_front_cosig
        self.script = builder(
            self.coms_settle, self.pub_settle,
            self.coms_refund, self.pub_refund,
            self.limits, self.k, self.expiry,
        )
        self.spk = p2wsh_spk(self.script)
        self.script_sha256 = hashlib.sha256(self.script).hexdigest()
        self.counted_ops = count_nonpush_ops(self.script)
        self.codes = [0] + separators_after(self.script)
        assert len(self.codes) == self.h + 1, f"Expected {self.h + 1} CODESEPARATOR slots, got {len(self.codes)}"
        assert self.counted_ops <= MAX_OPS, f"Script exceeds 201 ops: {self.counted_ops}"
        assert len(self.script) <= MAX_STANDARD_SCRIPT_BYTES, f"Script exceeds 3600 B: {len(self.script)}"

    def digests(self, tx, input_index: int, amount: int) -> list[int]:
        """Compute all h+1 SIGHASH_ALL BIP143 digests for `input_index` at each OP_CODESEPARATOR."""
        return [tx.bip143_digest(input_index, self.script[at:], amount) for at in self.codes]

    def verify_branch_ownership(self, mode: str, pool: PoolSecrets) -> bool:
        """Contributor pre-funding verification: own pool matches exact public commitments & pubkey in script."""
        if mode == "settle":
            return pool.lock.coms == self.coms_settle and pool.lock.pub == self.pub_settle
        if mode == "refund":
            return pool.lock.coms == self.coms_refund and pool.lock.pub == self.pub_refund
        raise ValueError(f"Unknown mode: {mode}")

    def build_witness(
        self,
        mode: str,
        pool: PoolSecrets,
        tx,
        input_index: int,
        amount: int,
        sol: list[tuple[int, int]],
    ) -> tuple[list[bytes], int]:
        """Construct the exact P2WSH witness stack for `mode` ('settle' or 'refund') on `input_index`."""
        from qsb2 import ecc, p2wsh_pins as pins, predicate as pr
        from qsb2.script import encode_num

        if not self.verify_branch_ownership(mode, pool):
            raise ValueError(f"Pool secrets do not match {mode} branch of vault {self.owner}")
        selector = b"\x01" if mode == "settle" else b""
        branch_lock = pool.lock
        dig = self.digests(tx, input_index, amount)
        got = pins.picks(branch_lock.n, branch_lock.k, [j for j, _ in sol])
        if not got:
            raise ValueError("Branch pins cannot be satisfied by solution")
        idx, tags = got
        arr = pins.arrangements(branch_lock.n, branch_lock.h, branch_lock.k, [j for j, _ in sol], tags)
        if arr > branch_lock.cutoff:
            raise ValueError(f"Arrangements {arr} exceeds cutoff {branch_lock.cutoff}")

        groups = []
        for i, (j, e) in enumerate(sol):
            res = pr.items(dig[i + 1], dig[i], branch_lock.s[j], e)
            if res is None:
                raise ValueError("Zero-key degenerate item encountered")
            t_sig, pub_a, pub_b = res
            if len(t_sig) != self.limits[i]:
                raise ValueError(f"Short sig length {len(t_sig)} != limit {self.limits[i]}")
            groups.append(
                ([branch_lock.tags[tags[i]]] if i < branch_lock.k else [])
                + [t_sig, pub_a, branch_lock.openings[j], pub_b, encode_num(idx[i])]
            )
        flat = [item for grp in reversed(groups) for item in grp]

        if self.architecture == "altstack":
            # OP_FROMALTSTACK OP_CHECKSIG executes AFTER all h OP_CODESEPARATORs -> signs dig[-1]
            cosig = ecc.der(*ecc.sign(branch_lock.key, dig[-1]))
            # Stack bottom-to-top: [cosig, ...groups..., selector, witnessScript]
            return [cosig] + flat + [selector, self.script], arr
        else:
            # front_cosig: OP_CHECKSIGVERIFY executes inside OP_IF/OP_ELSE BEFORE any OP_CODESEPARATOR -> signs dig[0]
            cosig = ecc.der(*ecc.sign(branch_lock.key, dig[0]))
            # Stack bottom-to-top: [...groups..., cosig, selector, witnessScript]
            return flat + [cosig, selector, self.script], arr


# --------------------------------------------------------------------------- Contract Factory & Pre-Funding Gate

def create_split_contract(
    *,
    contract_id: str,
    n_pool: int = 74,
    h: int = 8,
    c: int = 6,
    cutoff: int = 2,
    limits: tuple[int, ...] = (59,) * 8,
    architecture: str = "altstack",
    collateral_a_sats: int = 50_000,
    collateral_b_sats: int = 50_000,
    cet_fee_sats: int = 2_500,
    refund_fee_sats: int = 2_000,
    expiry_height: int = 120,
    recipient_spk_a: bytes,
    recipient_spk_b: bytes,
    payout_outcome_a: tuple[int, int] = (90_000, 7_500),
    payout_outcome_b: tuple[int, int] = (7_500, 90_000),
    global_seen_coms: set[bytes] | None = None,
) -> tuple[ContractTerms, SplitDualPoolVault, SplitDualPoolVault, SettlementSignerSecrets, ContributorSecrets, ContributorSecrets]:
    """Generate four completely fresh, pairwise-disjoint commitment pools and two dual-pool vaults."""
    from qsb2 import p2wsh_pins as pins

    pools = []
    seen = set(global_seen_coms) if global_seen_coms is not None else set()
    for role in ("settle_A", "refund_A", "settle_B", "refund_B"):
        while True:
            lk = pins.PinLock.generate(limits, n_pool, c, cutoff)
            cset = set(lk.coms)
            if len(cset) == n_pool and cset.isdisjoint(seen):
                seen |= cset
                pools.append(PoolSecrets(role=role, lock=lk))
                break

    if global_seen_coms is not None:
        global_seen_coms |= seen

    ps_a, pr_a, ps_b, pr_b = pools
    vault_a = SplitDualPoolVault(
        owner="A",
        coms_settle=ps_a.lock.coms, pub_settle=ps_a.lock.pub,
        coms_refund=pr_a.lock.coms, pub_refund=pr_a.lock.pub,
        limits=limits, k=c, expiry=expiry_height, architecture=architecture,
    )
    vault_b = SplitDualPoolVault(
        owner="B",
        coms_settle=ps_b.lock.coms, pub_settle=ps_b.lock.pub,
        coms_refund=pr_b.lock.coms, pub_refund=pr_b.lock.pub,
        limits=limits, k=c, expiry=expiry_height, architecture=architecture,
    )
    terms = ContractTerms(
        contract_id=contract_id,
        collateral_a_sats=collateral_a_sats,
        collateral_b_sats=collateral_b_sats,
        cet_fee_sats=cet_fee_sats,
        refund_fee_sats=refund_fee_sats,
        expiry_height=expiry_height,
        recipient_spk_a=recipient_spk_a,
        recipient_spk_b=recipient_spk_b,
        payout_outcome_a=payout_outcome_a,
        payout_outcome_b=payout_outcome_b,
        vault_a_script_sha256=vault_a.script_sha256,
        vault_b_script_sha256=vault_b.script_sha256,
    )
    signer_sec = SettlementSignerSecrets(settle_pool_a=ps_a, settle_pool_b=ps_b)
    contrib_a = ContributorSecrets(owner="A", refund_pool=pr_a)
    contrib_b = ContributorSecrets(owner="B", refund_pool=pr_b)
    return terms, vault_a, vault_b, signer_sec, contrib_a, contrib_b


def verify_prefunding_terms(
    terms: ContractTerms,
    vault_a: SplitDualPoolVault,
    vault_b: SplitDualPoolVault,
    contrib_a: ContributorSecrets,
    contrib_b: ContributorSecrets,
    funding_outputs: list[tuple[int, bytes]],
) -> dict[str, Any]:
    """Pre-funding gate: both contributors verify terms, funding outputs, recipient locks, and own refund recovery."""
    # 1. Recipient locks & conservation checks
    if terms.recipient_spk_a == terms.recipient_spk_b:
        raise ValueError("Recipient scriptPubKeys must be distinct")
    total_in = terms.collateral_a_sats + terms.collateral_b_sats
    for name, (pa, pb) in (("A", terms.payout_outcome_a), ("B", terms.payout_outcome_b)):
        if pa < 1_000 or pb < 1_000:
            raise ValueError(f"Dust payout in outcome {name}")
        if pa + pb + terms.cet_fee_sats != total_in:
            raise ValueError(f"Conservation violated in outcome {name}")
    if terms.collateral_a_sats - terms.refund_fee_sats < 1_000 or terms.collateral_b_sats - terms.refund_fee_sats < 1_000:
        raise ValueError("Refund output below dust threshold")
    if terms.expiry_height <= 0:
        raise ValueError("Expiry height must be positive")

    # 2. Disjointness across all 4 public commitment pools
    sets = [set(vault_a.coms_settle), set(vault_a.coms_refund), set(vault_b.coms_settle), set(vault_b.coms_refund)]
    all_coms = set().union(*sets)
    if len(all_coms) != sum(len(x) for x in sets):
        raise ValueError("Four commitment pools are not pairwise disjoint")

    # 3. Script hash commitment & funding outputs verification
    if vault_a.script_sha256 != terms.vault_a_script_sha256 or vault_b.script_sha256 != terms.vault_b_script_sha256:
        raise ValueError("Vault script hashes disagree with fixed terms")
    if len(funding_outputs) < 2:
        raise ValueError("Funding tx must contain at least 2 collateral outputs")
    if funding_outputs[0] != (terms.collateral_a_sats, vault_a.spk):
        raise ValueError("Funding output 0 does not match Contributor A collateral and Vault A P2WSH")
    if funding_outputs[1] != (terms.collateral_b_sats, vault_b.spk):
        raise ValueError("Funding output 1 does not match Contributor B collateral and Vault B P2WSH")

    # 4. Independent contributor refund branch & key recovery verification (strict secret isolation!)
    if not vault_a.verify_branch_ownership("refund", contrib_a.refund_pool):
        raise ValueError("Contributor A cannot verify own refund branch")
    if not vault_b.verify_branch_ownership("refund", contrib_b.refund_pool):
        raise ValueError("Contributor B cannot verify own refund branch")
    if vault_b.verify_branch_ownership("refund", contrib_a.refund_pool):
        raise ValueError("Secret isolation violated: Contributor A holds Vault B refund pool")
    if vault_a.verify_branch_ownership("refund", contrib_b.refund_pool):
        raise ValueError("Secret isolation violated: Contributor B holds Vault A refund pool")

    return {
        "terms_digest": terms.digest_hex(),
        "total_distinct_commitments": len(all_coms),
        "four_pools_pairwise_disjoint": True,
        "contributor_a_verified_refund_recovery": True,
        "contributor_b_verified_refund_recovery": True,
        "cross_contributor_refund_secrets_isolated": True,
        "funding_outputs_verified": True,
    }


def compact_size(n: int) -> bytes:
    """Full Bitcoin CompactSize varint encoding for BIP143 scriptCode / outputs."""
    if n < 0:
        raise ValueError("CompactSize must be non-negative")
    if n < 0xFD:
        return bytes([n])
    if n <= 0xFFFF:
        return b"\xfd" + n.to_bytes(2, "little")
    if n <= 0xFFFFFFFF:
        return b"\xfe" + n.to_bytes(4, "little")
    return b"\xff" + n.to_bytes(8, "little")


def bip143_sighash_ref(
    version: int,
    inputs: list[tuple[bytes, int, int]],  # (outpoint_36B, amount_sats, sequence)
    outputs: list[tuple[int, bytes]],       # (value_sats, spk_bytes)
    locktime: int,
    index: int,
    script_code: bytes,
    flag: int,
) -> bytes:
    """Independent full-CompactSize BIP143 sighash reference for ALL (0x01) and ACP_ALL (0x81)."""
    if flag not in (sm.ALL, sm.ACP_ALL):
        raise ValueError(f"Unsupported sighash flag: {flag:#x}")
    outp, amt, seq = inputs[index]
    zero = bytes(32)
    hash_prevouts = sm.dsha(b"".join(x[0] for x in inputs)) if flag == sm.ALL else zero
    hash_sequence = sm.dsha(b"".join(x[2].to_bytes(4, "little") for x in inputs)) if flag == sm.ALL else zero
    hash_outputs = sm.dsha(b"".join(v.to_bytes(8, "little") + compact_size(len(s)) + s for v, s in outputs))
    preimage = (
        version.to_bytes(4, "little")
        + hash_prevouts
        + hash_sequence
        + outp
        + compact_size(len(script_code))
        + script_code
        + amt.to_bytes(8, "little")
        + seq.to_bytes(4, "little")
        + hash_outputs
        + locktime.to_bytes(4, "little")
        + flag.to_bytes(4, "little")
    )
    return sm.dsha(preimage)


def verify_bip143_digest_parity(
    tx,
    vault_a: SplitDualPoolVault,
    vault_b: SplitDualPoolVault,
    amount_a: int,
    amount_b: int,
) -> dict[str, Any]:
    """Compare qsb2 BIP143 digests against independent full-CompactSize BIP143 reference at EVERY OP_CODESEPARATOR."""
    inps = [(inp.outpoint(), amt, inp.sequence) for inp, amt in zip(tx.inputs, (amount_a, amount_b))]
    outs = [(val, spk) for val, spk in tx.outputs]
    checked = 0
    small_cross_checked = 0
    for idx, (vault, amt) in enumerate(((vault_a, amount_a), (vault_b, amount_b))):
        q_digs = vault.digests(tx, idx, amt)
        for pos, at in enumerate(vault.codes):
            code = vault.script[at:]
            ref_bytes = bip143_sighash_ref(tx.version, inps, outs, tx.locktime, idx, code, sm.ALL)
            ref = int.from_bytes(ref_bytes, "big")
            if q_digs[pos] != ref:
                raise AssertionError(f"BIP143 mismatch at input={idx} codesep={pos}: {q_digs[pos]:x} != {ref:x}")
            # Whenever scriptCode < 253 bytes (tail CODESEPARATORs), ALSO cross-check directly with split_model.sighash!
            if len(code) < 253:
                stx = sm.Tx(
                    version=tx.version,
                    inputs=tuple(sm.Input(o, a, sq) for o, a, sq in inps),
                    outputs=tuple(outs),
                    locktime=tx.locktime,
                )
                assert ref_bytes == sm.sighash(stx, idx, code, sm.ALL)
                small_cross_checked += 1
            checked += 1
    return {
        "inputs_checked": 2,
        "codeseparator_digests_compared": checked,
        "small_codesep_cross_checked_with_split_model": small_cross_checked,
        "all_exact_match": True,
    }


# --------------------------------------------------------------------------- Fast Two-Input & Single-Input Search

def _prepare_nonce_digest_cache(tx, vault: SplitDualPoolVault, input_index: int, amount: int):
    """Precompute SHA-256 midstates over BIP143 prefix before hashOutputs (last 40 bytes)."""
    prefixes, suffixes = [], []
    for at in vault.codes:
        pre = tx.bip143_preimage(input_index, vault.script[at:], amount)
        prefixes.append(hashlib.sha256(pre[:-40]))
        suffixes.append(pre[-8:])
    return prefixes, suffixes


def _eval_cached_pair(outputs_prefix, nonce: bytes, prefixes, suffixes, i0: int, i1: int) -> tuple[int, int, bytes]:
    h = outputs_prefix.copy()
    h.update(nonce)
    out_hash = hashlib.sha256(h.digest()).digest()
    p0 = prefixes[i0].copy()
    p0.update(out_hash + suffixes[i0])
    z0 = int.from_bytes(hashlib.sha256(p0.digest()).digest(), "big")
    p1 = prefixes[i1].copy()
    p1.update(out_hash + suffixes[i1])
    z1 = int.from_bytes(hashlib.sha256(p1.digest()).digest(), "big")
    return z0, z1, out_hash


def _try_full_input_solution(
    vault: SplitDualPoolVault,
    branch_lock,
    tx,
    input_index: int,
    amount: int,
):
    from qsb2 import predicate as pr

    dig: dict[int, int] = {}

    def get_d(idx: int) -> int:
        if idx not in dig:
            dig[idx] = tx.bip143_digest(input_index, vault.script[vault.codes[idx] :], amount)
        return dig[idx]

    cand: list[Any] = [None] * vault.h
    for i in sorted(range(vault.h), key=lambda idx: vault.limits[idx]):
        cand[i] = branch_lock.matches(get_d(i + 1), get_d(i), vault.limits[i])
        if not cand[i]:
            return None
    hit = branch_lock.assign(cand)
    if hit is None:
        return None
    full_dig = vault.digests(tx, input_index, amount)
    for i, (j, e) in enumerate(hit):
        res = pr.items(full_dig[i + 1], full_dig[i], branch_lock.s[j], e)
        if res is None or len(res[0]) != vault.limits[i]:
            return None
    return hit


def search_single_branch(
    vault: SplitDualPoolVault,
    mode: str,
    pool: PoolSecrets,
    tx,
    input_index: int,
    amount: int,
    max_trials: int = 2_000_000,
    timeout_seconds: float = 120.0,
) -> tuple[list[tuple[int, int]] | None, dict[str, Any]]:
    """Search a 256-bit OP_RETURN nonce for one single-input branch (e.g., independent CLTV refund)."""
    from qsb2 import predicate as pr

    branch_lock = pool.lock
    nonce_index = append_nonce(tx)
    set_nonce(tx, nonce_index, bytes(32))

    outputs_prefix = hashlib.sha256(tx.outputs_bytes()[:-32])
    prefixes, suffixes = _prepare_nonce_digest_cache(tx, vault, input_index, amount)
    first = min(range(vault.h), key=lambda i: vault.limits[i])
    n_pref, prefix_set = pr.near_keys(branch_lock._table()[1], pr.bounds(vault.limits[first])[1])
    shift = 256 - 8 * n_pref

    t0 = time.perf_counter()
    trials = 0
    near_hits = 0
    solution = None

    for trials in range(1, max_trials + 1):
        nonce = secrets.token_bytes(32)
        z0, z1, _ = _eval_cached_pair(outputs_prefix, nonce, prefixes, suffixes, first, first + 1)
        if ((z0 - z1) % pr.N) >> shift in prefix_set:
            near_hits += 1
            set_nonce(tx, nonce_index, nonce)
            hit = _try_full_input_solution(vault, branch_lock, tx, input_index, amount)
            if hit is not None:
                solution = hit
                break
        if trials % 2048 == 0 and (time.perf_counter() - t0) >= timeout_seconds:
            break

    elapsed = time.perf_counter() - t0
    return solution, {
        "mode": mode,
        "owner": vault.owner,
        "trials": trials,
        "first_pos_near_hits": near_hits,
        "search_seconds": round(elapsed, 6),
        "trials_per_second": round(trials / elapsed, 2) if elapsed > 0 else 0.0,
        "found": solution is not None,
    }


def search_atomic_cet(
    vault_a: SplitDualPoolVault,
    vault_b: SplitDualPoolVault,
    signer_secrets: SettlementSignerSecrets,
    tx,
    amount_a: int,
    amount_b: int,
    max_trials: int = 5_000_000,
    timeout_seconds: float = 180.0,
) -> tuple[tuple[list[tuple[int, int]], list[tuple[int, int]]] | None, dict[str, Any]]:
    """Jointly search a 256-bit OP_RETURN nonce satisfying BOTH inputs under SIGHASH_ALL.

    Uses two-stage short-circuiting: checks Input 0 near-key filter -> Input 0 full assignment ->
    ONLY on Input 0 full hit evaluates Input 1 near-key filter -> Input 1 full assignment.
    """
    from qsb2 import predicate as pr

    lk_a = signer_secrets.settle_pool_a.lock
    lk_b = signer_secrets.settle_pool_b.lock

    nonce_index = append_nonce(tx)
    set_nonce(tx, nonce_index, bytes(32))

    outputs_prefix = hashlib.sha256(tx.outputs_bytes()[:-32])
    pref_a, suff_a = _prepare_nonce_digest_cache(tx, vault_a, 0, amount_a)
    pref_b, suff_b = _prepare_nonce_digest_cache(tx, vault_b, 1, amount_b)

    first_a = min(range(vault_a.h), key=lambda i: vault_a.limits[i])
    n_pref_a, pset_a = pr.near_keys(lk_a._table()[1], pr.bounds(vault_a.limits[first_a])[1])
    shift_a = 256 - 8 * n_pref_a

    first_b = min(range(vault_b.h), key=lambda i: vault_b.limits[i])
    n_pref_b, pset_b = pr.near_keys(lk_b._table()[1], pr.bounds(vault_b.limits[first_b])[1])
    shift_b = 256 - 8 * n_pref_b

    t0 = time.perf_counter()
    trials = 0
    near_a = 0
    full_a_hits = 0
    near_b = 0
    sol_pair = None

    for trials in range(1, max_trials + 1):
        nonce = secrets.token_bytes(32)
        za0, za1, out_hash = _eval_cached_pair(outputs_prefix, nonce, pref_a, suff_a, first_a, first_a + 1)
        if ((za0 - za1) % pr.N) >> shift_a in pset_a:
            near_a += 1
            # Fast Input 1 first-pos check BEFORE full Input 0 assign (even cheaper!)
            pb0 = pref_b[first_b].copy()
            pb0.update(out_hash + suff_b[first_b])
            zb0 = int.from_bytes(hashlib.sha256(pb0.digest()).digest(), "big")
            pb1 = pref_b[first_b + 1].copy()
            pb1.update(out_hash + suff_b[first_b + 1])
            zb1 = int.from_bytes(hashlib.sha256(pb1.digest()).digest(), "big")
            if ((zb0 - zb1) % pr.N) >> shift_b in pset_b:
                near_b += 1
                set_nonce(tx, nonce_index, nonce)
                hit_a = _try_full_input_solution(vault_a, lk_a, tx, 0, amount_a)
                if hit_a is not None:
                    full_a_hits += 1
                    hit_b = _try_full_input_solution(vault_b, lk_b, tx, 1, amount_b)
                    if hit_b is not None:
                        sol_pair = (hit_a, hit_b)
                        break
        if trials % 2048 == 0 and (time.perf_counter() - t0) >= timeout_seconds:
            break

    elapsed = time.perf_counter() - t0
    return sol_pair, {
        "mode": "atomic_two_input_sighash_all",
        "trials": trials,
        "input0_near_hits": near_a,
        "joint_first_pos_near_hits": near_b,
        "input0_full_hits_checked_against_input1": full_a_hits,
        "search_seconds": round(elapsed, 6),
        "trials_per_second": round(trials / elapsed, 2) if elapsed > 0 else 0.0,
        "found": sol_pair is not None,
    }


# --------------------------------------------------------------------------- Contract-Level & Independent Owner Fences

class SplitCollateralCustody:
    """Coordinates one contract-level settlement fence + two independent owner refund fences.

    Invariants enforced via durable SQLite PQSB-01 `IndependentFence` + `VaultStore`:
      1. Settlement fence binds BOTH settlement pools under one atomic contract key_id;
         no partial 1-input witness is ever cached, released, or exported.
      2. A settlement claim or crash/burn permanently blocks any alternative outcome or re-signing
         on the settlement fence, while leaving BOTH owner refund fences completely untouched.
      3. Owner A's refund fence and Owner B's refund fence are completely separate databases with
         separate bindings; either owner can refund independently even if the settlement signer is
         offline or crashed.
      4. Replay returns the exact byte-identical cached transaction with 0 additional signer calls.
    """

    def __init__(
        self,
        root_dir: Path,
        terms: ContractTerms,
        funding_txid: str,
        chain_genesis: str,
        vault_a: SplitDualPoolVault,
        vault_b: SplitDualPoolVault,
    ) -> None:
        self.root_dir = Path(root_dir)
        self.root_dir.mkdir(parents=True, exist_ok=True)
        self.terms = terms
        self.funding_txid = funding_txid
        self.chain_genesis = chain_genesis
        self.vault_a = vault_a
        self.vault_b = vault_b

        dep_settle = custody_digest(f"pq-dlc-03/settle/{terms.contract_id}".encode())
        dep_ref_a = custody_digest(f"pq-dlc-03/refund-a/{terms.contract_id}".encode())
        dep_ref_b = custody_digest(f"pq-dlc-03/refund-b/{terms.contract_id}".encode())

        # Contract-level settlement binding coordinating both settlement pools atomically
        settle_key_id = custody_digest(
            b"SHZ/PQ-DLC-03/settle-contract/"
            + bytes.fromhex(vault_a.script_sha256)
            + bytes.fromhex(vault_b.script_sha256)
        )
        settle_script_digest = custody_digest(vault_a.script + vault_b.script)
        self.settle_binding = VaultBinding(
            key_id=settle_key_id,
            funding_txid=funding_txid,
            funding_vout=0,  # contract-level binding commits to both vout 0 & vout 1 via combined script digest + plan
            witness_script_sha256=settle_script_digest,
            chain_genesis=chain_genesis,
            deployment=dep_settle,
        )
        self.settle_fence = IndependentFence.create(self.root_dir / "settlement_fence.sqlite")
        self.settle_store = VaultStore.create(self.root_dir / "settlement_vault.sqlite", self.settle_fence, self.settle_binding)

        # Owner A independent refund fence (vout 0, Vault A refund pool only)
        self.refund_a_binding = VaultBinding(
            key_id=custody_digest(b"SHZ/PQ-DLC-03/refund-a/" + bytes.fromhex(vault_a.script_sha256)),
            funding_txid=funding_txid,
            funding_vout=0,
            witness_script_sha256=vault_a.script_sha256,
            chain_genesis=chain_genesis,
            deployment=dep_ref_a,
        )
        self.refund_a_fence = IndependentFence.create(self.root_dir / "owner_a_refund_fence.sqlite")
        self.refund_a_store = VaultStore.create(self.root_dir / "owner_a_refund_vault.sqlite", self.refund_a_fence, self.refund_a_binding)

        # Owner B independent refund fence (vout 1, Vault B refund pool only)
        self.refund_b_binding = VaultBinding(
            key_id=custody_digest(b"SHZ/PQ-DLC-03/refund-b/" + bytes.fromhex(vault_b.script_sha256)),
            funding_txid=funding_txid,
            funding_vout=1,
            witness_script_sha256=vault_b.script_sha256,
            chain_genesis=chain_genesis,
            deployment=dep_ref_b,
        )
        self.refund_b_fence = IndependentFence.create(self.root_dir / "owner_b_refund_fence.sqlite")
        self.refund_b_store = VaultStore.create(self.root_dir / "owner_b_refund_vault.sqlite", self.refund_b_fence, self.refund_b_binding)

    def settlement_plan(self, outcome: str) -> bytes:
        if outcome not in ("A", "B"):
            raise ValueError(f"Invalid settlement outcome: {outcome}")
        pa, pb = self.terms.payout_outcome_a if outcome == "A" else self.terms.payout_outcome_b
        obj = {
            "kind": "atomic_two_input_cet",
            "contract_digest": self.terms.digest_hex(),
            "outcome": outcome,
            "inputs": [
                {"txid": self.funding_txid, "vout": 0, "amount": self.terms.collateral_a_sats},
                {"txid": self.funding_txid, "vout": 1, "amount": self.terms.collateral_b_sats},
            ],
            "outputs": [
                {"amount": pa, "spk": self.terms.recipient_spk_a.hex()},
                {"amount": pb, "spk": self.terms.recipient_spk_b.hex()},
            ],
            "fee": self.terms.cet_fee_sats,
            "sighash": "SIGHASH_ALL",
        }
        return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode()

    def refund_plan(self, owner: str, dest_spk: bytes) -> bytes:
        if owner not in ("A", "B"):
            raise ValueError(f"Invalid owner: {owner}")
        vout = 0 if owner == "A" else 1
        amt = self.terms.collateral_a_sats if owner == "A" else self.terms.collateral_b_sats
        obj = {
            "kind": "independent_owner_refund",
            "owner": owner,
            "contract_digest": self.terms.digest_hex(),
            "input": {"txid": self.funding_txid, "vout": vout, "amount": amt},
            "output": {"amount": amt - self.terms.refund_fee_sats, "spk": dest_spk.hex()},
            "fee": self.terms.refund_fee_sats,
            "locktime": self.terms.expiry_height,
            "sighash": "SIGHASH_ALL",
        }
        return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode()

    def fence_statuses(self) -> dict[str, Any]:
        return {
            "settlement": self.settle_fence.status(self.settle_binding),
            "refund_A": self.refund_a_fence.status(self.refund_a_binding),
            "refund_B": self.refund_b_fence.status(self.refund_b_binding),
        }
