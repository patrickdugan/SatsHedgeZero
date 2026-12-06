#!/usr/bin/env python3
"""PQ-DLC-04: Single-input net-transfer settlement adapter over PQ-DLC-01/02/03.

Reuses:
  - PQ-DLC-04 `net_transfer.py` exact integer payout decomposition (`Terms`, `decompose`).
  - PQ-DLC-01 `policy.py` 3-of-4 `SLH-DSA-SHA2-128s` oracle verification (`verify_slh`).
  - PQ-DLC-02/03 `SplitDualPoolVault` shared-verifier dual-pool P2WSH scripts (`altstack` / `front_cosig`)
    with ordinary `SIGHASH_ALL` (NO `0x81` ACP, NO new sighash flags).
  - PQSB-01 durable SQLite `IndependentFence` + `VaultStore` for one contract-wide monotone
    settlement decision fence across BOTH settlement pools plus two independent owner refund fences.

Explicit trust boundary & scope:
  - Trusted settlement signing service with 3-of-4 SLH-DSA oracle approvals (NOT a trustless DLC;
    a malicious holder of full settlement secrets can bypass off-chain policy).
  - Reduced-work smoke short-signature limits (`D=(59,)*8` / `D=(59,)*9`) validate exact consensus,
    policy, size, fee, dust, and fence mechanics within CPU/regtest budget — NOT production security.
  - Private isolated regtest with fresh synthetic secrets only; production custody remains disabled.
"""
from __future__ import annotations

from dataclasses import dataclass
import hashlib
import json
import os
from pathlib import Path
import struct
import sys
from typing import Any, Callable

HERE = Path(__file__).resolve().parent
RESEARCH = HERE.parent
for folder in (HERE, RESEARCH / "pq_dlc_03", RESEARCH / "pq_dlc_01", RESEARCH / "pqsb_01", RESEARCH / "pqsb_02"):
    if str(folder) not in sys.path:
        sys.path.insert(0, str(folder))

from custody import CustodyError, IndependentFence, VaultBinding, VaultStore, digest as custody_digest
import net_transfer as nt
import policy as dlc01_policy
import split_collateral as sc
import split_model as sm

DOMAIN = b"SHZ/PQ-DLC-04/v1\0"
NEUTRAL_TAG = b"SHZ/PQ-DLC-04/NEUTRAL\0"
P2WSH_DUST_FLOOR_SATS = 330


def _require(ok: bool, msg: str) -> None:
    if not ok:
        raise ValueError(msg)


def _valid_p2wsh_spk(spk: bytes) -> bool:
    return type(spk) is bytes and len(spk) == 34 and spk[:2] == b"\x00\x20"


# --------------------------------------------------------------------------- Contract Terms & Decomposition

@dataclass(frozen=True)
class NetTransferContractTerms:
    """Authenticated, fixed terms binding both vaults, oracle quorum, fees, and payout table."""

    contract_label: str
    funding_txid: str
    vout_a: int
    vout_b: int
    vault_a_script_sha256: str
    vault_b_script_sha256: str
    genesis: str
    event: str
    collateral_a: int
    collateral_b: int
    fee_a: int
    fee_b: int
    maturity: int
    expiry: int
    script_a: bytes
    script_b: bytes
    outcomes: tuple[tuple[str, tuple[int, int]], ...]
    oracle_keys: tuple[bytes, bytes, bytes, bytes]
    dust_floor: int = P2WSH_DUST_FLOOR_SATS

    def __post_init__(self) -> None:
        _require(bool(self.contract_label) and type(self.contract_label) is str, "contract_label required")
        _require(
            all(
                dlc01_policy.hex32(x)
                for x in (
                    self.funding_txid,
                    self.vault_a_script_sha256,
                    self.vault_b_script_sha256,
                    self.genesis,
                    self.event,
                )
            ),
            "bad 32-byte hex identity",
        )
        _require(self.vault_a_script_sha256 != self.vault_b_script_sha256, "vault script hashes must be distinct")
        _require(
            type(self.vout_a) is int
            and type(self.vout_b) is int
            and 0 <= self.vout_a < 2**32
            and 0 <= self.vout_b < 2**32
            and self.vout_a != self.vout_b,
            "distinct valid funding vouts required",
        )
        _require(
            all(type(x) is int for x in (self.collateral_a, self.collateral_b, self.fee_a, self.fee_b, self.dust_floor)),
            "integer amounts and dust floor required",
        )
        _require(
            0 < self.fee_a < self.collateral_a <= dlc01_policy.MAX_MONEY
            and 0 < self.fee_b < self.collateral_b <= dlc01_policy.MAX_MONEY
            and self.collateral_a + self.collateral_b <= dlc01_policy.MAX_MONEY,
            "invalid collateral or fee allocations",
        )
        _require(
            type(self.maturity) is int
            and type(self.expiry) is int
            and 0 < self.maturity < self.expiry < 500_000_000,
            "invalid maturity/expiry height window",
        )
        _require(
            _valid_p2wsh_spk(self.script_a)
            and _valid_p2wsh_spk(self.script_b)
            and self.script_a != self.script_b,
            "distinct 34-byte P2WSH recipient scripts required",
        )
        vault_a_spk = bytes.fromhex("0020" + self.vault_a_script_sha256)
        vault_b_spk = bytes.fromhex("0020" + self.vault_b_script_sha256)
        _require(
            self.script_a not in (vault_a_spk, vault_b_spk)
            and self.script_b not in (vault_a_spk, vault_b_spk),
            "recipient scripts must not reuse funding vault scripts",
        )
        _require(
            type(self.oracle_keys) is tuple
            and len(self.oracle_keys) == 4
            and all(dlc01_policy.pq_key(k) for k in self.oracle_keys)
            and len(set(self.oracle_keys)) == 4,
            "four distinct SLH-DSA-SHA2-128s DER SPKI oracle keys required",
        )
        _require(type(self.outcomes) is tuple and len(self.outcomes) >= 1, "at least one outcome required")
        seen_names: set[str] = set()
        nt_terms = nt.Terms(self.collateral_a, self.collateral_b, self.fee_a, self.fee_b)
        for item in self.outcomes:
            _require(type(item) is tuple and len(item) == 2, "outcome entry must be (name, (p_a, p_b))")
            name, payout = item
            _require(type(name) is str and len(name) >= 1 and name not in seen_names, "distinct outcome names required")
            seen_names.add(name)
            # Validate exact integer decomposition AND per-resulting-output dust floor (zero omitted)
            nt.decompose(nt_terms, payout, dust_floor=self.dust_floor)

    @property
    def economic_terms(self) -> nt.Terms:
        return nt.Terms(self.collateral_a, self.collateral_b, self.fee_a, self.fee_b)

    @property
    def outcome_map(self) -> dict[str, tuple[int, int]]:
        return {name: payout for name, payout in self.outcomes}

    @property
    def contract_id(self) -> str:
        rec = {
            "schema": "pq-dlc-04",
            "network": "regtest",
            "quorum": 3,
            "sighash": "SIGHASH_ALL",
            "contract_label": self.contract_label,
            "funding_txid": self.funding_txid,
            "vout_a": self.vout_a,
            "vout_b": self.vout_b,
            "vault_a_script_sha256": self.vault_a_script_sha256,
            "vault_b_script_sha256": self.vault_b_script_sha256,
            "genesis": self.genesis,
            "event": self.event,
            "collateral_a": self.collateral_a,
            "collateral_b": self.collateral_b,
            "fee_a": self.fee_a,
            "fee_b": self.fee_b,
            "maturity": self.maturity,
            "expiry": self.expiry,
            "script_a": self.script_a.hex(),
            "script_b": self.script_b.hex(),
            "outcomes": [[name, list(payout)] for name, payout in self.outcomes],
            "oracle_keys": [k.hex() for k in self.oracle_keys],
            "dust_floor": self.dust_floor,
        }
        return dlc01_policy.digest(DOMAIN + json.dumps(rec, sort_keys=True, separators=(",", ":")).encode())

    def decomposition(self, outcome: str) -> dict[str, Any]:
        omap = self.outcome_map
        _require(outcome in omap, f"unknown outcome: {outcome!r}")
        return nt.decompose(self.economic_terms, omap[outcome], dust_floor=self.dust_floor)

    def cet_outputs(self, outcome: str) -> list[tuple[int, bytes]]:
        """Non-zero payout outputs of the single-input losing-vault CET (omitting zero-valued outputs)."""
        dec = self.decomposition(outcome)
        loser = dec["settlement_vault"]
        if loser is None:
            return []
        amt_a, amt_b = dec["vault_A_outputs"] if loser == "A" else dec["vault_B_outputs"]
        outs: list[tuple[int, bytes]] = []
        if amt_a > 0:
            outs.append((amt_a, self.script_a))
        if amt_b > 0:
            outs.append((amt_b, self.script_b))
        return outs

    def plan(self, outcome: str) -> bytes:
        """Canonical unsigned single-input CET template (or canonical neutral decision record when d == 0).

        For nonzero net transfer (d != 0): v2, 1 input (losing vault), sequence=0xfffffffe,
        non-zero recipient outputs only (zero-valued output omitted), nLockTime=maturity.
        The PQSB signer later appends ONLY its 32-byte zero-value OP_RETURN nonce output.
        """
        dec = self.decomposition(outcome)
        loser = dec["settlement_vault"]
        if loser is None:
            body = {
                "contract_id": self.contract_id,
                "outcome": outcome,
                "settlement_vault": None,
                "delta_to_A": 0,
                "payout": list(dec["payout"]),
                "no_cet_required": True,
            }
            return NEUTRAL_TAG + json.dumps(body, sort_keys=True, separators=(",", ":")).encode()

        vout = self.vout_a if loser == "A" else self.vout_b
        outs = self.cet_outputs(outcome)
        _require(len(outs) in (1, 2), "losing-vault CET must have 1 or 2 non-zero recipient outputs")
        out_bytes = b"".join(
            struct.pack("<Q", amt) + sc.compact_size(len(spk)) + spk
            for amt, spk in outs
        )
        return (
            struct.pack("<I", 2)
            + b"\x01"
            + bytes.fromhex(self.funding_txid)[::-1]
            + struct.pack("<I", vout)
            + b"\x00"
            + struct.pack("<I", 0xFFFFFFFE)
            + sc.compact_size(len(outs))
            + out_bytes
            + struct.pack("<I", self.maturity)
        )

    def message(self, outcome: str) -> bytes:
        """Domain-separated oracle attestation message bound to full contract_id, outcome, and template hash."""
        p = self.plan(outcome)
        return (
            DOMAIN
            + b"decision\0"
            + bytes.fromhex(self.contract_id)
            + outcome.encode("utf-8")
            + bytes.fromhex(dlc01_policy.digest(p))
        )

    def decision_plan_bytes(self, outcome: str) -> bytes:
        """Canonical contract-wide fence claim payload binding full outcome AND designated losing vault."""
        dec = self.decomposition(outcome)
        p = self.plan(outcome)
        obj = {
            "schema": "shz-pq-dlc-04/contract-decision/v1",
            "contract_id": self.contract_id,
            "outcome": outcome,
            "settlement_vault": dec["settlement_vault"],
            "delta_to_A": dec["delta_to_A"],
            "payout": list(dec["payout"]),
            "fees": list(dec["fees"]),
            "template_sha256": dlc01_policy.digest(p),
            "sighash": "SIGHASH_ALL",
        }
        return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode()


# --------------------------------------------------------------------------- Observation & 3-of-4 SLH-DSA Policy

@dataclass(frozen=True)
class DualVaultObservation:
    """Trusted local Bitcoin Core regtest observation of both split-collateral vaults."""

    height: int
    genesis: str
    txid: str
    vout_a: int
    amount_a: int
    script_a_vault: bytes
    vout_b: int
    amount_b: int
    script_b_vault: bytes
    confirmations: int
    network: str = "regtest"


def verify_oracle_instruction(
    terms: NetTransferContractTerms,
    outcome: str,
    approvals: tuple[tuple[int, bytes], ...],
    observation: DualVaultObservation,
) -> tuple[bytes, dict[str, Any]]:
    """Validate funding observation, height window, and 3-of-4 SLH-DSA-SHA2-128s oracle approvals.

    Called BEFORE claiming the contract-wide fence so invalid requests never burn custody.
    """
    _require(outcome in terms.outcome_map, f"unknown outcome: {outcome!r}")
    obs = observation
    exp_spk_a = bytes.fromhex("0020" + terms.vault_a_script_sha256)
    exp_spk_b = bytes.fromhex("0020" + terms.vault_b_script_sha256)
    _require(
        obs.network == "regtest"
        and obs.genesis == terms.genesis
        and obs.txid == terms.funding_txid
        and obs.vout_a == terms.vout_a
        and obs.amount_a == terms.collateral_a
        and obs.script_a_vault == exp_spk_a
        and obs.vout_b == terms.vout_b
        and obs.amount_b == terms.collateral_b
        and obs.script_b_vault == exp_spk_b,
        "funding observation mismatch",
    )
    _require(
        type(obs.confirmations) is int and obs.confirmations >= 1 and type(obs.height) is int and obs.height >= 0,
        "unconfirmed or invalid observation",
    )
    _require(terms.maturity <= obs.height < terms.expiry, "outside settlement window")
    _require(type(approvals) is tuple and len(approvals) == 3, "three immutable oracle approvals required")

    msg = terms.message(outcome)
    seen: set[int] = set()
    for index, sig in approvals:
        _require(type(index) is int and 0 <= index < 4 and index not in seen, "invalid or duplicate oracle index")
        _require(dlc01_policy.verify_slh(terms.oracle_keys[index], msg, sig), "invalid SLH-DSA oracle signature")
        seen.add(index)

    dec = terms.decomposition(outcome)
    plan = terms.plan(outcome)
    return plan, {
        "contract_id": terms.contract_id,
        "outcome": outcome,
        "settlement_vault": dec["settlement_vault"],
        "delta_to_A": dec["delta_to_A"],
        "payout": dec["payout"],
        "statement_sha256": dlc01_policy.digest(msg),
        "template_sha256": dlc01_policy.digest(plan),
        "quorum_indices": sorted(seen),
    }


# --------------------------------------------------------------------------- Frozen Template & BIP143 Verification

def verify_frozen_single_input_template(plan_bytes: bytes, signed_tx_bytes: bytes) -> dict[str, Any]:
    """Verify a signed single-input CET matches the exact frozen plan + sole 32-byte zero-value OP_RETURN nonce."""
    sc.ensure_pqsb_on_path()
    from qsb2.tx import parse_tx

    ptx = parse_tx(plan_bytes)
    stx = parse_tx(signed_tx_bytes)
    _require(stx.version == ptx.version == 2, "version mismatch")
    _require(stx.locktime == ptx.locktime, "locktime mismatch")
    _require(len(ptx.inputs) == 1 and len(stx.inputs) == 1, "single input required")
    _require(
        stx.inputs[0].txid == ptx.inputs[0].txid
        and stx.inputs[0].vout == ptx.inputs[0].vout
        and stx.inputs[0].sequence == ptx.inputs[0].sequence == 0xFFFFFFFE,
        "input binding mismatch",
    )
    _require(len(stx.outputs) == len(ptx.outputs) + 1, "expected exactly one appended OP_RETURN nonce output")
    _require(list(stx.outputs[:-1]) == list(ptx.outputs), "frozen payout outputs mutated")
    nonce_val, nonce_spk = stx.outputs[-1]
    _require(nonce_val == 0 and len(nonce_spk) == 34 and nonce_spk[:2] == b"\x6a\x20", "invalid OP_RETURN nonce output")
    return {
        "input_vout": stx.inputs[0].vout,
        "payout_output_count": len(ptx.outputs),
        "payout_sum_sats": sum(v for v, _ in ptx.outputs),
        "nonce_hex": nonce_spk[2:].hex(),
        "locktime": stx.locktime,
    }


def verify_single_input_bip143_parity(
    tx,
    vault: sc.SplitDualPoolVault,
    amount_sats: int,
) -> dict[str, Any]:
    """Compare qsb2 SIGHASH_ALL BIP143 digests against independent reference at EVERY OP_CODESEPARATOR."""
    inps = [(inp.outpoint(), amount_sats, inp.sequence) for inp in tx.inputs]
    outs = [(val, spk) for val, spk in tx.outputs]
    q_digs = vault.digests(tx, 0, amount_sats)
    checked = 0
    small_cross_checked = 0
    for pos, at in enumerate(vault.codes):
        code = vault.script[at:]
        ref_bytes = sc.bip143_sighash_ref(tx.version, inps, outs, tx.locktime, 0, code, sm.ALL)
        ref = int.from_bytes(ref_bytes, "big")
        if q_digs[pos] != ref:
            raise AssertionError(f"BIP143 mismatch at codesep={pos}: {q_digs[pos]:x} != {ref:x}")
        if len(code) < 253:
            stx = sm.Tx(
                version=tx.version,
                inputs=tuple(sm.Input(o, a, sq) for o, a, sq in inps),
                outputs=tuple(outs),
                locktime=tx.locktime,
            )
            assert ref_bytes == sm.sighash(stx, 0, code, sm.ALL)
            small_cross_checked += 1
        checked += 1
    return {
        "codeseparator_digests_compared": checked,
        "small_codesep_cross_checked_with_split_model": small_cross_checked,
        "all_exact_match": True,
    }


# --------------------------------------------------------------------------- Contract-Wide + Independent Refund Custody

class NetTransferCustody:
    """One contract-wide monotone decision fence across BOTH settlement pools + two independent owner refund fences.

    Critical invariant:
      - Separate per-pool settlement fences CANNOT prevent contradictory outcome transfers on Vault A
        and Vault B simultaneously. `contract_fence` binds the full outcome and designated losing vault
        across BOTH settlement pools BEFORE either settlement pool can be accessed.
      - Owner A's refund fence (`owner_a_refund_fence.sqlite`) and Owner B's refund fence
        (`owner_b_refund_fence.sqlite`) are completely independent databases untouched by any settlement
        claim, neutral decision, or settlement-signer crash.
    """

    def __init__(
        self,
        root_dir: Path,
        terms: NetTransferContractTerms,
        vault_a: Any,
        vault_b: Any,
    ) -> None:
        self.root_dir = Path(root_dir)
        self.root_dir.mkdir(parents=True, exist_ok=True)
        self.terms = terms
        self.vault_a = vault_a
        self.vault_b = vault_b
        _require(vault_a.script_sha256 == terms.vault_a_script_sha256, "vault A script hash mismatch")
        _require(vault_b.script_sha256 == terms.vault_b_script_sha256, "vault B script hash mismatch")

        cid = terms.contract_id
        # 1. Single contract-wide monotone decision fence coordinating BOTH settlement pools
        contract_key_id = custody_digest(
            b"SHZ/PQ-DLC-04/contract-settle/"
            + bytes.fromhex(cid)
            + bytes.fromhex(vault_a.script_sha256)
            + bytes.fromhex(vault_b.script_sha256)
        )
        combined_script_digest = custody_digest(vault_a.script + vault_b.script)
        self.contract_binding = VaultBinding(
            key_id=contract_key_id,
            funding_txid=terms.funding_txid,
            funding_vout=terms.vout_a,  # contract-wide binding commits to both vouts via terms.contract_id + combined digest
            witness_script_sha256=combined_script_digest,
            chain_genesis=terms.genesis,
            deployment=cid,
        )
        self.contract_fence = IndependentFence.create(self.root_dir / "contract_settlement_fence.sqlite")
        self.contract_store = VaultStore.create(
            self.root_dir / "contract_settlement_vault.sqlite",
            self.contract_fence,
            self.contract_binding,
        )

        # 2. Independent Owner A refund fence (Vault A refund pool only)
        dep_ref_a = custody_digest(f"pq-dlc-04/refund-a/{cid}".encode())
        self.refund_a_binding = VaultBinding(
            key_id=custody_digest(b"SHZ/PQ-DLC-04/refund-a/" + bytes.fromhex(vault_a.script_sha256)),
            funding_txid=terms.funding_txid,
            funding_vout=terms.vout_a,
            witness_script_sha256=vault_a.script_sha256,
            chain_genesis=terms.genesis,
            deployment=dep_ref_a,
        )
        self.refund_a_fence = IndependentFence.create(self.root_dir / "owner_a_refund_fence.sqlite")
        self.refund_a_store = VaultStore.create(
            self.root_dir / "owner_a_refund_vault.sqlite",
            self.refund_a_fence,
            self.refund_a_binding,
        )

        # 3. Independent Owner B refund fence (Vault B refund pool only)
        dep_ref_b = custody_digest(f"pq-dlc-04/refund-b/{cid}".encode())
        self.refund_b_binding = VaultBinding(
            key_id=custody_digest(b"SHZ/PQ-DLC-04/refund-b/" + bytes.fromhex(vault_b.script_sha256)),
            funding_txid=terms.funding_txid,
            funding_vout=terms.vout_b,
            witness_script_sha256=vault_b.script_sha256,
            chain_genesis=terms.genesis,
            deployment=dep_ref_b,
        )
        self.refund_b_fence = IndependentFence.create(self.root_dir / "owner_b_refund_fence.sqlite")
        self.refund_b_store = VaultStore.create(
            self.root_dir / "owner_b_refund_vault.sqlite",
            self.refund_b_fence,
            self.refund_b_binding,
        )

    def authorize_settlement(
        self,
        outcome: str,
        approvals: tuple[tuple[int, bytes], ...],
        observation: DualVaultObservation,
        signer_fn: Callable[[bytes, dict[str, Any]], bytes],
        validator_fn: Callable[[bytes, bytes, dict[str, Any]], bool],
        audience: str = "broadcaster",
    ) -> tuple[bytes, dict[str, Any]]:
        """Verify 3-of-4 SLH-DSA oracle quorum, claim contract-wide fence, and produce single-vault CET or neutral receipt."""
        plan, meta = verify_oracle_instruction(self.terms, outcome, approvals, observation)
        decision_bytes = self.terms.decision_plan_bytes(outcome)
        loser = meta["settlement_vault"]

        if loser is None:
            # Neutral outcome (d == 0): claim contract-wide fence with NO PQSB witness generated!
            self.contract_store.generate_once(
                decision_bytes,
                lambda _p: plan,
                lambda _p, art: art == plan,
            )
            art = self.contract_store.release(audience)
            meta["neutral_no_cet_signed"] = True
            meta["artifact_sha256"] = custody_digest(art)
            return art, meta

        # Nonzero net transfer: claim contract-wide fence BEFORE invoking settlement pool signer
        self.contract_store.generate_once(
            decision_bytes,
            lambda _p: signer_fn(plan, meta),
            lambda _p, art: validator_fn(plan, art, meta),
        )
        art = self.contract_store.release(audience)
        meta["neutral_no_cet_signed"] = False
        meta["artifact_sha256"] = custody_digest(art)
        return art, meta

    def replay_settlement(self, audience: str = "broadcaster") -> bytes:
        """Byte-identical replay from cached contract-wide store (0 additional signer calls)."""
        return self.contract_store.release(audience)

    def refund_plan(self, owner: str, dest_spk: bytes, refund_fee: int | None = None) -> bytes:
        _require(owner in ("A", "B"), f"invalid owner: {owner!r}")
        vout = self.terms.vout_a if owner == "A" else self.terms.vout_b
        amt = self.terms.collateral_a if owner == "A" else self.terms.collateral_b
        fee = (self.terms.fee_a if owner == "A" else self.terms.fee_b) if refund_fee is None else refund_fee
        _require(0 < fee < amt and (amt - fee) >= self.terms.dust_floor, "invalid refund fee or dusty refund")
        obj = {
            "schema": "shz-pq-dlc-04/owner-refund/v1",
            "owner": owner,
            "contract_id": self.terms.contract_id,
            "input": {"txid": self.terms.funding_txid, "vout": vout, "amount": amt},
            "output": {"amount": amt - fee, "spk": dest_spk.hex()},
            "fee": fee,
            "locktime": self.terms.expiry,
            "sighash": "SIGHASH_ALL",
        }
        return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode()

    def fence_statuses(self) -> dict[str, Any]:
        return {
            "contract_settlement": self.contract_fence.status(self.contract_binding),
            "refund_A": self.refund_a_fence.status(self.refund_a_binding),
            "refund_B": self.refund_b_fence.status(self.refund_b_binding),
        }


# --------------------------------------------------------------------------- Live Single-Input Signers (SIGHASH_ALL)

def sign_losing_vault_cet(
    *,
    terms: NetTransferContractTerms,
    outcome: str,
    vault_a: sc.SplitDualPoolVault,
    vault_b: sc.SplitDualPoolVault,
    signer_sec: sc.SettlementSignerSecrets,
    verifier: Path,
    max_trials: int = 1_000_000,
    timeout_seconds: float = 120.0,
) -> tuple[bytes, dict[str, Any]]:
    """Sign the single-input SIGHASH_ALL losing-vault CET using ONLY the designated losing settlement pool."""
    sc.ensure_pqsb_on_path()
    from qsb2.tx import Input, Tx

    dec = terms.decomposition(outcome)
    loser = dec["settlement_vault"]
    _require(loser in ("A", "B"), f"outcome {outcome!r} is neutral; no CET to sign")

    if loser == "A":
        vault = vault_a
        pool = signer_sec.settle_pool_a
        vout = terms.vout_a
        amount = terms.collateral_a
    else:
        vault = vault_b
        pool = signer_sec.settle_pool_b
        vout = terms.vout_b
        amount = terms.collateral_b

    outs = terms.cet_outputs(outcome)
    tx = Tx(2, terms.maturity)
    tx.inputs.append(Input(terms.funding_txid, vout, sequence=0xFFFFFFFE))
    for amt_out, spk_out in outs:
        tx.outputs.append((amt_out, spk_out))
    sol, s_meta = sc.search_single_branch(
        vault,
        "settle",
        pool,
        tx,
        0,
        amount,
        max_trials=max_trials,
        timeout_seconds=timeout_seconds,
    )
    if sol is None:
        raise RuntimeError(f"Single-input CET search failed for outcome {outcome}: {s_meta}")

    parity = verify_single_input_bip143_parity(tx, vault, amount)
    wit, arr = vault.build_witness("settle", pool, tx, 0, amount, sol)
    tx.inputs[0].witness = wit
    raw = tx.serialize()

    if not sc.verify_consensus_input(verifier, raw.hex(), vault.spk, amount, 0):
        raise AssertionError("libbitcoinconsensus rejected signed losing-vault CET")

    plan_bytes = terms.plan(outcome)
    tpl_check = verify_frozen_single_input_template(plan_bytes, raw)

    return raw, {
        "outcome": outcome,
        "settlement_vault": loser,
        "architecture": vault.architecture,
        "script_ops": vault.counted_ops,
        "script_bytes": len(vault.script),
        "arrangements": arr,
        "witness_items": len(wit),
        "raw_bytes": len(raw),
        "payout_outputs": [{"amount": v, "spk_sha256": hashlib.sha256(s).hexdigest()[:16]} for v, s in outs],
        "fee_sats": amount - sum(v for v, _ in outs),
        "search": s_meta,
        "bip143_parity": parity,
        "template_check": tpl_check,
        "artifact_sha256": custody_digest(raw),
    }


def sign_independent_owner_refund(
    *,
    custody: NetTransferCustody,
    owner: str,
    vault: sc.SplitDualPoolVault,
    contrib_sec: sc.ContributorSecrets,
    dest_spk: bytes,
    verifier: Path,
    refund_fee: int | None = None,
    max_trials: int = 1_000_000,
    timeout_seconds: float = 120.0,
) -> tuple[bytes, dict[str, Any]]:
    """Independently sign & fence one owner's single-input CLTV refund (settlement signer NOT needed)."""
    sc.ensure_pqsb_on_path()
    from qsb2.tx import Input, Tx

    _require(owner in ("A", "B") and contrib_sec.owner == owner, "owner mismatch")
    terms = custody.terms
    vout = terms.vout_a if owner == "A" else terms.vout_b
    amount = terms.collateral_a if owner == "A" else terms.collateral_b
    fee = (terms.fee_a if owner == "A" else terms.fee_b) if refund_fee is None else refund_fee
    store = custody.refund_a_store if owner == "A" else custody.refund_b_store
    plan = custody.refund_plan(owner, dest_spk, refund_fee=fee)

    holder: dict[str, Any] = {"calls": 0}

    def _signer(_plan: bytes) -> bytes:
        holder["calls"] += 1
        tx = Tx(2, terms.expiry)
        tx.inputs.append(Input(terms.funding_txid, vout, sequence=0xFFFFFFFE))
        tx.outputs.append((amount - fee, dest_spk))
        sol, s_meta = sc.search_single_branch(
            vault,
            "refund",
            contrib_sec.refund_pool,
            tx,
            0,
            amount,
            max_trials=max_trials,
            timeout_seconds=timeout_seconds,
        )
        if sol is None:
            raise RuntimeError(f"Owner {owner} refund search failed: {s_meta}")
        parity = verify_single_input_bip143_parity(tx, vault, amount)
        wit, arr = vault.build_witness("refund", contrib_sec.refund_pool, tx, 0, amount, sol)
        tx.inputs[0].witness = wit
        raw = tx.serialize()
        holder["meta"] = {
            "owner": owner,
            "architecture": vault.architecture,
            "script_ops": vault.counted_ops,
            "script_bytes": len(vault.script),
            "arrangements": arr,
            "witness_items": len(wit),
            "raw_bytes": len(raw),
            "refund_amount_sats": amount - fee,
            "fee_sats": fee,
            "locktime": terms.expiry,
            "search": s_meta,
            "bip143_parity": parity,
            "artifact_sha256": custody_digest(raw),
            "signer_calls": holder["calls"],
        }
        return raw

    def _validator(_plan: bytes, art: bytes) -> bool:
        return sc.verify_consensus_input(verifier, art.hex(), vault.spk, amount, 0)

    store.generate_once(plan, _signer, _validator)
    raw = store.release("broadcaster")
    return raw, holder["meta"]
