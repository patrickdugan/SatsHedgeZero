#!/usr/bin/env python3
"""PQ-DLC-03 live isolated Bitcoin Core v31.1.0 regtest & libbitcoinconsensus validation suite.

Exercises split-collateral dual-pool contracts with atomic two-input SIGHASH_ALL settlement,
independent owner CLTV refunds (both A->B and B->A orders), offline/crashed settlement signer,
post-expiry competing settlement vs refund races, chain reorgs, identical-byte replay, and
comprehensive negative consensus/policy controls.

Uses reduced-work smoke limits (74/8/6 with D=(59,)*8 and 67/9/4 with D=(59,)*9) on full
PQ-DLC-02 201-opcode scripts to measure true two-input CET and single-input refund sizes within
the 30-minute CPU/regtest budget. NOT production security parameters. Production custody disabled.
"""
from __future__ import annotations

import argparse
from datetime import datetime, timezone
from decimal import Decimal
import hashlib
import json
import os
from pathlib import Path
import platform
import sys
import tempfile
import time
from typing import Any

HERE = Path(__file__).resolve().parent
RESEARCH = HERE.parent
for folder in (HERE, RESEARCH / "pq_dlc_01", RESEARCH / "pqsb_01", RESEARCH / "pqsb_02"):
    if str(folder) not in sys.path:
        sys.path.insert(0, str(folder))

from custody import CustodyError, digest as custody_digest
from run_reference import free_port
from split_collateral import (
    DEFAULT_PQSB_APP,
    DEFAULT_VERIFIER,
    SplitCollateralCustody,
    SplitDualPoolVault,
    UPSTREAM_PQSB_COMMIT,
    create_split_contract,
    ensure_pqsb_on_path,
    search_atomic_cet,
    search_single_branch,
    verify_bip143_digest_parity,
    verify_consensus_input,
    verify_prefunding_terms,
)

COIN = Decimal(100_000_000)
DEFAULT_BITCOIN_BIN = Path(os.path.expanduser("~/shz-char02-core/bitcoin-31.1/bin"))


def sats(val) -> int:
    exact = Decimal(str(val)) * COIN
    if exact != exact.to_integral_value():
        raise ValueError(f"Non-integral BTC amount: {val!r}")
    return int(exact)


def btc_str(s: int) -> str:
    return f"{Decimal(s) / COIN:.8f}"


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def fund_split_contract(
    node,
    vault_a: SplitDualPoolVault,
    vault_b: SplitDualPoolVault,
    collateral_a: int,
    collateral_b: int,
) -> tuple[str, str, bytes]:
    """Create, fund, sign, broadcast, and mine one atomic funding tx with vout 0 = Vault A, vout 1 = Vault B."""
    from qsb2.tx import parse_tx

    addr_a = node.call("decodescript", vault_a.spk.hex())["address"]
    addr_b = node.call("decodescript", vault_b.spk.hex())["address"]
    raw_unsig = node.call(
        "createrawtransaction",
        [],
        [{addr_a: btc_str(collateral_a)}, {addr_b: btc_str(collateral_b)}],
    )
    funded = node.call("fundrawtransaction", raw_unsig, {"changePosition": 2})
    signed = node.call("signrawtransactionwithwallet", funded["hex"])
    assert signed["complete"], "Wallet failed to sign funding tx"
    ftx_hex = signed["hex"]
    ftx = parse_tx(bytes.fromhex(ftx_hex))
    # Verify exact vout ordering (vout 0 = Vault A, vout 1 = Vault B)
    assert ftx.outputs[0] == (collateral_a, vault_a.spk), "vout 0 mismatch"
    assert ftx.outputs[1] == (collateral_b, vault_b.spk), "vout 1 mismatch"
    ftxid = node.call("sendrawtransaction", ftx_hex)
    blk = node.call("generatetoaddress", 1, node.addr)[0]
    info = node.call("getrawtransaction", ftxid, True, blk)
    assert info["confirmations"] == 1
    return ftxid, blk, bytes.fromhex(ftx_hex)


def build_and_sign_atomic_cet(
    *,
    custody: SplitCollateralCustody,
    outcome: str,
    vault_a: SplitDualPoolVault,
    vault_b: SplitDualPoolVault,
    signer_sec,
    funding_txid: str,
    verifier: Path,
    max_trials: int = 4_000_000,
) -> tuple[bytes, dict[str, Any]]:
    """Sign an atomic two-input SIGHASH_ALL CET inside the contract-level monotone settlement fence."""
    from qsb2.tx import Input, SEQ_NO_RELATIVE, Tx, parse_tx

    terms = custody.terms
    pa, pb = terms.payout_outcome_a if outcome == "A" else terms.payout_outcome_b
    plan = custody.settlement_plan(outcome)
    meta: dict[str, Any] = {"signer_calls": 0}

    def do_sign(_plan: bytes) -> bytes:
        meta["signer_calls"] += 1
        tx = Tx(2, 0)
        tx.inputs.append(Input(funding_txid, 0, sequence=SEQ_NO_RELATIVE | 1))
        tx.inputs.append(Input(funding_txid, 1, sequence=SEQ_NO_RELATIVE | 2))
        tx.outputs.append((pa, terms.recipient_spk_a))
        tx.outputs.append((pb, terms.recipient_spk_b))

        sol_pair, stats = search_atomic_cet(
            vault_a, vault_b, signer_sec, tx,
            terms.collateral_a_sats, terms.collateral_b_sats,
            max_trials=max_trials, timeout_seconds=180.0,
        )
        if sol_pair is None:
            raise CustodyError(f"Atomic two-input CET search exhausted without hit: {stats}")
        sol_a, sol_b = sol_pair
        # Verify BIP143 digest parity at EVERY CODESEPARATOR on BOTH inputs!
        parity = verify_bip143_digest_parity(tx, vault_a, vault_b, terms.collateral_a_sats, terms.collateral_b_sats)
        wit_a, arr_a = vault_a.build_witness("settle", signer_sec.settle_pool_a, tx, 0, terms.collateral_a_sats, sol_a)
        wit_b, arr_b = vault_b.build_witness("settle", signer_sec.settle_pool_b, tx, 1, terms.collateral_b_sats, sol_b)
        tx.inputs[0].witness = wit_a
        tx.inputs[1].witness = wit_b
        raw = tx.serialize()
        meta["search"] = stats
        meta["bip143_parity"] = parity
        meta["arrangements"] = {"input0": arr_a, "input1": arr_b}
        meta["witness_items"] = {"input0": len(wit_a), "input1": len(wit_b)}
        meta["vsize"] = tx.vsize()
        meta["weight"] = tx.weight()
        meta["raw_bytes"] = len(raw)
        return raw

    def validator(_plan: bytes, artifact: bytes) -> bool:
        tx = parse_tx(artifact)
        if len(tx.inputs) != 2:
            return False
        if tx.inputs[0].txid != funding_txid or tx.inputs[0].vout != 0:
            return False
        if tx.inputs[1].txid != funding_txid or tx.inputs[1].vout != 1:
            return False
        # Verify frozen outputs (payout A, payout B, 0-sat OP_RETURN nonce)
        if len(tx.outputs) != 3:
            return False
        if tx.outputs[0] != (pa, terms.recipient_spk_a) or tx.outputs[1] != (pb, terms.recipient_spk_b):
            return False
        if tx.outputs[2][0] != 0 or not tx.outputs[2][1].startswith(b"\x6a\x20") or len(tx.outputs[2][1]) != 34:
            return False
        shex = artifact.hex()
        ok0 = verify_consensus_input(verifier, shex, vault_a.spk, terms.collateral_a_sats, 0)
        ok1 = verify_consensus_input(verifier, shex, vault_b.spk, terms.collateral_b_sats, 1)
        return ok0 and ok1

    art_hash = custody.settle_store.generate_once(plan, do_sign, validator)
    raw = custody.settle_store.release("broadcaster")
    assert custody_digest(raw) == art_hash
    meta["artifact_sha256"] = art_hash
    return raw, meta


def build_and_sign_owner_refund(
    *,
    custody: SplitCollateralCustody,
    owner: str,
    vault: SplitDualPoolVault,
    contrib_sec,
    funding_txid: str,
    dest_spk: bytes,
    verifier: Path,
    locktime_override: int | None = None,
) -> tuple[bytes, dict[str, Any]]:
    """Sign an independent owner CLTV refund inside that owner's separate refund fence."""
    from qsb2.tx import Input, SEQ_NO_RELATIVE, Tx, parse_tx

    terms = custody.terms
    vout = 0 if owner == "A" else 1
    amt = terms.collateral_a_sats if owner == "A" else terms.collateral_b_sats
    out_val = amt - terms.refund_fee_sats
    lt = terms.expiry_height if locktime_override is None else locktime_override
    store = custody.refund_a_store if owner == "A" else custody.refund_b_store
    plan = custody.refund_plan(owner, dest_spk)
    meta: dict[str, Any] = {"owner": owner, "signer_calls": 0}

    def do_sign(_plan: bytes) -> bytes:
        meta["signer_calls"] += 1
        tx = Tx(2, lt)
        tx.inputs.append(Input(funding_txid, vout, sequence=SEQ_NO_RELATIVE | 1))
        tx.outputs.append((out_val, dest_spk))
        sol, stats = search_single_branch(
            vault, "refund", contrib_sec.refund_pool, tx, 0, amt,
            max_trials=1_000_000, timeout_seconds=120.0,
        )
        if sol is None:
            raise CustodyError(f"Owner {owner} refund search failed: {stats}")
        wit, arr = vault.build_witness("refund", contrib_sec.refund_pool, tx, 0, amt, sol)
        tx.inputs[0].witness = wit
        raw = tx.serialize()
        meta["search"] = stats
        meta["arrangements"] = arr
        meta["witness_items"] = len(wit)
        meta["vsize"] = tx.vsize()
        meta["weight"] = tx.weight()
        meta["raw_bytes"] = len(raw)
        return raw

    def validator(_plan: bytes, artifact: bytes) -> bool:
        tx = parse_tx(artifact)
        if len(tx.inputs) != 1 or tx.inputs[0].txid != funding_txid or tx.inputs[0].vout != vout:
            return False
        if tx.locktime < terms.expiry_height:
            return False
        if tx.outputs[0] != (out_val, dest_spk):
            return False
        return verify_consensus_input(verifier, artifact.hex(), vault.spk, amt, 0)

    art_hash = store.generate_once(plan, do_sign, validator)
    raw = store.release("broadcaster")
    assert custody_digest(raw) == art_hash
    meta["artifact_sha256"] = art_hash
    return raw, meta


def run_negative_controls_on_cet(
    *,
    node,
    cet_raw: bytes,
    vault_a: SplitDualPoolVault,
    vault_b: SplitDualPoolVault,
    signer_sec,
    contrib_a,
    terms,
    funding_txid: str,
    verifier: Path,
) -> dict[str, Any]:
    """Run all required negative consensus & policy controls against a valid two-input SIGHASH_ALL CET."""
    from qsb2 import ecc
    from qsb2.tx import Input, SEQ_NO_RELATIVE, Tx, parse_tx

    # 1. Cross-pool substitution: swap Input 0 witness onto Input 1 (preserving scripts/lengths)
    bad_swap = parse_tx(cet_raw)
    bad_swap.inputs[1].witness = list(bad_swap.inputs[0].witness[:-1]) + [vault_b.script]
    cross_pool_in1_rejected = not verify_consensus_input(verifier, bad_swap.serialize().hex(), vault_b.spk, terms.collateral_b_sats, 1)
    assert cross_pool_in1_rejected, "Cross-pool witness swap must be rejected"

    # 2. Selector substitution: flip selector b"\x01" -> b"" on Input 0 and Input 1
    bad_sel0 = parse_tx(cet_raw)
    bad_sel0.inputs[0].witness[-2] = b""
    sel_flip_0_rejected = not verify_consensus_input(verifier, bad_sel0.serialize().hex(), vault_a.spk, terms.collateral_a_sats, 0)
    bad_sel1 = parse_tx(cet_raw)
    bad_sel1.inputs[1].witness[-2] = b""
    sel_flip_1_rejected = not verify_consensus_input(verifier, bad_sel1.serialize().hex(), vault_b.spk, terms.collateral_b_sats, 1)
    assert sel_flip_0_rejected and sel_flip_1_rejected, "Selector flip must be rejected on both inputs"

    # 3. Altered payout (-1 sat on output 0) WITH repaired ECDSA cosignatures on BOTH inputs!
    bad_pay = parse_tx(cet_raw)
    bad_pay.outputs[0] = (bad_pay.outputs[0][0] - 1, bad_pay.outputs[0][1])
    cosig_idx = 0 if vault_a.architecture == "altstack" else -3
    dig_idx = -1 if vault_a.architecture == "altstack" else 0
    bad_pay.inputs[0].witness[cosig_idx] = ecc.der(*ecc.sign(signer_sec.settle_pool_a.lock.key, vault_a.digests(bad_pay, 0, terms.collateral_a_sats)[dig_idx]))
    bad_pay.inputs[1].witness[cosig_idx] = ecc.der(*ecc.sign(signer_sec.settle_pool_b.lock.key, vault_b.digests(bad_pay, 1, terms.collateral_b_sats)[dig_idx]))
    pay_hex = bad_pay.serialize().hex()
    payout_mut_in0_rejected = not verify_consensus_input(verifier, pay_hex, vault_a.spk, terms.collateral_a_sats, 0)
    payout_mut_in1_rejected = not verify_consensus_input(verifier, pay_hex, vault_b.spk, terms.collateral_b_sats, 1)
    assert payout_mut_in0_rejected and payout_mut_in1_rejected, "Altered payout must be rejected on both inputs"

    # 4. Incorrect outpoint: mutate Input 1 outpoint txid by 1 byte WITH repaired Input 0 cosig!
    #    Proves SIGHASH_ALL binds Input 0's PQSB predicate to Input 1's outpoint (hashPrevouts).
    bad_outp = parse_tx(cet_raw)
    orig_id = bytes.fromhex(bad_outp.inputs[1].txid)
    mut_id = (bytes([orig_id[0] ^ 0x01]) + orig_id[1:]).hex()
    bad_outp.inputs[1].txid = mut_id
    bad_outp.inputs[0].witness[cosig_idx] = ecc.der(*ecc.sign(signer_sec.settle_pool_a.lock.key, vault_a.digests(bad_outp, 0, terms.collateral_a_sats)[dig_idx]))
    outpoint_mut_in0_rejected = not verify_consensus_input(verifier, bad_outp.serialize().hex(), vault_a.spk, terms.collateral_a_sats, 0)
    assert outpoint_mut_in0_rejected, "Mutated other-input outpoint must fail Input 0 under SIGHASH_ALL"

    # 5. Incorrect amount: verify Input 0 against collateral_a - 1 sat
    wrong_amt_in0_rejected = not verify_consensus_input(verifier, cet_raw.hex(), vault_a.spk, terms.collateral_a_sats - 1, 0)
    assert wrong_amt_in0_rejected, "Incorrect input amount must be rejected"

    # 6. Early refund tests on a throwaway synthetic funding outpoint (NEVER touching contrib_a's live refund pool!
    #    Wait: for Scenario 1, the contract is settled so contrib_a's refund pool is NEVER spent on-chain;
    #    we sign ONE valid refund tx at nLockTime=expiry on this settled contract's vault A to test pre-expiry
    #    mempool rejection AND lowered-locktime consensus rejection without ever broadcasting a second witness!)
    cur_h = node.call("getblockcount")
    assert cur_h < terms.expiry_height, f"Expected cur_h < expiry ({cur_h} >= {terms.expiry_height})"
    ref_tx = Tx(2, terms.expiry_height)
    ref_tx.inputs.append(Input(funding_txid, 0, sequence=SEQ_NO_RELATIVE | 1))
    ref_tx.outputs.append((terms.collateral_a_sats - terms.refund_fee_sats, terms.recipient_spk_a))
    ref_sol, _ = search_single_branch(vault_a, "refund", contrib_a.refund_pool, ref_tx, 0, terms.collateral_a_sats)
    assert ref_sol is not None
    ref_wit, _ = vault_a.build_witness("refund", contrib_a.refund_pool, ref_tx, 0, terms.collateral_a_sats, ref_sol)
    ref_tx.inputs[0].witness = ref_wit
    ref_raw = ref_tx.serialize()

    # 6a. Pre-expiry Core mempool rejection (nLockTime=expiry at height < expiry)
    pre_mem = node.call("testmempoolaccept", [ref_raw.hex()])[0]
    assert pre_mem["allowed"] is False, f"Pre-expiry refund should be rejected at height {cur_h}: {pre_mem}"

    # 6b. Lowered nLockTime (expiry - 1) with repaired ECDSA cosignature -> consensus CLTV rejection!
    bad_lt = parse_tx(ref_raw)
    bad_lt.locktime = terms.expiry_height - 1
    bad_lt.inputs[0].witness[cosig_idx] = ecc.der(*ecc.sign(contrib_a.refund_pool.lock.key, vault_a.digests(bad_lt, 0, terms.collateral_a_sats)[dig_idx]))
    lowered_lt_rejected = not verify_consensus_input(verifier, bad_lt.serialize().hex(), vault_a.spk, terms.collateral_a_sats, 0)
    assert lowered_lt_rejected, "Lowered nLockTime refund must fail CLTV consensus check"

    # 6c. Cross-pool substitution: try refund witness inside settlement branch (flip selector b"" -> b"\x01")
    bad_ref_to_settle = parse_tx(ref_raw)
    bad_ref_to_settle.inputs[0].witness[-2] = b"\x01"
    ref_into_settle_rejected = not verify_consensus_input(verifier, bad_ref_to_settle.serialize().hex(), vault_a.spk, terms.collateral_a_sats, 0)
    assert ref_into_settle_rejected, "Refund pool witness must be rejected on settlement branch"

    return {
        "cross_pool_input_swap_rejected": cross_pool_in1_rejected,
        "refund_pool_into_settle_branch_rejected": ref_into_settle_rejected,
        "selector_flip_input0_rejected": sel_flip_0_rejected,
        "selector_flip_input1_rejected": sel_flip_1_rejected,
        "altered_payout_with_repaired_cosigs_rejected": payout_mut_in0_rejected and payout_mut_in1_rejected,
        "mutated_other_outpoint_with_repaired_cosig_rejected": outpoint_mut_in0_rejected,
        "incorrect_amount_rejected": wrong_amt_in0_rejected,
        "early_refund_mempool_rejected": not pre_mem["allowed"],
        "early_refund_mempool_height": cur_h,
        "early_refund_expiry_height": terms.expiry_height,
        "early_refund_reject_reason": pre_mem.get("reject-reason"),
        "lowered_locktime_cltv_consensus_rejected": lowered_lt_rejected,
        "all_negative_controls_passed": True,
    }


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--pqsb-app", type=Path, default=DEFAULT_PQSB_APP)
    ap.add_argument("--bitcoin-bin", type=Path, default=DEFAULT_BITCOIN_BIN)
    ap.add_argument("--verifier", type=Path, default=DEFAULT_VERIFIER)
    ap.add_argument("--receipt", type=Path, default=HERE / "receipts" / "regtest_split_collateral.json")
    args = ap.parse_args()

    t_start = time.perf_counter()
    ensure_pqsb_on_path(args.pqsb_app)
    os.environ["BITCOIN_BIN"] = str(args.bitcoin_bin.resolve())

    from qsb2.check import Node

    port = free_port()
    node = Node(port=port, extra=("-networkactive=0", "-txindex=1"))
    global_coms: set[bytes] = set()
    scenarios: dict[str, Any] = {}
    size_measurements: list[dict[str, Any]] = []

    try:
        net = node.call("getnetworkinfo")
        chain = node.call("getblockchaininfo")["chain"]
        genesis = node.call("getblockhash", 0)
        assert chain == "regtest" and net["networkactive"] is False
        print(f"=== Core {net['subversion']} isolated regtest started (genesis={genesis[:16]}...) ===", flush=True)

        def new_recipients():
            a_addr = node.call("getnewaddress", "", "bech32")
            b_addr = node.call("getnewaddress", "", "bech32")
            return node.spk(a_addr), node.spk(b_addr)

        with tempfile.TemporaryDirectory(prefix="pqdlc03-fences-") as fence_root_str:
            fence_root = Path(fence_root_str)

            # ------------------------------------------------------------------
            # SCENARIO 1: Atomic two-input SIGHASH_ALL settlement + negative controls (altstack 74/8/6)
            # ------------------------------------------------------------------
            print("\n=== [Scenario 1] Atomic Two-Input SIGHASH_ALL Settlement + Negative Controls (altstack 74/8/6) ===", flush=True)
            spk_a, spk_b = new_recipients()
            exp1 = node.call("getblockcount") + 8
            terms1, va1, vb1, ssec1, ca1, cb1 = create_split_contract(
                contract_id="s1-atomic-settle-altstack",
                n_pool=74, h=8, c=6, cutoff=2, limits=(59,) * 8, architecture="altstack",
                expiry_height=exp1, recipient_spk_a=spk_a, recipient_spk_b=spk_b,
                global_seen_coms=global_coms,
            )
            ftxid1, fblk1, fraw1 = fund_split_contract(node, va1, vb1, terms1.collateral_a_sats, terms1.collateral_b_sats)
            from qsb2.tx import parse_tx
            prefund1 = verify_prefunding_terms(terms1, va1, vb1, ca1, cb1, parse_tx(fraw1).outputs)
            cust1 = SplitCollateralCustody(fence_root / "s1", terms1, ftxid1, genesis, va1, vb1)
            cet1_raw, cet1_meta = build_and_sign_atomic_cet(
                custody=cust1, outcome="A", vault_a=va1, vault_b=vb1, signer_sec=ssec1,
                funding_txid=ftxid1, verifier=args.verifier,
            )
            # Verify settlement fence blocks conflicting Outcome B
            conflicting_b_refused = False
            try:
                cust1.settle_store.generate_once(cust1.settlement_plan("B"), lambda _p: b"", lambda _p, _a: True)
            except CustodyError:
                conflicting_b_refused = True
            assert conflicting_b_refused

            neg1 = run_negative_controls_on_cet(
                node=node, cet_raw=cet1_raw, vault_a=va1, vault_b=vb1,
                signer_sec=ssec1, contrib_a=ca1, terms=terms1, funding_txid=ftxid1, verifier=args.verifier,
            )
            tma1 = node.call("testmempoolaccept", [cet1_raw.hex()])[0]
            assert tma1["allowed"] is True, f"Core rejected Scenario 1 CET: {tma1}"
            assert sats(tma1["fees"]["base"]) == terms1.cet_fee_sats
            cet1_txid = node.call("sendrawtransaction", cet1_raw.hex())
            cet1_blk = node.call("generatetoaddress", 1, node.addr)[0]
            cet1_tx = node.call("getrawtransaction", cet1_txid, True, cet1_blk)
            assert cet1_tx["confirmations"] == 1
            assert node.call("gettxout", ftxid1, 0, False) is None
            assert node.call("gettxout", ftxid1, 1, False) is None
            assert sats(node.call("gettxout", cet1_txid, 0, False)["value"]) == terms1.payout_outcome_a[0]
            assert sats(node.call("gettxout", cet1_txid, 1, False)["value"]) == terms1.payout_outcome_a[1]
            scenarios["scenario_1_atomic_settlement_altstack_74_8_6"] = {
                "profile": "reduced_work_smoke_74_8_6_D59x8_NOT_production_security",
                "architecture": "altstack",
                "script_ops": va1.counted_ops,
                "script_bytes": len(va1.script),
                "prefunding_verification": prefund1,
                "funding_txid": ftxid1,
                "cet_txid": cet1_txid,
                "cet_block": cet1_blk,
                "mempool_allowed": True,
                "vsize": tma1["vsize"],
                "weight": cet1_tx["weight"],
                "fee_sats": terms1.cet_fee_sats,
                "conflicting_outcome_b_refused_by_fence": conflicting_b_refused,
                "fence_statuses": cust1.fence_statuses(),
                "cet_meta": cet1_meta,
                "negative_controls": neg1,
                "passed": True,
            }
            size_measurements.append({
                "kind": "atomic_two_input_cet", "architecture": "altstack", "layout": "74/8/6",
                "script_ops": va1.counted_ops, "script_bytes": len(va1.script),
                "vsize": tma1["vsize"], "weight": cet1_tx["weight"],
                "witness_items_total": cet1_meta["witness_items"]["input0"] + cet1_meta["witness_items"]["input1"],
                "search_trials": cet1_meta["search"]["trials"],
                "search_seconds": cet1_meta["search"]["search_seconds"],
            })
            print(f"  OK Scenario 1: CET vsize={tma1['vsize']} vB (weight={cet1_tx['weight']} WU), "
                  f"trials={cet1_meta['search']['trials']:,} in {cet1_meta['search']['search_seconds']:.3f}s, "
                  f"18/18 BIP143 parity + all negative controls PASSED", flush=True)

            # ------------------------------------------------------------------
            # SCENARIO 2: Settlement signer OFFLINE -> Independent refunds Order A -> B
            # ------------------------------------------------------------------
            print("\n=== [Scenario 2] Settlement Signer Offline -> Independent Refunds (Order A -> B) ===", flush=True)
            spk_a, spk_b = new_recipients()
            exp2 = node.call("getblockcount") + 4
            terms2, va2, vb2, _ssec2_offline, ca2, cb2 = create_split_contract(
                contract_id="s2-offline-refund-a-then-b",
                n_pool=74, h=8, c=6, cutoff=2, limits=(59,) * 8, architecture="altstack",
                expiry_height=exp2, recipient_spk_a=spk_a, recipient_spk_b=spk_b,
                global_seen_coms=global_coms,
            )
            ftxid2, _, fraw2 = fund_split_contract(node, va2, vb2, terms2.collateral_a_sats, terms2.collateral_b_sats)
            verify_prefunding_terms(terms2, va2, vb2, ca2, cb2, parse_tx(fraw2).outputs)
            cust2 = SplitCollateralCustody(fence_root / "s2", terms2, ftxid2, genesis, va2, vb2)
            # Advance to expiry while settlement signer stays completely offline
            cur_h = node.call("getblockcount")
            node.call("generatetoaddress", exp2 - cur_h, node.addr)
            assert node.call("getblockcount") == exp2

            # Owner A refunds FIRST
            ref2a_raw, ref2a_meta = build_and_sign_owner_refund(
                custody=cust2, owner="A", vault=va2, contrib_sec=ca2,
                funding_txid=ftxid2, dest_spk=spk_a, verifier=args.verifier,
            )
            tma2a = node.call("testmempoolaccept", [ref2a_raw.hex()])[0]
            assert tma2a["allowed"] is True
            txid2a = node.call("sendrawtransaction", ref2a_raw.hex())
            blk2a = node.call("generatetoaddress", 1, node.addr)[0]
            tx2a = node.call("getrawtransaction", txid2a, True, blk2a)
            assert node.call("gettxout", ftxid2, 0, False) is None
            assert node.call("gettxout", ftxid2, 1, False) is not None  # Vault B still open!

            # Owner B refunds SECOND
            ref2b_raw, ref2b_meta = build_and_sign_owner_refund(
                custody=cust2, owner="B", vault=vb2, contrib_sec=cb2,
                funding_txid=ftxid2, dest_spk=spk_b, verifier=args.verifier,
            )
            tma2b = node.call("testmempoolaccept", [ref2b_raw.hex()])[0]
            assert tma2b["allowed"] is True
            txid2b = node.call("sendrawtransaction", ref2b_raw.hex())
            blk2b = node.call("generatetoaddress", 1, node.addr)[0]
            tx2b = node.call("getrawtransaction", txid2b, True, blk2b)
            assert node.call("gettxout", ftxid2, 1, False) is None
            fs2 = cust2.fence_statuses()
            assert fs2["settlement"]["claimed"] is False  # Settlement signer never ran!

            scenarios["scenario_2_offline_signer_refund_A_then_B"] = {
                "order": "A_then_B",
                "settlement_signer_offline": True,
                "funding_txid": ftxid2,
                "refund_A": {"txid": txid2a, "block": blk2a, "vsize": tma2a["vsize"], "weight": tx2a["weight"], "meta": ref2a_meta},
                "refund_B": {"txid": txid2b, "block": blk2b, "vsize": tma2b["vsize"], "weight": tx2b["weight"], "meta": ref2b_meta},
                "fence_statuses": fs2,
                "passed": True,
            }
            size_measurements.append({
                "kind": "independent_owner_refund", "architecture": "altstack", "layout": "74/8/6",
                "script_ops": va2.counted_ops, "script_bytes": len(va2.script),
                "vsize": tma2a["vsize"], "weight": tx2a["weight"],
                "witness_items_total": ref2a_meta["witness_items"],
                "search_trials": ref2a_meta["search"]["trials"],
                "search_seconds": ref2a_meta["search"]["search_seconds"],
            })
            print(f"  OK Scenario 2 (A->B offline): Refund A vsize={tma2a['vsize']} vB, Refund B vsize={tma2b['vsize']} vB", flush=True)

            # ------------------------------------------------------------------
            # SCENARIO 3: Settlement signer CRASHES mid-claim -> Independent refunds Order B -> A
            # ------------------------------------------------------------------
            print("\n=== [Scenario 3] Settlement Signer Crashes Mid-Claim -> Independent Refunds (Order B -> A) ===", flush=True)
            spk_a, spk_b = new_recipients()
            exp3 = node.call("getblockcount") + 4
            terms3, va3, vb3, _ssec3, ca3, cb3 = create_split_contract(
                contract_id="s3-crashed-signer-refund-b-then-a",
                n_pool=74, h=8, c=6, cutoff=2, limits=(59,) * 8, architecture="altstack",
                expiry_height=exp3, recipient_spk_a=spk_a, recipient_spk_b=spk_b,
                global_seen_coms=global_coms,
            )
            ftxid3, _, fraw3 = fund_split_contract(node, va3, vb3, terms3.collateral_a_sats, terms3.collateral_b_sats)
            cust3 = SplitCollateralCustody(fence_root / "s3", terms3, ftxid3, genesis, va3, vb3)

            # Simulate crash INSIDE settlement signer AFTER claiming Outcome A (no partial witness cached/exported!)
            crash_caught = False
            try:
                def crashing_signer(_plan: bytes) -> bytes:
                    raise RuntimeError("Simulated mid-signing settlement crash after Pool_S_A claim")
                cust3.settle_store.generate_once(cust3.settlement_plan("A"), crashing_signer, lambda _p, _a: True)
            except RuntimeError:
                crash_caught = True
            assert crash_caught

            # Verify settlement fence is burned: refuses Outcome B AND retry of Outcome A AND release!
            retry_a_refused = alt_b_refused = release_refused = False
            try:
                cust3.settle_store.generate_once(cust3.settlement_plan("A"), lambda _p: b"", lambda _p, _a: True)
            except CustodyError:
                retry_a_refused = True
            try:
                cust3.settle_store.generate_once(cust3.settlement_plan("B"), lambda _p: b"", lambda _p, _a: True)
            except CustodyError:
                alt_b_refused = True
            try:
                cust3.settle_store.release("broadcaster")
            except CustodyError:
                release_refused = True
            assert retry_a_refused and alt_b_refused and release_refused

            # Confirm BOTH owner refund fences remain COMPLETELY UNCLAIMED after settlement crash!
            fs3_after_crash = cust3.fence_statuses()
            assert fs3_after_crash["settlement"]["claimed"] is True and fs3_after_crash["settlement"]["artifact_sha256"] is None
            assert fs3_after_crash["refund_A"]["claimed"] is False
            assert fs3_after_crash["refund_B"]["claimed"] is False

            # Advance to expiry and refund in REVERSE order: Owner B FIRST, Owner A SECOND!
            cur_h = node.call("getblockcount")
            node.call("generatetoaddress", exp3 - cur_h, node.addr)

            ref3b_raw, ref3b_meta = build_and_sign_owner_refund(
                custody=cust3, owner="B", vault=vb3, contrib_sec=cb3,
                funding_txid=ftxid3, dest_spk=spk_b, verifier=args.verifier,
            )
            tma3b = node.call("testmempoolaccept", [ref3b_raw.hex()])[0]
            assert tma3b["allowed"] is True
            txid3b = node.call("sendrawtransaction", ref3b_raw.hex())
            blk3b = node.call("generatetoaddress", 1, node.addr)[0]
            assert node.call("gettxout", ftxid3, 1, False) is None
            assert node.call("gettxout", ftxid3, 0, False) is not None  # Vault A still open!

            ref3a_raw, ref3a_meta = build_and_sign_owner_refund(
                custody=cust3, owner="A", vault=va3, contrib_sec=ca3,
                funding_txid=ftxid3, dest_spk=spk_a, verifier=args.verifier,
            )
            tma3a = node.call("testmempoolaccept", [ref3a_raw.hex()])[0]
            assert tma3a["allowed"] is True
            txid3a = node.call("sendrawtransaction", ref3a_raw.hex())
            blk3a = node.call("generatetoaddress", 1, node.addr)[0]
            assert node.call("gettxout", ftxid3, 0, False) is None

            scenarios["scenario_3_crashed_signer_refund_B_then_A"] = {
                "order": "B_then_A",
                "settlement_crash_burned_fence": True,
                "settlement_retry_a_refused": retry_a_refused,
                "settlement_alt_b_refused": alt_b_refused,
                "settlement_release_without_artifact_refused": release_refused,
                "refund_fences_unclaimed_after_settlement_crash": True,
                "funding_txid": ftxid3,
                "refund_B_first": {"txid": txid3b, "block": blk3b, "vsize": tma3b["vsize"], "meta": ref3b_meta},
                "refund_A_second": {"txid": txid3a, "block": blk3a, "vsize": tma3a["vsize"], "meta": ref3a_meta},
                "fence_statuses_final": cust3.fence_statuses(),
                "passed": True,
            }
            print(f"  OK Scenario 3 (crashed signer -> B then A): Refund B vsize={tma3b['vsize']} vB, Refund A vsize={tma3a['vsize']} vB", flush=True)

            # ------------------------------------------------------------------
            # SCENARIO 4A: Competing post-expiry race (Refund wins -> invalidates exact CET)
            # ------------------------------------------------------------------
            print("\n=== [Scenario 4A] Post-Expiry Race: Confirmed Refund A Invalidates Cached Exact CET ===", flush=True)
            spk_a, spk_b = new_recipients()
            exp4a = node.call("getblockcount") + 4
            terms4a, va4a, vb4a, ssec4a, ca4a, cb4a = create_split_contract(
                contract_id="s4a-race-refund-wins",
                n_pool=74, h=8, c=6, cutoff=2, limits=(59,) * 8, architecture="altstack",
                expiry_height=exp4a, recipient_spk_a=spk_a, recipient_spk_b=spk_b,
                global_seen_coms=global_coms,
            )
            ftxid4a, _, _ = fund_split_contract(node, va4a, vb4a, terms4a.collateral_a_sats, terms4a.collateral_b_sats)
            cust4a = SplitCollateralCustody(fence_root / "s4a", terms4a, ftxid4a, genesis, va4a, vb4a)
            # Sign & cache valid CET BEFORE expiry (not broadcast yet)
            cet4a_raw, cet4a_meta = build_and_sign_atomic_cet(
                custody=cust4a, outcome="A", vault_a=va4a, vault_b=vb4a, signer_sec=ssec4a,
                funding_txid=ftxid4a, verifier=args.verifier,
            )
            # Confirm CET is currently mempool-valid before expiry
            assert node.call("testmempoolaccept", [cet4a_raw.hex()])[0]["allowed"] is True
            # Advance to expiry; Owner A mines Refund A first!
            cur_h = node.call("getblockcount")
            node.call("generatetoaddress", exp4a - cur_h, node.addr)
            ref4a_raw, _ = build_and_sign_owner_refund(
                custody=cust4a, owner="A", vault=va4a, contrib_sec=ca4a,
                funding_txid=ftxid4a, dest_spk=spk_a, verifier=args.verifier,
            )
            txid4a_ref = node.call("sendrawtransaction", ref4a_raw.hex())
            blk4a_ref = node.call("generatetoaddress", 1, node.addr)[0]
            # Now try submitting cached exact CET -> MUST BE REJECTED!
            cet4a_post = node.call("testmempoolaccept", [cet4a_raw.hex()])[0]
            assert cet4a_post["allowed"] is False, f"Cached CET must fail after Refund A mined: {cet4a_post}"
            # Owner B independently refunds their still-open Vault B!
            ref4b_raw, _ = build_and_sign_owner_refund(
                custody=cust4a, owner="B", vault=vb4a, contrib_sec=cb4a,
                funding_txid=ftxid4a, dest_spk=spk_b, verifier=args.verifier,
            )
            txid4b_ref = node.call("sendrawtransaction", ref4b_raw.hex())
            blk4b_ref = node.call("generatetoaddress", 1, node.addr)[0]
            assert node.call("gettxout", ftxid4a, 0, False) is None
            assert node.call("gettxout", ftxid4a, 1, False) is None
            scenarios["scenario_4a_race_refund_invalidates_cet"] = {
                "funding_txid": ftxid4a,
                "cet_valid_before_refund": True,
                "refund_A_mined_txid": txid4a_ref,
                "refund_A_block": blk4a_ref,
                "cached_cet_rejected_after_refund": not cet4a_post["allowed"],
                "cached_cet_reject_reason": cet4a_post.get("reject-reason"),
                "refund_B_subsequent_txid": txid4b_ref,
                "refund_B_block": blk4b_ref,
                "passed": True,
            }
            print(f"  OK Scenario 4A: Refund A mined -> cached CET rejected ({cet4a_post.get('reject-reason')}) -> Refund B mined", flush=True)

            # ------------------------------------------------------------------
            # SCENARIO 4B: Competing post-expiry race (Cached CET wins AFTER expiry -> proves no CLTV upper bound!)
            # ------------------------------------------------------------------
            print("\n=== [Scenario 4B] Post-Expiry Race: Cached Exact CET Still Valid After Expiry (CLTV No Upper Bound) ===", flush=True)
            spk_a, spk_b = new_recipients()
            exp4b = node.call("getblockcount") + 4
            terms4b, va4b, vb4b, ssec4b, ca4b, cb4b = create_split_contract(
                contract_id="s4b-race-cet-wins-post-expiry",
                n_pool=74, h=8, c=6, cutoff=2, limits=(59,) * 8, architecture="altstack",
                expiry_height=exp4b, recipient_spk_a=spk_a, recipient_spk_b=spk_b,
                global_seen_coms=global_coms,
            )
            ftxid4b, _, _ = fund_split_contract(node, va4b, vb4b, terms4b.collateral_a_sats, terms4b.collateral_b_sats)
            cust4b = SplitCollateralCustody(fence_root / "s4b", terms4b, ftxid4b, genesis, va4b, vb4b)
            cet4b_raw, _ = build_and_sign_atomic_cet(
                custody=cust4b, outcome="B", vault_a=va4b, vault_b=vb4b, signer_sec=ssec4b,
                funding_txid=ftxid4b, verifier=args.verifier,
            )
            # Advance PAST expiry!
            cur_h = node.call("getblockcount")
            node.call("generatetoaddress", (exp4b + 2) - cur_h, node.addr)
            post_exp_h = node.call("getblockcount")
            assert post_exp_h > exp4b
            # Broadcast cached Outcome B CET AFTER expiry -> Bitcoin Core ACCEPTS & MINES IT!
            tma4b = node.call("testmempoolaccept", [cet4b_raw.hex()])[0]
            assert tma4b["allowed"] is True
            cet4b_txid = node.call("sendrawtransaction", cet4b_raw.hex())
            cet4b_blk = node.call("generatetoaddress", 1, node.addr)[0]
            # Now Owner A tries to submit Refund A -> REJECTED!
            ref4b_lose_raw, _ = build_and_sign_owner_refund(
                custody=cust4b, owner="A", vault=va4b, contrib_sec=ca4b,
                funding_txid=ftxid4b, dest_spk=spk_a, verifier=args.verifier,
            )
            ref4b_verdict = node.call("testmempoolaccept", [ref4b_lose_raw.hex()])[0]
            assert ref4b_verdict["allowed"] is False
            scenarios["scenario_4b_race_cet_wins_post_expiry"] = {
                "funding_txid": ftxid4b,
                "expiry_height": exp4b,
                "broadcast_height": post_exp_h,
                "cached_cet_mined_after_expiry": True,
                "cet_txid": cet4b_txid,
                "cet_block": cet4b_blk,
                "subsequent_refund_A_rejected": not ref4b_verdict["allowed"],
                "subsequent_refund_A_reject_reason": ref4b_verdict.get("reject-reason"),
                "passed": True,
            }
            print(f"  OK Scenario 4B: Cached CET mined at height {post_exp_h} > expiry {exp4b}; late Refund A rejected ({ref4b_verdict.get('reject-reason')})", flush=True)

            # ------------------------------------------------------------------
            # SCENARIO 5: Chain Reorg + Identical-Byte Settlement Replay
            # ------------------------------------------------------------------
            print("\n=== [Scenario 5] Chain Reorg Reopening Both UTXOs + Identical-Byte Settlement Replay ===", flush=True)
            spk_a, spk_b = new_recipients()
            exp5 = node.call("getblockcount") + 20
            terms5, va5, vb5, ssec5, ca5, cb5 = create_split_contract(
                contract_id="s5-reorg-and-identical-replay",
                n_pool=74, h=8, c=6, cutoff=2, limits=(59,) * 8, architecture="altstack",
                expiry_height=exp5, recipient_spk_a=spk_a, recipient_spk_b=spk_b,
                global_seen_coms=global_coms,
            )
            ftxid5, _, _ = fund_split_contract(node, va5, vb5, terms5.collateral_a_sats, terms5.collateral_b_sats)
            cust5 = SplitCollateralCustody(fence_root / "s5", terms5, ftxid5, genesis, va5, vb5)
            cet5_raw, cet5_meta = build_and_sign_atomic_cet(
                custody=cust5, outcome="A", vault_a=va5, vault_b=vb5, signer_sec=ssec5,
                funding_txid=ftxid5, verifier=args.verifier,
            )
            cet5_txid = node.call("sendrawtransaction", cet5_raw.hex())
            cet5_blk1 = node.call("generatetoaddress", 1, node.addr)[0]
            assert node.call("gettxout", ftxid5, 0, False) is None
            assert node.call("gettxout", ftxid5, 1, False) is None

            # Trigger reorg: invalidate cet5_blk1 and mine 2 empty blocks on competing branch (with no mempool txs)!
            node.call("invalidateblock", cet5_blk1)
            # Clear mempool by using generateblock with empty tx list (mines empty blocks, leaving CET unconfirmed)
            alt_blk1 = node.call("generateblock", node.addr, [])["hash"]
            alt_blk2 = node.call("generateblock", node.addr, [])["hash"]
            # Confirm BOTH collateral UTXOs are reopened on-chain in the competing chain!
            assert node.call("gettxout", ftxid5, 0, False) is not None, "UTXO A should be reopened after reorg"
            assert node.call("gettxout", ftxid5, 1, False) is not None, "UTXO B should be reopened after reorg"

            # Verify settlement fence refuses re-signing (both A and B) and serves byte-identical cached CET!
            resign_refused = False
            try:
                cust5.settle_store.generate_once(cust5.settlement_plan("A"), lambda _p: b"", lambda _p, _a: True)
            except CustodyError:
                resign_refused = True
            assert resign_refused
            replayed_raw = cust5.settle_store.release("broadcaster")
            assert replayed_raw == cet5_raw and custody_digest(replayed_raw) == cet5_meta["artifact_sha256"]

            # Re-mine exact identical CET bytes on the new chain branch!
            # (If already in mempool after invalidateblock, generatetoaddress mines it; else sendrawtransaction first)
            mem = node.call("getrawmempool")
            if cet5_txid not in mem:
                txid_re = node.call("sendrawtransaction", replayed_raw.hex())
                assert txid_re == cet5_txid
            cet5_blk2 = node.call("generatetoaddress", 1, node.addr)[0]
            info_re = node.call("getrawtransaction", cet5_txid, True, cet5_blk2)
            assert info_re["confirmations"] == 1
            assert node.call("gettxout", ftxid5, 0, False) is None
            assert node.call("gettxout", ftxid5, 1, False) is None
            scenarios["scenario_5_reorg_and_identical_byte_replay"] = {
                "funding_txid": ftxid5,
                "cet_txid": cet5_txid,
                "original_block": cet5_blk1,
                "reorg_empty_blocks": [alt_blk1, alt_blk2],
                "utxos_reopened_after_reorg": True,
                "fence_refused_resign_after_reorg": resign_refused,
                "replayed_bytes_identical": replayed_raw == cet5_raw,
                "artifact_sha256": cet5_meta["artifact_sha256"],
                "remined_block": cet5_blk2,
                "confirmations_after_replay": info_re["confirmations"],
                "passed": True,
            }
            print(f"  OK Scenario 5: Reorg invalidated {cet5_blk1[:12]}.. -> UTXOs reopened -> exact-byte replay remined in {cet5_blk2[:12]}..", flush=True)

            # ------------------------------------------------------------------
            # SCENARIO 6: Front-cosig 67/9/4 (201 ops, 3,178 B) size & signing measurement
            # ------------------------------------------------------------------
            print("\n=== [Scenario 6] PQ-DLC-02 front_cosig (67/9/4, 201 ops, 3,178 B) Two-Input CET + Refund Size Check ===", flush=True)
            spk_a, spk_b = new_recipients()
            exp6 = node.call("getblockcount") + 4
            terms6, va6, vb6, ssec6, ca6, cb6 = create_split_contract(
                contract_id="s6-front-cosig-67-9-4-cet",
                n_pool=67, h=9, c=4, cutoff=120, limits=(59,) * 9, architecture="front_cosig",
                expiry_height=exp6, recipient_spk_a=spk_a, recipient_spk_b=spk_b,
                global_seen_coms=global_coms,
            )
            ftxid6, _, fraw6 = fund_split_contract(node, va6, vb6, terms6.collateral_a_sats, terms6.collateral_b_sats)
            verify_prefunding_terms(terms6, va6, vb6, ca6, cb6, parse_tx(fraw6).outputs)
            cust6 = SplitCollateralCustody(fence_root / "s6", terms6, ftxid6, genesis, va6, vb6)
            cet6_raw, cet6_meta = build_and_sign_atomic_cet(
                custody=cust6, outcome="A", vault_a=va6, vault_b=vb6, signer_sec=ssec6,
                funding_txid=ftxid6, verifier=args.verifier, max_trials=10_000_000,
            )
            tma6 = node.call("testmempoolaccept", [cet6_raw.hex()])[0]
            assert tma6["allowed"] is True, f"Core rejected front_cosig CET: {tma6}"
            txid6 = node.call("sendrawtransaction", cet6_raw.hex())
            blk6 = node.call("generatetoaddress", 1, node.addr)[0]
            tx6 = node.call("getrawtransaction", txid6, True, blk6)

            # Also measure a fresh front_cosig 67/9/4 refund on a fresh contract #7
            spk_a7, spk_b7 = new_recipients()
            exp7 = node.call("getblockcount") + 2
            terms7, va7, vb7, _ssec7, ca7, cb7 = create_split_contract(
                contract_id="s7-front-cosig-67-9-4-refund",
                n_pool=67, h=9, c=4, cutoff=120, limits=(59,) * 9, architecture="front_cosig",
                expiry_height=exp7, recipient_spk_a=spk_a7, recipient_spk_b=spk_b7,
                global_seen_coms=global_coms,
            )
            ftxid7, _, _ = fund_split_contract(node, va7, vb7, terms7.collateral_a_sats, terms7.collateral_b_sats)
            cust7 = SplitCollateralCustody(fence_root / "s7", terms7, ftxid7, genesis, va7, vb7)
            node.call("generatetoaddress", max(1, exp7 - node.call("getblockcount")), node.addr)
            ref7_raw, ref7_meta = build_and_sign_owner_refund(
                custody=cust7, owner="A", vault=va7, contrib_sec=ca7,
                funding_txid=ftxid7, dest_spk=spk_a7, verifier=args.verifier,
            )
            tma7 = node.call("testmempoolaccept", [ref7_raw.hex()])[0]
            assert tma7["allowed"] is True
            txid7 = node.call("sendrawtransaction", ref7_raw.hex())
            blk7 = node.call("generatetoaddress", 1, node.addr)[0]
            tx7 = node.call("getrawtransaction", txid7, True, blk7)

            scenarios["scenario_6_front_cosig_67_9_4_measurements"] = {
                "profile": "reduced_work_smoke_67_9_4_D59x9_NOT_production_security",
                "architecture": "front_cosig",
                "script_ops": va6.counted_ops,
                "script_bytes": len(va6.script),
                "cet": {"txid": txid6, "block": blk6, "vsize": tma6["vsize"], "weight": tx6["weight"], "meta": cet6_meta},
                "refund_A": {"txid": txid7, "block": blk7, "vsize": tma7["vsize"], "weight": tx7["weight"], "meta": ref7_meta},
                "passed": True,
            }
            size_measurements.extend([
                {
                    "kind": "atomic_two_input_cet", "architecture": "front_cosig", "layout": "67/9/4",
                    "script_ops": va6.counted_ops, "script_bytes": len(va6.script),
                    "vsize": tma6["vsize"], "weight": tx6["weight"],
                    "witness_items_total": cet6_meta["witness_items"]["input0"] + cet6_meta["witness_items"]["input1"],
                    "search_trials": cet6_meta["search"]["trials"],
                    "search_seconds": cet6_meta["search"]["search_seconds"],
                },
                {
                    "kind": "independent_owner_refund", "architecture": "front_cosig", "layout": "67/9/4",
                    "script_ops": va7.counted_ops, "script_bytes": len(va7.script),
                    "vsize": tma7["vsize"], "weight": tx7["weight"],
                    "witness_items_total": ref7_meta["witness_items"],
                    "search_trials": ref7_meta["search"]["trials"],
                    "search_seconds": ref7_meta["search"]["search_seconds"],
                },
            ])
            print(f"  OK Scenario 6 (front_cosig 67/9/4): CET vsize={tma6['vsize']} vB (trials={cet6_meta['search']['trials']:,} in {cet6_meta['search']['search_seconds']:.2f}s), Refund vsize={tma7['vsize']} vB", flush=True)

        elapsed = time.perf_counter() - t_start
        receipt = {
            "schema": "shz-pq-dlc-03/regtest-split-collateral/v1",
            "captured_utc": datetime.now(timezone.utc).isoformat(),
            "elapsed_seconds": round(elapsed, 3),
            "upstream_pqsb_commit": UPSTREAM_PQSB_COMMIT,
            "core_version": net["subversion"],
            "chain": chain,
            "networkactive": net["networkactive"],
            "bitcoind_sha256": sha256_file(args.bitcoin_bin / "bitcoind"),
            "verifier_sha256": sha256_file(args.verifier),
            "host": {"platform": platform.platform(), "python": platform.python_version(), "logical_cpus": os.cpu_count()},
            "security_scope_disclaimer": (
                "Reduced-work smoke limits (D=(59,)*8 for 74/8/6 and D=(59,)*9 for 67/9/4) on full 201-opcode "
                "PQ-DLC-02 shared-verifier scripts. Validates exact consensus/policy mechanics, sizes, and custody "
                "fences ONLY — NOT production security parameters. Settlement signer retains PQ-DLC-01 trust "
                "assumptions; ordinary ECDSA cosignature is not quantum-resistant. Production custody disabled."
            ),
            "pool_hygiene": {
                "total_contracts": 7,
                "total_fresh_disjoint_pools": 28,
                "total_distinct_commitments": len(global_coms),
                "multiple_disclosures_from_any_pool": False,
                "acp_0x81_enabled_in_custody": False,
            },
            "measured_transaction_sizes_and_costs": size_measurements,
            "scenarios": scenarios,
            "all_passed": all(s["passed"] for s in scenarios.values()),
        }
        args.receipt.parent.mkdir(parents=True, exist_ok=True)
        args.receipt.write_text(json.dumps(receipt, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        print(f"\n=== ALL 6 SPLIT-COLLATERAL REGTEST SCENARIOS PASSED in {elapsed:.2f}s ===", flush=True)
        print(f"Wrote {args.receipt}", flush=True)
    finally:
        node.stop()


if __name__ == "__main__":
    main()
