#!/usr/bin/env python3
"""PQ-DLC-05 Live Isolated Bitcoin Core v31.1.0 Regtest & libbitcoinconsensus Validation Suite.

Covers Phases 1, 2, and 3 end-to-end on isolated stock Bitcoin Core v31.1.0 regtest with
fresh synthetic disjoint commitment pools (ZERO trusted settlement service, ZERO pool reuse,
ZERO multi-disclosure, ordinary SIGHASH_ALL only, production custody disabled):

  Stage A — Standalone 3-of-4 Oracle Gate (`16` ops, `149` B + `OP_1`):
    - Exhaustive 16-mask truth table (`0..15`) on live Core v31.1.0 mempool + `libbitcoinconsensus`.
    - Wrong-order, wrong-outcome, and wrong-event preimages rejected.
    - `0xab`-poisoned hash test proving `parse_script_opcodes` never misparses pushed `0xab` bytes.

  Stage B — Phase 1 & 2 Full Integrated `66/8/4` Front-Cosig Oracle-Gated Script (`201` ops, `3,261` B):
    - Scenario 1: Outcome A (`R_B = 42,500` claimed by Beneficiary A with 3-of-4 `H_A`, `R_A = 42,500`
      independently refunded by A after expiry; `0` settlement service; full BIP143 & upstream
      `CODESEPARATOR` verification; all negative oracle/payout/selector/amount/CLTV controls).
    - Scenario 2: Outcome B (mirror direction — Beneficiary B claims `R_A`, independently refunds `R_B`).
    - Scenario 3: All remaining accepting quorum subsets `(0,1,3)`, `(0,2,3)`, `(1,2,3)`, `(0,1,2,3)`
      each on a SEPARATE fresh disjoint `66/8/4` vault (zero multi-disclosure!).
    - Scenario 4: Oracle outage (zero preimages released) -> both owners independently refund after expiry.
    - Scenario 5: Oracle anti-equivocation + faulty 2-equivocator negative case demonstrating why `<= 1`
      equivocator is required to prevent opposing simultaneous spends.
    - Scenario 6: Competing post-expiry spends (6A Refund wins -> invalidates cached settlement;
      6B Cached settlement wins after expiry; 6C Chain reorg + byte-identical replay via local trader fence).
    - Scenario 7: Optional Settlement Maturity CLTV (`71/7/6`, `+2` ops, `201` ops, `3,477` B) blocking
      early settlement even if oracles release preimages before maturity.

  Stage C — Phase 3 Immediate Collateral Recovery (`Design 3C: Shared 20-op Oracle Gate + Shared Owner Pool`):
    - Validates ALL THREE authorization conditions live on Core v31.1.0 for BOTH optimal layouts
      (`71/7/4`, `201` ops, `3,599` B old-model optimum; and `49/7/6`, `201` ops, `2,685` B exact 80b optimum):
      1. Opposing trader wins -> beneficiary-controlled PQSB spend (`sel=1, is_oracle=1`).
      2. Original owner wins -> IMMEDIATE owner-controlled PQSB recovery BEFORE expiry (`sel=0, is_oracle=1`,
         `nLockTime=0`, ZERO CLTV wait!), verifying local single-pool fence blocks any later refund
         (strict one-disclosure compatibility!) + cross-branch selector substitution rejected!
      3. Oracle unavailable -> timelocked owner refund after expiry (`is_oracle=0`, zero oracle slots!).

Reduced-work smoke limits (`D=(59,)*h`) validate exact consensus, relay policy, witness shapes,
BIP143 digests, sizes, fees, and local fences ONLY — NOT production PQSB security levels.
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
import secrets
import sys
import tempfile
import time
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

from custody import CustodyError, digest as custody_digest
import oracle_tranche as ot
import oracle_tranche_script as ots
from run_reference import free_port
import split_collateral as sc

COIN = Decimal(100_000_000)
DEFAULT_BITCOIN_BIN = Path(os.path.expanduser("~/shz-char02-core/bitcoin-31.1/bin"))


def btc_str(s: int) -> str:
    return f"{Decimal(s) / COIN:.8f}"


def sats(val) -> int:
    exact = Decimal(str(val)) * COIN
    if exact != exact.to_integral_value():
        raise ValueError(f"Non-integral BTC amount: {val!r}")
    return int(exact)


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def fresh_p2wsh_dest(tag: str) -> bytes:
    return b"\x00\x20" + hashlib.sha256(f"pq-dlc-05-dest-{tag}-{secrets.token_hex(8)}".encode()).digest()


def fund_outputs(node, spk_amounts: list[tuple[bytes, int]]) -> tuple[str, str]:
    from qsb2.tx import parse_tx

    outs_rpc = []
    for spk, amt in spk_amounts:
        addr = node.call("decodescript", spk.hex())["address"]
        outs_rpc.append({addr: btc_str(amt)})
    raw_unsig = node.call("createrawtransaction", [], outs_rpc)
    funded = node.call("fundrawtransaction", raw_unsig, {"changePosition": len(spk_amounts)})
    signed = node.call("signrawtransactionwithwallet", funded["hex"])
    assert signed["complete"]
    ftx = parse_tx(bytes.fromhex(signed["hex"]))
    for i, (spk, amt) in enumerate(spk_amounts):
        assert ftx.outputs[i] == (amt, spk), f"Funding output {i} mismatch"
    ftxid = node.call("sendrawtransaction", signed["hex"])
    blk = node.call("generatetoaddress", 1, node.addr)[0]
    info = node.call("getrawtransaction", ftxid, True, blk)
    assert info["confirmations"] == 1
    return ftxid, blk


def mine_and_verify(node, raw: bytes) -> dict[str, Any]:
    tma = node.call("testmempoolaccept", [raw.hex()])[0]
    assert tma["allowed"] is True, f"Core mempool rejected tx: {tma}"
    txid = node.call("sendrawtransaction", raw.hex())
    blk = node.call("generatetoaddress", 1, node.addr)[0]
    info = node.call("getrawtransaction", txid, True, blk)
    assert info["confirmations"] == 1
    return {
        "txid": txid,
        "block": blk,
        "vsize": info["vsize"],
        "weight": info["weight"],
        "raw_bytes": len(raw),
        "fee_sats": sats(tma["fees"]["base"]),
        "feerate_sat_vb": round(sats(tma["fees"]["base"]) / info["vsize"], 4),
        "mempool_allowed": True,
        "confirmations": info["confirmations"],
        "output_sats": sats(info["vout"][0]["value"]),
    }


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--pqsb-app", type=Path, default=sc.DEFAULT_PQSB_APP)
    ap.add_argument("--bitcoin-bin", type=Path, default=DEFAULT_BITCOIN_BIN)
    ap.add_argument("--verifier", type=Path, default=sc.DEFAULT_VERIFIER)
    ap.add_argument("--receipt", type=Path, default=HERE / "receipts" / "regtest_oracle_tranche.json")
    args = ap.parse_args()

    t_start = time.perf_counter()
    sc.ensure_pqsb_on_path(args.pqsb_app)
    os.environ["BITCOIN_BIN"] = str(args.bitcoin_bin.resolve())

    from qsb2 import ecc
    from qsb2.check import Node
    from qsb2.tx import Input, Tx, parse_tx

    with tempfile.TemporaryDirectory(prefix="pqdlc05-work-") as work_str:
        fence_root = Path(work_str) / "trader_fences"
        fence_root.mkdir()

        port = free_port()
        node = Node(port=port, extra=("-networkactive=0", "-connect=0", "-dnsseed=0", "-discover=0", "-txindex=1"))

        global_coms: set[bytes] = set()
        total_pools = 0
        scenarios: dict[str, Any] = {}
        size_measurements: list[dict[str, Any]] = []

        try:
            net = node.call("getnetworkinfo")
            chain = node.call("getblockchaininfo")["chain"]
            genesis = node.call("getblockhash", 0)
            mempool_info = node.call("getmempoolinfo")
            assert chain == "regtest" and net["networkactive"] is False and net["connections"] == 0
            print(f"=== Core {net['subversion']} isolated regtest started (minrelaytxfee={mempool_info['minrelaytxfee']}) ===", flush=True)

            # ------------------------------------------------------------------
            # STAGE A: Standalone 3-of-4 Oracle Gate (16 masks + wrong order/outcome/event + 0xab poison)
            # ------------------------------------------------------------------
            print("\n=== [Stage A] Standalone 3-of-4 Oracle Gate Truth Table on Live Core 31.1 + libbitcoinconsensus ===", flush=True)
            ora_toy = ots.IndependentHashOracles("standalone-toy-event")
            ora_other_evt = ots.IndependentHashOracles("other-event")
            toy_script = ots.build_standalone_oracle_gate_script(ora_toy.hashes_a)
            toy_parsed = ots.parse_script_opcodes(toy_script)
            assert toy_parsed["counted_ops"] == 16 and len(toy_script) == 150  # 149-byte gate + 1-byte OP_1
            toy_spk = sc.p2wsh_spk(toy_script)
            toy_ftx, _ = fund_outputs(node, [(toy_spk, 10_000)])
            toy_dest = fresh_p2wsh_dest("toy")

            mask_results: dict[str, dict[str, Any]] = {}
            accepted_raw = None
            for mask in range(16):
                slots = [ora_toy._secrets_a[i] if (mask >> i) & 1 else b"" for i in range(4)]
                tx = Tx(2, 0)
                tx.inputs.append(Input(toy_ftx, 0, sequence=0xFFFFFFFE))
                tx.outputs.append((9_000, toy_dest))
                tx.inputs[0].witness = slots + [toy_script]
                raw = tx.serialize()
                ok_cons = sc.verify_consensus_input(args.verifier, raw.hex(), toy_spk, 10_000, 0)
                tma = node.call("testmempoolaccept", [raw.hex()])[0]
                expected = mask.bit_count() >= 3
                assert ok_cons is expected and tma["allowed"] is expected, f"Mask {mask:04b} mismatch: cons={ok_cons}, core={tma}"
                mask_results[f"{mask:04b}"] = {
                    "valid_count": mask.bit_count(),
                    "consensus_ok": ok_cons,
                    "core_mempool_allowed": tma["allowed"],
                }
                if mask == 0b0111:
                    accepted_raw = raw

            # Negative controls on standalone gate: reversed order, wrong outcome (B), wrong event
            neg_toy: dict[str, bool] = {}
            for label, bad_slots in (
                ("swapped_order_rejected", list(reversed(ora_toy._secrets_a))),
                ("wrong_outcome_B_rejected", list(ora_toy._secrets_b)),
                ("wrong_event_rejected", list(ora_other_evt._secrets_a)),
            ):
                tx = Tx(2, 0)
                tx.inputs.append(Input(toy_ftx, 0, sequence=0xFFFFFFFE))
                tx.outputs.append((9_000, toy_dest))
                tx.inputs[0].witness = bad_slots + [toy_script]
                raw = tx.serialize()
                ok_c = sc.verify_consensus_input(args.verifier, raw.hex(), toy_spk, 10_000, 0)
                ok_m = node.call("testmempoolaccept", [raw.hex()])[0]["allowed"]
                assert not ok_c and not ok_m
                neg_toy[label] = True

            # Mine mask 0111 on Core 31.1
            assert accepted_raw is not None
            toy_mined = mine_and_verify(node, accepted_raw)

            # 0xab-poisoned hash parser proof: 32 bytes of 0xab inside push payload MUST NOT be counted as OP_CODESEPARATOR!
            poison_hashes = [b"\xab" * 32, b"\xab" * 31 + b"\x01", b"\xab" * 31 + b"\x02", b"\xab" * 31 + b"\x03"]
            poison_gate = ots.build_standalone_oracle_gate_script(poison_hashes)
            poison_parsed = ots.parse_script_opcodes(poison_gate)
            assert poison_parsed["codesep_offsets"] == [] and poison_parsed["push_0xab_bytes"] == 125 and poison_parsed["counted_ops"] == 16

            scenarios["stage_a_standalone_oracle_gate_16_masks"] = {
                "passed": True,
                "gate_ops": 16,
                "gate_bytes": 149,
                "toy_script_bytes_with_OP_1": len(toy_script),
                "all_16_masks_verified_consensus_and_core": True,
                "accepting_masks_count": sum(1 for v in mask_results.values() if v["core_mempool_allowed"]),
                "rejecting_masks_count": sum(1 for v in mask_results.values() if not v["core_mempool_allowed"]),
                "negative_controls": neg_toy,
                "push_0xab_poison_test_passed": True,
                "mined_mask_0111": toy_mined,
            }
            print(f"  OK Stage A: 16/16 masks exact match (5 accepted, 11 rejected) on libbitcoinconsensus + Core 31.1; 0xab poison test passed", flush=True)

            # Helper for building a fresh symmetric binary tranche contract (Phase 1 or Phase 3)
            def build_tranche_contract(
                *,
                label: str,
                n_pool: int = 66,
                h: int = 8,
                c: int = 4,
                cutoff: int = 24,
                limits: tuple[int, ...] = (59,) * 8,
                mode: str = "direct_gated",
                risk_a: int = 42_500,
                risk_b: int = 42_500,
                expiry_offset: int = 6,
                maturity_offset: int | None = None,
            ):
                nonlocal total_pools
                cur_h = node.call("getblockcount")
                expiry = cur_h + expiry_offset
                maturity = (cur_h + maturity_offset) if maturity_offset is not None else None
                oracles = ots.IndependentHashOracles(f"evt-{label}")
                ring_a, ring_b = ots.generate_four_disjoint_pools(
                    n_pool=n_pool, c=c, cutoff=cutoff, limits=limits, global_seen_coms=global_coms
                )
                total_pools += 4

                # Vault R_A: owner=A (own_owner_pool), beneficiary=B (opposing_settle_pool), gated by H_B (+ H_A in Phase 3)
                vault_a = ots.OracleTrancheVault(
                    owner="A", beneficiary="B",
                    coms_settle=ring_b.opposing_settle_pool.lock.coms, pub_settle=ring_b.opposing_settle_pool.lock.pub,
                    coms_owner=ring_a.own_owner_pool.lock.coms, pub_owner=ring_a.own_owner_pool.lock.pub,
                    oracle_hashes_settle=oracles.hashes_b,
                    oracle_hashes_recover=(oracles.hashes_a if mode != "direct_gated" else None),
                    limits=limits, k=c, expiry=expiry, mode=mode, maturity_cltv=maturity,
                )
                # Vault R_B: owner=B (own_owner_pool), beneficiary=A (opposing_settle_pool), gated by H_A (+ H_B in Phase 3)
                vault_b = ots.OracleTrancheVault(
                    owner="B", beneficiary="A",
                    coms_settle=ring_a.opposing_settle_pool.lock.coms, pub_settle=ring_a.opposing_settle_pool.lock.pub,
                    coms_owner=ring_b.own_owner_pool.lock.coms, pub_owner=ring_b.own_owner_pool.lock.pub,
                    oracle_hashes_settle=oracles.hashes_a,
                    oracle_hashes_recover=(oracles.hashes_b if mode != "direct_gated" else None),
                    limits=limits, k=c, expiry=expiry, mode=mode, maturity_cltv=maturity,
                )
                assert vault_a.cross_check_upstream_separators() and vault_b.cross_check_upstream_separators()
                ftxid, fblk = fund_outputs(node, [(vault_a.spk, risk_a), (vault_b.spk, risk_b)])
                store_a = ots.TraderLocalStore(
                    root_dir=fence_root, trader="A", contract_label=label, funding_txid=ftxid,
                    own_vout=0, opposing_vout=1, own_vault=vault_a, opposing_vault=vault_b, chain_genesis=genesis,
                )
                store_b = ots.TraderLocalStore(
                    root_dir=fence_root, trader="B", contract_label=label, funding_txid=ftxid,
                    own_vout=1, opposing_vout=0, own_vault=vault_b, opposing_vault=vault_a, chain_genesis=genesis,
                )
                return oracles, ring_a, ring_b, vault_a, vault_b, store_a, store_b, ftxid, expiry, maturity

            # ------------------------------------------------------------------
            # STAGE B — SCENARIO 1: Phase 1 Direct Gated 66/8/4 — Outcome A + All Negative Controls
            # ------------------------------------------------------------------
            print("\n=== [Scenario 1] Phase 1 Direct Oracle-Gated 66/8/4: Outcome A + Negative Controls (No Service) ===", flush=True)
            o1, ra1, rb1, va1, vb1, sa1, sb1, ftx1, exp1, _ = build_tranche_contract(label="s1_phase1_outcome_A")
            assert vb1.counted_ops == 201 and len(vb1.script) <= 3600

            # Oracles release 3-of-4 Outcome A preimages (0, 1, 2) ONLY
            slots1_a = o1.release_quorum_witness_slots("A", (0, 1, 2))
            dest_a1 = fresh_p2wsh_dest("s1-A")
            settle1_raw, settle1_meta = ots.sign_tranche_spend(
                store=sa1.settle_store, vault=vb1, branch="settle", pool=ra1.opposing_settle_pool,
                funding_txid=ftx1, vout=1, amount_sats=42_500, dest_spk=dest_a1, fee_sats=1_250,
                locktime=0, verifier=args.verifier, oracle_slots=slots1_a,
            )
            assert settle1_meta["witness_items"] == 51 and settle1_meta["bip143_parity"]["all_exact_match"]

            # Comprehensive consensus negative controls on the REAL 66/8/4 settlement transaction!
            neg1: dict[str, bool] = {}
            for bad_label, bad_slots in (
                ("zero_preimages_rejected", [b"", b"", b"", b""]),
                ("one_preimage_rejected", [slots1_a[0], b"", b"", b""]),
                ("two_preimages_rejected", [slots1_a[0], slots1_a[1], b"", b""]),
                ("swapped_preimage_order_rejected", [slots1_a[1], slots1_a[0], slots1_a[2], b""]),
                ("wrong_outcome_B_preimages_rejected", list(o1._secrets_b)),
                ("wrong_event_preimages_rejected", list(ora_other_evt._secrets_a)),
            ):
                bad_tx = parse_tx(settle1_raw)
                # Oracle slots sit at witness[-6:-2] (directly below [b"\x01", script])
                bad_tx.inputs[0].witness[-6:-2] = bad_slots
                neg1[bad_label] = not sc.verify_consensus_input(args.verifier, bad_tx.serialize().hex(), vb1.spk, 42_500, 0)

            # Payout mutation (-1 sat) WITH repaired ECDSA cosig -> rejected by PQSB predicate!
            bad_pay = parse_tx(settle1_raw)
            bad_pay.outputs[0] = (bad_pay.outputs[0][0] - 1, bad_pay.outputs[0][1])
            bad_pay.inputs[0].witness[-7] = ecc.der(*ecc.sign(ra1.opposing_settle_pool.lock.key, vb1.digests(bad_pay, 0, 42_500)[0]))
            neg1["payout_mutation_with_repaired_cosig_rejected"] = not sc.verify_consensus_input(
                args.verifier, bad_pay.serialize().hex(), vb1.spk, 42_500, 0
            )
            # Selector flip (settle -> refund) & wrong input amount
            bad_sel = parse_tx(settle1_raw)
            bad_sel.inputs[0].witness[-2] = b""
            neg1["selector_flip_rejected"] = not sc.verify_consensus_input(args.verifier, bad_sel.serialize().hex(), vb1.spk, 42_500, 0)
            neg1["wrong_amount_rejected"] = not sc.verify_consensus_input(args.verifier, settle1_raw.hex(), vb1.spk, 42_499, 0)
            assert all(neg1.values()), f"Scenario 1 negative controls failed: {neg1}"

            mined_settle1 = mine_and_verify(node, settle1_raw)
            assert node.call("gettxout", ftx1, 1, False) is None
            assert node.call("gettxout", ftx1, 0, False) is not None  # A's own risk tranche R_A still open!

            # Early refund check on R_A before expiry -> Core mempool rejects as non-final + lowered locktime CLTV consensus rejection
            assert node.call("getblockcount") < exp1
            ref1_raw, ref1_meta = ots.sign_tranche_spend(
                store=sa1.own_store, vault=va1, branch="refund", pool=ra1.own_owner_pool,
                funding_txid=ftx1, vout=0, amount_sats=42_500, dest_spk=dest_a1, fee_sats=1_250,
                locktime=exp1, verifier=args.verifier, oracle_slots=None,
            )
            assert ref1_meta["witness_items"] == 47  # NO oracle slots!
            early_tma1 = node.call("testmempoolaccept", [ref1_raw.hex()])[0]
            assert early_tma1["allowed"] is False and "non-final" in early_tma1["reject-reason"]
            low_lt1 = parse_tx(ref1_raw)
            low_lt1.locktime = exp1 - 1
            low_lt1.inputs[0].witness[-3] = ecc.der(*ecc.sign(ra1.own_owner_pool.lock.key, va1.digests(low_lt1, 0, 42_500)[0]))
            cltv_cons_rej = not sc.verify_consensus_input(args.verifier, low_lt1.serialize().hex(), va1.spk, 42_500, 0)
            assert cltv_cons_rej

            # Advance to expiry and mine A's independent refund of R_A
            node.call("generatetoaddress", exp1 - node.call("getblockcount"), node.addr)
            mined_ref1 = mine_and_verify(node, ref1_raw)
            # Accounting: retained_a=7500 + R_B_payout=41250 + R_A_refund=41250 = 90000; retained_b=7500
            assert 7_500 + mined_settle1["output_sats"] + mined_ref1["output_sats"] == 90_000

            scenarios["scenario_1_phase1_66_8_4_outcome_A_and_negative_controls"] = {
                "passed": True,
                "funding_txid": ftx1,
                "layout": "66/8/4",
                "script_ops": vb1.counted_ops,
                "script_bytes": len(vb1.script),
                "beneficiary_A_settlement_RB": {**mined_settle1, "meta": settle1_meta},
                "owner_A_refund_RA": {**mined_ref1, "meta": ref1_meta},
                "combined_blockspace_vB": mined_settle1["vsize"] + mined_ref1["vsize"],
                "negative_controls": neg1,
                "early_refund_mempool_rejected_non_final": True,
                "lowered_locktime_cltv_consensus_rejected": cltv_cons_rej,
                "realized_economic_balances": {"A_sats": 90_000, "B_sats": 7_500, "risk_spend_fees": 2_500},
                "trusted_settlement_service_used": False,
            }
            size_measurements.extend([
                {
                    "phase": "phase1_direct_gated", "layout": "66/8/4", "branch": "settle",
                    "script_ops": vb1.counted_ops, "script_bytes": len(vb1.script),
                    "vsize": mined_settle1["vsize"], "weight": mined_settle1["weight"], "raw_bytes": mined_settle1["raw_bytes"],
                    "fee_sats": mined_settle1["fee_sats"], "feerate_sat_vb": mined_settle1["feerate_sat_vb"],
                    "witness_items": settle1_meta["witness_items"],
                    "search_trials": settle1_meta["search"]["trials"],
                    "search_seconds": settle1_meta["search"]["search_seconds"],
                },
                {
                    "phase": "phase1_direct_gated", "layout": "66/8/4", "branch": "refund",
                    "script_ops": va1.counted_ops, "script_bytes": len(va1.script),
                    "vsize": mined_ref1["vsize"], "weight": mined_ref1["weight"], "raw_bytes": mined_ref1["raw_bytes"],
                    "fee_sats": mined_ref1["fee_sats"], "feerate_sat_vb": mined_ref1["feerate_sat_vb"],
                    "witness_items": ref1_meta["witness_items"],
                    "search_trials": ref1_meta["search"]["trials"],
                    "search_seconds": ref1_meta["search"]["search_seconds"],
                },
            ])
            print(
                f"  OK Scenario 1 (66/8/4 Outcome A): Settle={mined_settle1['vsize']} vB (51 wit, {settle1_meta['search']['trials']} trials/{settle1_meta['search']['search_seconds']:.3f}s), "
                f"Refund={mined_ref1['vsize']} vB (47 wit), total={mined_settle1['vsize']+mined_ref1['vsize']} vB",
                flush=True,
            )

            # ------------------------------------------------------------------
            # SCENARIO 2: Phase 1 Direct Gated 66/8/4 — Outcome B (Mirror Direction)
            # ------------------------------------------------------------------
            print("\n=== [Scenario 2] Phase 1 Direct Oracle-Gated 66/8/4: Outcome B (Mirror Direction) ===", flush=True)
            o2, ra2, rb2, va2, vb2, sa2, sb2, ftx2, exp2, _ = build_tranche_contract(label="s2_phase1_outcome_B")
            slots2_b = o2.release_quorum_witness_slots("B", (1, 2, 3))
            dest_b2 = fresh_p2wsh_dest("s2-B")
            settle2_raw, settle2_meta = ots.sign_tranche_spend(
                store=sb2.settle_store, vault=va2, branch="settle", pool=rb2.opposing_settle_pool,
                funding_txid=ftx2, vout=0, amount_sats=42_500, dest_spk=dest_b2, fee_sats=1_250,
                locktime=0, verifier=args.verifier, oracle_slots=slots2_b,
            )
            mined_settle2 = mine_and_verify(node, settle2_raw)
            node.call("generatetoaddress", exp2 - node.call("getblockcount"), node.addr)
            ref2_raw, ref2_meta = ots.sign_tranche_spend(
                store=sb2.own_store, vault=vb2, branch="refund", pool=rb2.own_owner_pool,
                funding_txid=ftx2, vout=1, amount_sats=42_500, dest_spk=dest_b2, fee_sats=1_250,
                locktime=exp2, verifier=args.verifier, oracle_slots=None,
            )
            mined_ref2 = mine_and_verify(node, ref2_raw)
            assert 7_500 + mined_settle2["output_sats"] + mined_ref2["output_sats"] == 90_000
            scenarios["scenario_2_phase1_66_8_4_outcome_B"] = {
                "passed": True,
                "funding_txid": ftx2,
                "beneficiary_B_settlement_RA": mined_settle2,
                "owner_B_refund_RB": mined_ref2,
                "realized_economic_balances": {"A_sats": 7_500, "B_sats": 90_000, "risk_spend_fees": 2_500},
            }
            print(f"  OK Scenario 2 (Outcome B): Settle_RA={mined_settle2['vsize']} vB, Refund_RB={mined_ref2['vsize']} vB", flush=True)

            # ------------------------------------------------------------------
            # SCENARIO 3: All Remaining Quorum Subsets (0,1,3), (0,2,3), (1,2,3), (0,1,2,3) on Fresh Pools!
            # ------------------------------------------------------------------
            print("\n=== [Scenario 3] All Remaining Quorum Subsets (0,1,3), (0,2,3), (1,2,3), (0,1,2,3) on Fresh 66/8/4 Pools ===", flush=True)
            quorum_receipts: dict[str, Any] = {}
            for q_indices in ((0, 1, 3), (0, 2, 3), (1, 2, 3), (0, 1, 2, 3)):
                q_tag = "_".join(map(str, q_indices))
                oq, raq, rbq, vaq, vbq, saq, sbq, ftxq, _, _ = build_tranche_contract(label=f"s3_quorum_{q_tag}")
                slots_q = oq.release_quorum_witness_slots("A", q_indices)
                raw_q, meta_q = ots.sign_tranche_spend(
                    store=saq.settle_store, vault=vbq, branch="settle", pool=raq.opposing_settle_pool,
                    funding_txid=ftxq, vout=1, amount_sats=42_500, dest_spk=fresh_p2wsh_dest(f"q-{q_tag}"),
                    fee_sats=1_250, locktime=0, verifier=args.verifier, oracle_slots=slots_q,
                )
                mined_q = mine_and_verify(node, raw_q)
                quorum_receipts[q_tag] = {
                    "quorum_indices": list(q_indices),
                    "txid": mined_q["txid"],
                    "vsize": mined_q["vsize"],
                    "witness_items": meta_q["witness_items"],
                    "confirmations": mined_q["confirmations"],
                }
            scenarios["scenario_3_all_quorum_subsets_fresh_pools"] = {
                "passed": True,
                "subsets_tested_live": quorum_receipts,
                "plus_scenario_1_subset_0_1_2": True,
                "all_5_accepting_quorums_verified_on_core": True,
            }
            print("  OK Scenario 3: All 5 accepting quorum subsets ((0,1,2)+(0,1,3)+(0,2,3)+(1,2,3)+(0,1,2,3)) mined on fresh 66/8/4 pools!", flush=True)

            # ------------------------------------------------------------------
            # SCENARIO 4: Oracle Outage (Neutral / 0 Preimages Released) -> Both Owners Independently Refund
            # ------------------------------------------------------------------
            print("\n=== [Scenario 4] Oracle Outage -> Independent Refunds by Both Traders After Expiry ===", flush=True)
            o4, ra4, rb4, va4, vb4, sa4, sb4, ftx4, exp4, _ = build_tranche_contract(label="s4_oracle_outage")
            node.call("generatetoaddress", exp4 - node.call("getblockcount"), node.addr)
            r4a_raw, _ = ots.sign_tranche_spend(
                store=sa4.own_store, vault=va4, branch="refund", pool=ra4.own_owner_pool,
                funding_txid=ftx4, vout=0, amount_sats=42_500, dest_spk=fresh_p2wsh_dest("s4-A"),
                fee_sats=1_250, locktime=exp4, verifier=args.verifier, oracle_slots=None,
            )
            r4b_raw, _ = ots.sign_tranche_spend(
                store=sb4.own_store, vault=vb4, branch="refund", pool=rb4.own_owner_pool,
                funding_txid=ftx4, vout=1, amount_sats=42_500, dest_spk=fresh_p2wsh_dest("s4-B"),
                fee_sats=1_250, locktime=exp4, verifier=args.verifier, oracle_slots=None,
            )
            m4a = mine_and_verify(node, r4a_raw)
            m4b = mine_and_verify(node, r4b_raw)
            scenarios["scenario_4_oracle_outage_independent_refunds"] = {
                "passed": True,
                "funding_txid": ftx4,
                "oracle_preimages_released": 0,
                "refund_A_mined": m4a,
                "refund_B_mined": m4b,
                "realized_economic_balances": {"A_sats": 48_750, "B_sats": 48_750},
            }
            print("  OK Scenario 4 (Oracle Outage): Both owners independently refunded 41,250 sats (+ 7,500 retained = 48,750 each)", flush=True)

            # ------------------------------------------------------------------
            # SCENARIO 5: Anti-Equivocation Enforcement & Faulty 2-Equivocator Negative Case
            # ------------------------------------------------------------------
            print("\n=== [Scenario 5] Oracle Anti-Equivocation + Faulty 2-Equivocator Negative Case ===", flush=True)
            o5, ra5, rb5, va5, vb5, sa5, sb5, ftx5, _, _ = build_tranche_contract(label="s5_equivocation_neg")
            slots5_a = o5.release_quorum_witness_slots("A", (0, 1, 2))
            honest_blocked_conflicting_b = False
            try:
                o5.release_quorum_witness_slots("B", (1, 2, 3))  # Oracles 1 & 2 already decided A!
            except RuntimeError:
                honest_blocked_conflicting_b = True
            assert honest_blocked_conflicting_b

            # Now explicitly simulate 2 FAULTY equivocating oracles releasing BOTH H_A (0,1,2) and H_B (1,2,3)!
            faulty_slots5_b = o5.release_faulty_equivocation_slots("B", (1, 2, 3))
            s5a_raw, _ = ots.sign_tranche_spend(
                store=sa5.settle_store, vault=vb5, branch="settle", pool=ra5.opposing_settle_pool,
                funding_txid=ftx5, vout=1, amount_sats=42_500, dest_spk=fresh_p2wsh_dest("s5-A"),
                fee_sats=1_250, locktime=0, verifier=args.verifier, oracle_slots=slots5_a,
            )
            s5b_raw, _ = ots.sign_tranche_spend(
                store=sb5.settle_store, vault=va5, branch="settle", pool=rb5.opposing_settle_pool,
                funding_txid=ftx5, vout=0, amount_sats=42_500, dest_spk=fresh_p2wsh_dest("s5-B"),
                fee_sats=1_250, locktime=0, verifier=args.verifier, oracle_slots=faulty_slots5_b,
            )
            m5a = mine_and_verify(node, s5a_raw)
            m5b = mine_and_verify(node, s5b_raw)
            scenarios["scenario_5_equivocation_negative_case"] = {
                "passed": True,
                "funding_txid": ftx5,
                "honest_oracle_anti_equivocation_blocked_conflict": honest_blocked_conflicting_b,
                "faulty_2_equivocator_both_opposing_spends_mined": True,
                "beneficiary_A_spend_RB_txid": m5a["txid"],
                "beneficiary_B_spend_RA_txid": m5b["txid"],
                "security_conclusion": "Confirms <= 1 equivocating oracle is strictly necessary; 2 equivocators unlock both opposing risk tranches.",
            }
            print("  OK Scenario 5: Honest anti-equivocation blocked conflict; faulty 2-equivocator negative case confirmed both opposing spends", flush=True)

            # ------------------------------------------------------------------
            # SCENARIO 6: Competing Spends (6A Refund Wins, 6B Post-Expiry Settle Wins) + 6C Reorg Replay
            # ------------------------------------------------------------------
            print("\n=== [Scenario 6] Competing Spends (Refund vs Settle Races) + Chain Reorg & Byte-Identical Replay ===", flush=True)
            # 6A: Refund wins race -> invalidates cached settlement
            o6a, ra6a, rb6a, va6a, vb6a, sa6a, sb6a, ftx6a, exp6a, _ = build_tranche_contract(label="s6a_refund_wins")
            slots6a = o6a.release_quorum_witness_slots("A", (0, 1, 2))
            set6a_raw, _ = ots.sign_tranche_spend(
                store=sa6a.settle_store, vault=vb6a, branch="settle", pool=ra6a.opposing_settle_pool,
                funding_txid=ftx6a, vout=1, amount_sats=42_500, dest_spk=fresh_p2wsh_dest("s6a-A"),
                fee_sats=1_250, locktime=0, verifier=args.verifier, oracle_slots=slots6a,
            )
            assert node.call("testmempoolaccept", [set6a_raw.hex()])[0]["allowed"] is True
            node.call("generatetoaddress", exp6a - node.call("getblockcount"), node.addr)
            ref6a_raw, _ = ots.sign_tranche_spend(
                store=sb6a.own_store, vault=vb6a, branch="refund", pool=rb6a.own_owner_pool,
                funding_txid=ftx6a, vout=1, amount_sats=42_500, dest_spk=fresh_p2wsh_dest("s6a-B"),
                fee_sats=1_250, locktime=exp6a, verifier=args.verifier, oracle_slots=None,
            )
            m6a_ref = mine_and_verify(node, ref6a_raw)
            tma6a_set = node.call("testmempoolaccept", [set6a_raw.hex()])[0]
            assert tma6a_set["allowed"] is False and tma6a_set["reject-reason"] == "missing-inputs"

            # 6B: Cached settlement wins AFTER expiry (proving CLTV does not upper-bound settlement validity)
            o6b, ra6b, rb6b, va6b, vb6b, sa6b, sb6b, ftx6b, exp6b, _ = build_tranche_contract(label="s6b_settle_wins")
            slots6b = o6b.release_quorum_witness_slots("A", (0, 1, 2))
            set6b_raw, _ = ots.sign_tranche_spend(
                store=sa6b.settle_store, vault=vb6b, branch="settle", pool=ra6b.opposing_settle_pool,
                funding_txid=ftx6b, vout=1, amount_sats=42_500, dest_spk=fresh_p2wsh_dest("s6b-A"),
                fee_sats=1_250, locktime=0, verifier=args.verifier, oracle_slots=slots6b,
            )
            node.call("generatetoaddress", (exp6b + 2) - node.call("getblockcount"), node.addr)
            h6b = node.call("getblockcount")
            assert h6b > exp6b
            m6b_set = mine_and_verify(node, set6b_raw)
            ref6b_raw, _ = ots.sign_tranche_spend(
                store=sb6b.own_store, vault=vb6b, branch="refund", pool=rb6b.own_owner_pool,
                funding_txid=ftx6b, vout=1, amount_sats=42_500, dest_spk=fresh_p2wsh_dest("s6b-B"),
                fee_sats=1_250, locktime=exp6b, verifier=args.verifier, oracle_slots=None,
            )
            tma6b_ref = node.call("testmempoolaccept", [ref6b_raw.hex()])[0]
            assert tma6b_ref["allowed"] is False and tma6b_ref["reject-reason"] == "missing-inputs"

            # 6C: Chain reorg + byte-identical replay via Trader A's local SQLite fence
            o6c, ra6c, rb6c, va6c, vb6c, sa6c, sb6c, ftx6c, _, _ = build_tranche_contract(label="s6c_reorg_replay")
            slots6c = o6c.release_quorum_witness_slots("A", (0, 1, 2))
            set6c_raw, meta6c = ots.sign_tranche_spend(
                store=sa6c.settle_store, vault=vb6c, branch="settle", pool=ra6c.opposing_settle_pool,
                funding_txid=ftx6c, vout=1, amount_sats=42_500, dest_spk=fresh_p2wsh_dest("s6c-A"),
                fee_sats=1_250, locktime=0, verifier=args.verifier, oracle_slots=slots6c,
            )
            m6c_orig = mine_and_verify(node, set6c_raw)
            node.call("invalidateblock", m6c_orig["block"])
            e1 = node.call("generateblock", node.addr, [])["hash"]
            e2 = node.call("generateblock", node.addr, [])["hash"]
            assert node.call("gettxout", ftx6c, 1, False) is not None  # Reopened on-chain!

            # Local fence refuses generating a second witness from opposing_settle_pool
            resign_refused = False
            try:
                sa6c.settle_store.generate_once(b"new-plan", lambda _p: b"", lambda _p, _a: True)
            except CustodyError:
                resign_refused = True
            assert resign_refused
            replayed6c = sa6c.settle_store.release("broadcaster")
            assert replayed6c == set6c_raw
            if m6c_orig["txid"] not in node.call("getrawmempool"):
                node.call("sendrawtransaction", replayed6c.hex())
            remined6c_blk = node.call("generatetoaddress", 1, node.addr)[0]
            remined6c_info = node.call("getrawtransaction", m6c_orig["txid"], True, remined6c_blk)
            assert remined6c_info["confirmations"] == 1 and remined6c_blk != m6c_orig["block"]

            scenarios["scenario_6_races_and_reorg_replay"] = {
                "passed": True,
                "6a_refund_wins_settle_reject_reason": tma6a_set["reject-reason"],
                "6b_post_expiry_settle_mined_height": h6b,
                "6b_expiry_height": exp6b,
                "6b_refund_reject_reason": tma6b_ref["reject-reason"],
                "6c_reorg_empty_blocks": [e1, e2],
                "6c_fence_refused_resign": resign_refused,
                "6c_replayed_bytes_identical": True,
                "6c_remined_block": remined6c_blk,
                "6c_signer_calls_total": meta6c["signer_calls"],
            }
            print("  OK Scenario 6: 6A Refund-wins, 6B Post-expiry-settle-wins, 6C Reorg+Identical-Byte Replay all passed!", flush=True)

            # ------------------------------------------------------------------
            # SCENARIO 7: Optional Settlement Maturity CLTV (+2 ops, 71/7/6, 201 ops, 3,477 B)
            # ------------------------------------------------------------------
            print("\n=== [Scenario 7] Optional Settlement Maturity CLTV (71/7/6, +2 ops) Blocks Early Oracle Release ===", flush=True)
            o7, ra7, rb7, va7, vb7, sa7, sb7, ftx7, exp7, mat7 = build_tranche_contract(
                label="s7_maturity_cltv", n_pool=71, h=7, c=6, cutoff=1, limits=(59,) * 7,
                expiry_offset=8, maturity_offset=4,
            )
            assert mat7 is not None and vb7.counted_ops == 201 and len(vb7.script) <= 3600
            assert node.call("getblockcount") < mat7
            # Oracles release EARLY before maturity!
            slots7 = o7.release_quorum_witness_slots("A", (0, 1, 2))
            s7_raw, s7_meta = ots.sign_tranche_spend(
                store=sa7.settle_store, vault=vb7, branch="settle", pool=ra7.opposing_settle_pool,
                funding_txid=ftx7, vout=1, amount_sats=42_500, dest_spk=fresh_p2wsh_dest("s7-A"),
                fee_sats=1_250, locktime=mat7, verifier=args.verifier, oracle_slots=slots7,
            )
            # Core rejects early broadcast BEFORE maturity!
            tma7_early = node.call("testmempoolaccept", [s7_raw.hex()])[0]
            assert tma7_early["allowed"] is False and "non-final" in tma7_early["reject-reason"]
            # Lowering locktime below maturity fails consensus CLTV!
            low7 = parse_tx(s7_raw)
            low7.locktime = mat7 - 1
            low7.inputs[0].witness[-7] = ecc.der(*ecc.sign(ra7.opposing_settle_pool.lock.key, vb7.digests(low7, 0, 42_500)[0]))
            mat_cltv_cons_rej = not sc.verify_consensus_input(args.verifier, low7.serialize().hex(), vb7.spk, 42_500, 0)
            assert mat_cltv_cons_rej
            # Advance to maturity -> mines cleanly!
            node.call("generatetoaddress", mat7 - node.call("getblockcount"), node.addr)
            m7 = mine_and_verify(node, s7_raw)
            scenarios["scenario_7_optional_settlement_maturity_cltv"] = {
                "passed": True,
                "layout": "71/7/6",
                "script_ops": vb7.counted_ops,
                "script_bytes": len(vb7.script),
                "maturity_height": mat7,
                "early_oracle_release_mempool_rejected_non_final": True,
                "lowered_locktime_maturity_cltv_consensus_rejected": mat_cltv_cons_rej,
                "mined_at_maturity": m7,
            }
            print(f"  OK Scenario 7 (Maturity CLTV 71/7/6): Early oracle release blocked until height {mat7}, then mined ({m7['vsize']} vB)", flush=True)

            # ------------------------------------------------------------------
            # STAGE C — PHASE 3: Immediate Collateral Recovery (Design 3C: Shared 20-op Oracle Gate + Shared Owner Pool)
            # ------------------------------------------------------------------
            print("\n=== [Stage C — Phase 3] Immediate Collateral Recovery (Design 3C Shared Gate): ALL 3 Branches Live on Core 31.1 ===", flush=True)
            phase3_results: dict[str, Any] = {}
            for p3_tag, (p3_n, p3_h, p3_c, p3_cut) in (
                ("71_7_4_old_model_opt", (71, 7, 4, 6)),
                ("49_7_6_exact_80b_opt", (49, 7, 6, 1)),
            ):
                p3_lims = (59,) * p3_h

                # Branch 1: Opposing trader B wins R_A (beneficiary spend)
                op3_1, ra3_1, rb3_1, va3_1, vb3_1, sa3_1, sb3_1, ftx3_1, exp3_1, _ = build_tranche_contract(
                    label=f"p3_{p3_tag}_b1_settle", n_pool=p3_n, h=p3_h, c=p3_c, cutoff=p3_cut,
                    limits=p3_lims, mode="immediate_recovery_shared",
                )
                assert va3_1.counted_ops == 201 and len(va3_1.script) <= 3600
                slots_p3_b = op3_1.release_quorum_witness_slots("B", (0, 1, 2))
                raw_p3_set, meta_p3_set = ots.sign_tranche_spend(
                    store=sb3_1.settle_store, vault=va3_1, branch="settle", pool=rb3_1.opposing_settle_pool,
                    funding_txid=ftx3_1, vout=0, amount_sats=42_500, dest_spk=fresh_p2wsh_dest(f"p3-{p3_tag}-B"),
                    fee_sats=1_250, locktime=0, verifier=args.verifier, oracle_slots=slots_p3_b,
                )
                # Negative cross-branch binding check: flip branch_sel (b"\x01" -> b"") so H_B is tested against H_A -> MUST FAIL!
                bad_xbranch = parse_tx(raw_p3_set)
                bad_xbranch.inputs[0].witness[-3] = b""
                xbranch_b_to_a_rej = not sc.verify_consensus_input(args.verifier, bad_xbranch.serialize().hex(), va3_1.spk, 42_500, 0)
                assert xbranch_b_to_a_rej
                m_p3_set = mine_and_verify(node, raw_p3_set)

                # Branch 2: Original owner A wins -> IMMEDIATE RECOVERY of R_A BEFORE EXPIRY (nLockTime=0, ZERO CLTV wait!)
                op3_2, ra3_2, rb3_2, va3_2, vb3_2, sa3_2, sb3_2, ftx3_2, exp3_2, _ = build_tranche_contract(
                    label=f"p3_{p3_tag}_b2_immediate_recovery", n_pool=p3_n, h=p3_h, c=p3_c, cutoff=p3_cut,
                    limits=p3_lims, mode="immediate_recovery_shared",
                )
                h_before_exp = node.call("getblockcount")
                assert h_before_exp < exp3_2
                slots_p3_a = op3_2.release_quorum_witness_slots("A", (0, 1, 2))
                # A BOTH claims R_B (beneficiary) AND immediately recovers R_A BEFORE expiry!
                raw_p3_rec, meta_p3_rec = ots.sign_tranche_spend(
                    store=sa3_2.own_store, vault=va3_2, branch="immediate_recovery", pool=ra3_2.own_owner_pool,
                    funding_txid=ftx3_2, vout=0, amount_sats=42_500, dest_spk=fresh_p2wsh_dest(f"p3-{p3_tag}-A-rec"),
                    fee_sats=1_250, locktime=0, verifier=args.verifier, oracle_slots=slots_p3_a,
                )
                # Negative cross-branch check: supply wrong outcome B preimages on immediate_recovery -> MUST FAIL!
                bad_rec_b = parse_tx(raw_p3_rec)
                bad_rec_b.inputs[0].witness[-7:-3] = list(op3_2._secrets_b)
                wrong_outcome_rec_rej = not sc.verify_consensus_input(args.verifier, bad_rec_b.serialize().hex(), va3_2.spk, 42_500, 0)
                assert wrong_outcome_rec_rej
                m_p3_rec = mine_and_verify(node, raw_p3_rec)
                h_after_rec = node.call("getblockcount")
                assert h_after_rec < exp3_2, "Immediate recovery must confirm strictly BEFORE refund expiry!"

                # One-disclosure check: A's SINGLE local own_pool_fence is now claimed -> later timelocked refund BLOCKED!
                later_refund_blocked_by_fence = False
                try:
                    ots.sign_tranche_spend(
                        store=sa3_2.own_store, vault=va3_2, branch="refund", pool=ra3_2.own_owner_pool,
                        funding_txid=ftx3_2, vout=0, amount_sats=42_500, dest_spk=fresh_p2wsh_dest("p3-dup"),
                        fee_sats=1_250, locktime=exp3_2, verifier=args.verifier, oracle_slots=None,
                    )
                except CustodyError:
                    later_refund_blocked_by_fence = True
                assert later_refund_blocked_by_fence

                # Also verify A claims R_B immediately in the SAME block window (full 90,000 sat immediate settlement!)
                raw_p3_win_rb, _ = ots.sign_tranche_spend(
                    store=sa3_2.settle_store, vault=vb3_2, branch="settle", pool=ra3_2.opposing_settle_pool,
                    funding_txid=ftx3_2, vout=1, amount_sats=42_500, dest_spk=fresh_p2wsh_dest(f"p3-{p3_tag}-A-win"),
                    fee_sats=1_250, locktime=0, verifier=args.verifier, oracle_slots=slots_p3_a,
                )
                m_p3_win_rb = mine_and_verify(node, raw_p3_win_rb)
                assert node.call("getblockcount") < exp3_2

                # Branch 3: Oracle unavailable -> Timelocked Owner Refund of R_A after expiry (zero oracle slots!)
                op3_3, ra3_3, rb3_3, va3_3, vb3_3, sa3_3, sb3_3, ftx3_3, exp3_3, _ = build_tranche_contract(
                    label=f"p3_{p3_tag}_b3_refund", n_pool=p3_n, h=p3_h, c=p3_c, cutoff=p3_cut,
                    limits=p3_lims, mode="immediate_recovery_shared",
                )
                raw_p3_ref, meta_p3_ref = ots.sign_tranche_spend(
                    store=sa3_3.own_store, vault=va3_3, branch="refund", pool=ra3_3.own_owner_pool,
                    funding_txid=ftx3_3, vout=0, amount_sats=42_500, dest_spk=fresh_p2wsh_dest(f"p3-{p3_tag}-A-ref"),
                    fee_sats=1_250, locktime=exp3_3, verifier=args.verifier, oracle_slots=None,
                )
                assert node.call("testmempoolaccept", [raw_p3_ref.hex()])[0]["allowed"] is False  # non-final pre-expiry!
                node.call("generatetoaddress", exp3_3 - node.call("getblockcount"), node.addr)
                m_p3_ref = mine_and_verify(node, raw_p3_ref)

                phase3_results[p3_tag] = {
                    "layout": f"{p3_n}/{p3_h}/{p3_c}",
                    "script_ops": va3_1.counted_ops,
                    "script_bytes": len(va3_1.script),
                    "branch1_beneficiary_settle": {**m_p3_set, "witness_items": meta_p3_set["witness_items"]},
                    "branch2_owner_immediate_recovery_before_expiry": {
                        **m_p3_rec,
                        "witness_items": meta_p3_rec["witness_items"],
                        "mined_height": h_after_rec,
                        "expiry_height": exp3_2,
                        "blocks_saved_before_expiry": exp3_2 - h_after_rec,
                        "winner_also_claimed_opposing_tranche_before_expiry_txid": m_p3_win_rb["txid"],
                        "one_disclosure_fence_blocked_subsequent_refund": later_refund_blocked_by_fence,
                    },
                    "branch3_oracle_unavailable_timelocked_refund": {**m_p3_ref, "witness_items": meta_p3_ref["witness_items"]},
                    "cross_branch_selector_attack_rejected": xbranch_b_to_a_rej,
                    "wrong_outcome_recovery_rejected": wrong_outcome_rec_rej,
                    "combined_immediate_settlement_vB": m_p3_win_rb["vsize"] + m_p3_rec["vsize"],
                }
                size_measurements.extend([
                    {
                        "phase": f"phase3_shared_gate_{p3_tag}", "layout": f"{p3_n}/{p3_h}/{p3_c}", "branch": "settle",
                        "script_ops": va3_1.counted_ops, "script_bytes": len(va3_1.script),
                        "vsize": m_p3_set["vsize"], "weight": m_p3_set["weight"], "raw_bytes": m_p3_set["raw_bytes"],
                        "fee_sats": m_p3_set["fee_sats"], "feerate_sat_vb": m_p3_set["feerate_sat_vb"],
                        "witness_items": meta_p3_set["witness_items"],
                        "search_trials": meta_p3_set["search"]["trials"],
                        "search_seconds": meta_p3_set["search"]["search_seconds"],
                    },
                    {
                        "phase": f"phase3_shared_gate_{p3_tag}", "layout": f"{p3_n}/{p3_h}/{p3_c}", "branch": "immediate_recovery",
                        "script_ops": va3_2.counted_ops, "script_bytes": len(va3_2.script),
                        "vsize": m_p3_rec["vsize"], "weight": m_p3_rec["weight"], "raw_bytes": m_p3_rec["raw_bytes"],
                        "fee_sats": m_p3_rec["fee_sats"], "feerate_sat_vb": m_p3_rec["feerate_sat_vb"],
                        "witness_items": meta_p3_rec["witness_items"],
                        "search_trials": meta_p3_rec["search"]["trials"],
                        "search_seconds": meta_p3_rec["search"]["search_seconds"],
                    },
                    {
                        "phase": f"phase3_shared_gate_{p3_tag}", "layout": f"{p3_n}/{p3_h}/{p3_c}", "branch": "refund",
                        "script_ops": va3_3.counted_ops, "script_bytes": len(va3_3.script),
                        "vsize": m_p3_ref["vsize"], "weight": m_p3_ref["weight"], "raw_bytes": m_p3_ref["raw_bytes"],
                        "fee_sats": m_p3_ref["fee_sats"], "feerate_sat_vb": m_p3_ref["feerate_sat_vb"],
                        "witness_items": meta_p3_ref["witness_items"],
                        "search_trials": meta_p3_ref["search"]["trials"],
                        "search_seconds": meta_p3_ref["search"]["search_seconds"],
                    },
                ])
                print(
                    f"  OK Phase 3 Design 3C ({p3_n}/{p3_h}/{p3_c}, {va3_1.counted_ops} ops, {len(va3_1.script)} B): "
                    f"Settle={m_p3_set['vsize']} vB, ImmediateRec={m_p3_rec['vsize']} vB (mined @h={h_after_rec} < exp={exp3_2}!), "
                    f"Refund={m_p3_ref['vsize']} vB",
                    flush=True,
                )

            scenarios["stage_c_phase3_immediate_recovery_shared_gate"] = {
                "passed": True,
                "layouts": phase3_results,
            }

            elapsed = time.perf_counter() - t_start
            receipt = {
                "schema": "shz-pq-dlc-05/regtest-oracle-tranche/v1",
                "captured_utc": datetime.now(timezone.utc).isoformat(),
                "elapsed_seconds": round(elapsed, 3),
                "upstream_pqsb_commit": sc.UPSTREAM_PQSB_COMMIT,
                "core_version": net["subversion"],
                "chain": chain,
                "networkactive": net["networkactive"],
                "peer_connections": net["connections"],
                "core_minrelaytxfee_btc_per_kvb": mempool_info["minrelaytxfee"],
                "bitcoind_sha256": sha256_file(args.bitcoin_bin / "bitcoind"),
                "verifier_sha256": sha256_file(args.verifier),
                "host": {"platform": platform.platform(), "python": platform.python_version(), "logical_cpus": os.cpu_count()},
                "security_scope_disclaimer": (
                    "Reduced-work smoke DER limits (D=(59,)*h) on full 201-opcode PQ-DLC-05 oracle-gated and "
                    "Phase 3 immediate-recovery shared-verifier P2WSH scripts with ordinary SIGHASH_ALL. Validates "
                    "exact consensus, relay policy, BIP143 digests, CODESEPARATOR parsing, witness shapes, sizes, "
                    "and independent per-trader local fences ONLY — NOT production PQSB security levels. "
                    "Removes trusted settlement service conditional on exclusive pool ownership, honest oracle "
                    "anti-equivocation (<= 1 equivocator), and underlying PQSB/SHA-256 assumptions. Production custody disabled."
                ),
                "pool_hygiene": {
                    "total_fresh_disjoint_pools": total_pools,
                    "total_distinct_commitments": len(global_coms),
                    "multiple_disclosures_from_any_pool": False,
                    "trusted_settlement_service_used": False,
                    "acp_0x81_used": False,
                    "production_custody_enabled": False,
                },
                "measured_transaction_sizes_and_costs": size_measurements,
                "scenarios": scenarios,
                "all_passed": all(s["passed"] for s in scenarios.values()),
            }
            args.receipt.parent.mkdir(parents=True, exist_ok=True)
            args.receipt.write_text(json.dumps(receipt, indent=2, sort_keys=True) + "\n", encoding="utf-8")
            print(f"\n=== ALL {len(scenarios)} PQ-DLC-05 LIVE REGTEST STAGES PASSED in {elapsed:.2f}s ===", flush=True)
            print(f"Wrote {args.receipt}", flush=True)
        finally:
            node.stop()


if __name__ == "__main__":
    main()
