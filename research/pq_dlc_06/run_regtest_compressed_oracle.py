#!/usr/bin/env python3
"""PQ-DLC-06 Live Isolated Stock Bitcoin Core v31.1.0 Regtest & libbitcoinconsensus Validation Suite.

Validates:
  1. Dealer-free 3-of-4 GF(2^8)^32 VSS + authenticated SPDZ Boolean SHA-256 MPC + 4-of-4
     OpenSSL 3.6.3 SLH-DSA-SHA2-128s authenticated setup announcement + malicious VSS/MPC/reveal
     cheater localization (with TrustedDealerShamirOracle separately labeled).
  2. Compressed Direct Gated (`63/9/4`, 201 ops, +2 ops / +35 B) on live Core v31.1.0 regtest:
     beneficiary spend with single reconstructed threshold secret S_A, negative secret/payout/selector
     controls, pre-expiry CLTV rejection, and independent owner refund.
  3. Compressed Immediate Collateral Recovery Design 6A (`53/9/4`, 201 ops, +7 ops / +73 B) across
     ALL THREE branches (beneficiary settle, owner immediate recovery strictly BEFORE expiry with
     single local owner fence blocking later refund, and oracle-outage timelocked refund), PLUS
     live consensus verification of Audit Finding #5 (wtxid malleability eliminated by nLockTime=0
     pre-expiry, confirmed post-expiry with identical txid & outputs).
  4. Compressed Design 6A + Optional Maturity CLTV (`75/7/6`, 201 ops, +11 ops) blocking early
     threshold release on both settlement & immediate recovery, plus chain reorg & byte-identical replay.

Uses reduced-work smoke DER limits (`D=(59,)*h`) on full 201-opcode scripts — NOT production PQSB
security levels. Ordinary SIGHASH_ALL only; zero trusted settlement service; production custody disabled.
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
    RESEARCH / "pq_dlc_05",
    RESEARCH / "pq_dlc_04",
    RESEARCH / "pq_dlc_03",
    RESEARCH / "pq_dlc_01",
    RESEARCH / "pqsb_01",
    RESEARCH / "pqsb_02",
):
    if str(folder) not in sys.path:
        sys.path.insert(0, str(folder))

import compressed_oracle_script as cos
from custody import CustodyError, digest as custody_digest
import oracle_tranche_script as ots
import policy as dlc01_policy
from run_reference import free_port
from run_regtest_net_transfer import DEFAULT_OPENSSL, EphemeralSlhOracles, configure_openssl
import split_collateral as sc
import threshold_oracle as to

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
    return b"\x00\x20" + hashlib.sha256(f"pq-dlc-06-dest-{tag}-{secrets.token_hex(8)}".encode()).digest()


def fund_outputs(node, spk_amounts: list[tuple[bytes, int]]) -> tuple[str, str]:
    from qsb2.tx import parse_tx

    outs_rpc = [{node.call("decodescript", spk.hex())["address"]: btc_str(amt)} for spk, amt in spk_amounts]
    raw_unsig = node.call("createrawtransaction", [], outs_rpc)
    funded = node.call("fundrawtransaction", raw_unsig, {"changePosition": len(spk_amounts)})
    signed = node.call("signrawtransactionwithwallet", funded["hex"])
    assert signed["complete"]
    ftx = parse_tx(bytes.fromhex(signed["hex"]))
    for i, (spk, amt) in enumerate(spk_amounts):
        assert ftx.outputs[i] == (amt, spk)
    ftxid = node.call("sendrawtransaction", signed["hex"])
    blk = node.call("generatetoaddress", 1, node.addr)[0]
    assert node.call("getrawtransaction", ftxid, True, blk)["confirmations"] == 1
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
        "wtxid": info["hash"],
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
    ap.add_argument("--openssl", type=Path, default=DEFAULT_OPENSSL)
    ap.add_argument("--receipt", type=Path, default=HERE / "receipts" / "regtest_compressed_oracle.json")
    args = ap.parse_args()

    t_start = time.perf_counter()
    sc.ensure_pqsb_on_path(args.pqsb_app)
    os.environ["BITCOIN_BIN"] = str(args.bitcoin_bin.resolve())

    from qsb2 import ecc
    from qsb2.check import Node
    from qsb2.tx import parse_tx

    with tempfile.TemporaryDirectory(prefix="pqdlc06-work-") as work_str:
        work = Path(work_str)
        ssl_bin = work / "ssl-bin"
        ssl_bin.mkdir()
        ssl_info = configure_openssl(args.openssl, ssl_bin)

        slh_dir = work / "slh-oracles"
        slh_dir.mkdir()
        slh_oracles = EphemeralSlhOracles(slh_dir)

        fence_root = work / "trader_fences"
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
            print(f"=== Core {net['subversion']} regtest started (OpenSSL={ssl_info['version']}) ===", flush=True)

            # ------------------------------------------------------------------
            # SCENARIO 1: Dealer-Free 3-of-4 GF(2^8) VSS + SPDZ Boolean SHA-256 MPC + SLH-DSA Announcement + Malicious Abort
            # ------------------------------------------------------------------
            print("\n=== [Scenario 1] Dealer-Free 3-of-4 Threshold SHA-256 MPC + SLH-DSA-SHA2-128s Auth + Malicious Abort ===", flush=True)
            df_oracle = to.DealerFreeThresholdSha256Oracle("pq-dlc-06-evt-1")
            ann = df_oracle.transcript.announcement_bytes()
            # All 4 oracles sign the setup announcement with real OpenSSL 3.6.3 SLH-DSA-SHA2-128s
            slh_sigs = [slh_oracles.sign(i, ann) for i in range(4)]
            assert all(dlc01_policy.verify_slh(slh_oracles.pub_keys[i], ann, slh_sigs[i]) for i in range(4))

            # Verify malicious VSS dealer localized & aborted BEFORE funding
            malicious_vss_caught = False
            try:
                to.DealerFreeThresholdSha256Oracle("bad-vss", malicious_vss_dealer=2)
            except to.MpcAbortError as exc:
                malicious_vss_caught = "[2]" in str(exc)
            assert malicious_vss_caught

            # Verify malicious SPDZ MPC wire flip aborted BEFORE funding
            malicious_mpc_caught = False
            try:
                to.DealerFreeThresholdSha256Oracle("bad-mpc", malicious_mpc_tamper_and_idx=42)
            except to.MpcAbortError:
                malicious_mpc_caught = True
            assert malicious_mpc_caught

            # Verify separately labeled trusted-dealer baseline (explicitly NOT quorum secure!)
            td_oracle = to.TrustedDealerShamirOracle("pq-dlc-06-trusted-dealer-baseline")
            assert td_oracle.TRUST_MODEL == "TRUSTED_DEALER_ONLY_NOT_QUORUM_SECURE"
            td_sec_a = td_oracle.reconstruct_from_subset("A", (0, 2, 3))
            assert hashlib.sha256(td_sec_a).digest() == td_oracle.hash_a

            scenarios["scenario_1_dealer_free_mpc_and_malicious_abort"] = {
                "passed": True,
                "trust_model": df_oracle.TRUST_MODEL,
                "slh_dsa_4_of_4_announcement_verified": True,
                "mpc_stats_outcome_A": df_oracle.transcript.mpc_stats_a,
                "mpc_stats_outcome_B": df_oracle.transcript.mpc_stats_b,
                "malicious_vss_dealer_localized_and_aborted": malicious_vss_caught,
                "malicious_mpc_spdz_mac_aborted": malicious_mpc_caught,
                "separately_labeled_trusted_dealer_baseline": {
                    "trust_model": td_oracle.TRUST_MODEL,
                    "reconstruct_verified": True,
                },
            }
            print(
                f"  OK Scenario 1: Dealer-free SHA-256 MPC ({df_oracle.transcript.mpc_stats_a['word_and_gates']} word-ANDs in "
                f"{df_oracle.transcript.mpc_stats_a['mpc_eval_seconds']}s), 4/4 SLH-DSA verified, malicious VSS & SPDZ MAC aborts passed",
                flush=True,
            )

            # Helper to build compressed tranche contract (using fresh disjoint pools)
            def build_compressed_contract(
                *,
                label: str,
                oracle: to.DealerFreeThresholdSha256Oracle,
                n_pool: int,
                h: int,
                c: int,
                cutoff: int,
                mode: str,
                expiry_offset: int = 6,
                maturity_offset: int | None = None,
            ):
                nonlocal total_pools
                cur_h = node.call("getblockcount")
                expiry = cur_h + expiry_offset
                maturity = (cur_h + maturity_offset) if maturity_offset is not None else None
                lims = (59,) * h
                ring_a, ring_b = ots.generate_four_disjoint_pools(
                    n_pool=n_pool, c=c, cutoff=cutoff, limits=lims, global_seen_coms=global_coms
                )
                total_pools += 4

                va = cos.CompressedTrancheVault(
                    owner="A", beneficiary="B",
                    coms_settle=ring_b.opposing_settle_pool.lock.coms, pub_settle=ring_b.opposing_settle_pool.lock.pub,
                    coms_owner=ring_a.own_owner_pool.lock.coms, pub_owner=ring_a.own_owner_pool.lock.pub,
                    hash_settle=oracle.hash_b,
                    hash_recover=(oracle.hash_a if mode == "compressed_imm_rec_6a" else None),
                    limits=lims, k=c, expiry=expiry, mode=mode, maturity_cltv=maturity,
                )
                vb = cos.CompressedTrancheVault(
                    owner="B", beneficiary="A",
                    coms_settle=ring_a.opposing_settle_pool.lock.coms, pub_settle=ring_a.opposing_settle_pool.lock.pub,
                    coms_owner=ring_b.own_owner_pool.lock.coms, pub_owner=ring_b.own_owner_pool.lock.pub,
                    hash_settle=oracle.hash_a,
                    hash_recover=(oracle.hash_b if mode == "compressed_imm_rec_6a" else None),
                    limits=lims, k=c, expiry=expiry, mode=mode, maturity_cltv=maturity,
                )
                pref = cos.verify_prefunding_compressed_contract(
                    vault_a=va, vault_b=vb, ring_a=ring_a, ring_b=ring_b,
                    hash_a=oracle.hash_a, hash_b=oracle.hash_b,
                )
                assert va.cross_check_upstream_separators() and vb.cross_check_upstream_separators()
                ftxid, _ = fund_outputs(node, [(va.spk, 42_500), (vb.spk, 42_500)])
                sa = ots.TraderLocalStore(
                    root_dir=fence_root, trader="A", contract_label=label, funding_txid=ftxid,
                    own_vout=0, opposing_vout=1, own_vault=va, opposing_vault=vb, chain_genesis=genesis,
                )
                sb = ots.TraderLocalStore(
                    root_dir=fence_root, trader="B", contract_label=label, funding_txid=ftxid,
                    own_vout=1, opposing_vout=0, own_vault=vb, opposing_vault=va, chain_genesis=genesis,
                )
                return ring_a, ring_b, va, vb, sa, sb, ftxid, expiry, maturity, pref

            # ------------------------------------------------------------------
            # SCENARIO 2: Compressed Direct Gated (63/9/4, 201 ops, +2 ops / +35 B) — Outcome A + Cheater Share Localization
            # ------------------------------------------------------------------
            print("\n=== [Scenario 2] Compressed Direct Gated (63/9/4, +2 ops / +35 B) — Outcome A + Negative Controls ===", flush=True)
            ra2, rb2, va2, vb2, sa2, sb2, ftx2, exp2, _, pref2 = build_compressed_contract(
                label="s2_compressed_direct_63_9_4", oracle=df_oracle,
                n_pool=63, h=9, c=4, cutoff=120, mode="compressed_direct",
            )
            assert vb2.counted_ops == 201 and len(vb2.script) <= 3600

            # Oracles 0, 1, 2 honestly release Outcome A shares; malicious Oracle 3 publishes a corrupted share!
            bad_sh3 = bytearray(df_oracle._shares_a[3])
            bad_sh3[0] ^= 0xAA
            rel_shares = [
                df_oracle.release_share(0, "A"),
                df_oracle.release_share(1, "A"),
                df_oracle.release_share(2, "A"),
                (4, bytes(bad_sh3)),
            ]
            sec2_a, cheaters2 = df_oracle.verify_and_reconstruct("A", rel_shares)
            assert cheaters2 == [3] and hashlib.sha256(sec2_a).digest() == df_oracle.hash_a

            # Anti-equivocation check: honest oracles 1 & 2 refuse releasing Outcome B!
            anti_eq_blocked = False
            try:
                df_oracle.release_share(1, "B")
            except RuntimeError:
                anti_eq_blocked = True
            assert anti_eq_blocked

            # Beneficiary A signs & mines R_B with ONLY 1 reconstructed secret item (S_A)!
            dest2_a = fresh_p2wsh_dest("s2-A")
            set2_raw, set2_meta = cos.sign_compressed_tranche_spend(
                store=sa2.settle_store, vault=vb2, branch="settle", pool=ra2.opposing_settle_pool,
                funding_txid=ftx2, vout=1, amount_sats=42_500, dest_spk=dest2_a, fee_sats=1_250,
                locktime=0, verifier=args.verifier, oracle_secret=sec2_a,
            )
            # Negative controls on compressed 1-hash gate
            neg2: dict[str, bool] = {}
            for lbl, bad_sec in (
                ("empty_secret_rejected", b""),
                ("bit_flipped_secret_rejected", bytes([sec2_a[0] ^ 1]) + sec2_a[1:]),
                ("wrong_outcome_secret_rejected", to.shamir_reconstruct_gf256([(1, df_oracle._shares_b[0]), (2, df_oracle._shares_b[1]), (3, df_oracle._shares_b[2])])),
            ):
                btx = parse_tx(set2_raw)
                btx.inputs[0].witness[-3] = bad_sec
                neg2[lbl] = not sc.verify_consensus_input(args.verifier, btx.serialize().hex(), vb2.spk, 42_500, 0)
            bpay = parse_tx(set2_raw)
            bpay.outputs[0] = (bpay.outputs[0][0] - 1, bpay.outputs[0][1])
            bpay.inputs[0].witness[-4] = ecc.der(*ecc.sign(ra2.opposing_settle_pool.lock.key, vb2.digests(bpay, 0, 42_500)[0]))
            neg2["payout_mutation_with_repaired_cosig_rejected"] = not sc.verify_consensus_input(args.verifier, bpay.serialize().hex(), vb2.spk, 42_500, 0)
            bsel = parse_tx(set2_raw)
            bsel.inputs[0].witness[-2] = b""
            neg2["selector_flip_rejected"] = not sc.verify_consensus_input(args.verifier, bsel.serialize().hex(), vb2.spk, 42_500, 0)
            assert all(neg2.values()), f"Scenario 2 negative controls failed: {neg2}"

            m2_set = mine_and_verify(node, set2_raw)

            # Owner A independent refund of R_A (pre-expiry rejected -> post-expiry mined)
            ref2_raw, ref2_meta = cos.sign_compressed_tranche_spend(
                store=sa2.own_store, vault=va2, branch="refund", pool=ra2.own_owner_pool,
                funding_txid=ftx2, vout=0, amount_sats=42_500, dest_spk=dest2_a, fee_sats=1_250,
                locktime=exp2, verifier=args.verifier, oracle_secret=None,
            )
            assert node.call("testmempoolaccept", [ref2_raw.hex()])[0]["allowed"] is False
            node.call("generatetoaddress", exp2 - node.call("getblockcount"), node.addr)
            m2_ref = mine_and_verify(node, ref2_raw)

            scenarios["scenario_2_compressed_direct_63_9_4"] = {
                "passed": True,
                "layout": "63/9/4",
                "script_ops": vb2.counted_ops,
                "script_bytes": len(vb2.script),
                "prefunding_gate": pref2,
                "reveal_cheater_localized": cheaters2,
                "anti_equivocation_blocked_conflict": anti_eq_blocked,
                "negative_controls": neg2,
                "settle_RB": {**m2_set, "meta": set2_meta},
                "refund_RA": {**m2_ref, "meta": ref2_meta},
                "combined_vB": m2_set["vsize"] + m2_ref["vsize"],
            }
            size_measurements.extend([
                {
                    "variant": "compressed_direct", "layout": "63/9/4", "branch": "settle",
                    "script_ops": vb2.counted_ops, "script_bytes": len(vb2.script),
                    "vsize": m2_set["vsize"], "weight": m2_set["weight"], "raw_bytes": m2_set["raw_bytes"],
                    "witness_items": set2_meta["witness_items"],
                    "search_trials": set2_meta["search"]["trials"],
                    "search_seconds": set2_meta["search"]["search_seconds"],
                },
                {
                    "variant": "compressed_direct", "layout": "63/9/4", "branch": "refund",
                    "script_ops": va2.counted_ops, "script_bytes": len(va2.script),
                    "vsize": m2_ref["vsize"], "weight": m2_ref["weight"], "raw_bytes": m2_ref["raw_bytes"],
                    "witness_items": ref2_meta["witness_items"],
                    "search_trials": ref2_meta["search"]["trials"],
                    "search_seconds": ref2_meta["search"]["search_seconds"],
                },
            ])
            print(
                f"  OK Scenario 2 (Compressed Direct 63/9/4): Settle={m2_set['vsize']} vB ({set2_meta['witness_items']} wit), "
                f"Refund={m2_ref['vsize']} vB ({ref2_meta['witness_items']} wit), total={m2_set['vsize']+m2_ref['vsize']} vB",
                flush=True,
            )

            # ------------------------------------------------------------------
            # SCENARIO 3: Compressed Immediate Collateral Recovery Design 6A (53/9/4, +7 ops / +73 B) — ALL 3 Branches + Audit #5!
            # ------------------------------------------------------------------
            print("\n=== [Scenario 3] Compressed Immediate Recovery Design 6A (53/9/4, +7 ops / +73 B) — ALL 3 Branches + Audit #5 ===", flush=True)
            ora3_b = to.DealerFreeThresholdSha256Oracle("pq-dlc-06-evt-3b")
            ra3_1, rb3_1, va3_1, vb3_1, sa3_1, sb3_1, ftx3_1, exp3_1, _, _ = build_compressed_contract(
                label="s3_6a_b1_settle", oracle=ora3_b,
                n_pool=53, h=9, c=4, cutoff=120, mode="compressed_imm_rec_6a",
            )
            assert va3_1.counted_ops == 201 and len(va3_1.script) <= 3600
            sec3_b, _ = ora3_b.verify_and_reconstruct("B", [ora3_b.release_share(1, "B"), ora3_b.release_share(2, "B"), ora3_b.release_share(3, "B")])
            raw3_set, meta3_set = cos.sign_compressed_tranche_spend(
                store=sb3_1.settle_store, vault=va3_1, branch="settle", pool=rb3_1.opposing_settle_pool,
                funding_txid=ftx3_1, vout=0, amount_sats=42_500, dest_spk=fresh_p2wsh_dest("s3-B"), fee_sats=1_250,
                locktime=0, verifier=args.verifier, oracle_secret=sec3_b,
            )
            m3_set = mine_and_verify(node, raw3_set)

            # Branch 2: Owner A wins -> IMMEDIATE RECOVERY BEFORE EXPIRY (nLockTime=0) + Winner claims R_B immediately!
            ora3_a = to.DealerFreeThresholdSha256Oracle("pq-dlc-06-evt-3a")
            ra3_2, rb3_2, va3_2, vb3_2, sa3_2, sb3_2, ftx3_2, exp3_2, _, _ = build_compressed_contract(
                label="s3_6a_b2_imm_rec", oracle=ora3_a,
                n_pool=53, h=9, c=4, cutoff=120, mode="compressed_imm_rec_6a",
            )
            sec3_a, _ = ora3_a.verify_and_reconstruct("A", [ora3_a.release_share(0, "A"), ora3_a.release_share(1, "A"), ora3_a.release_share(2, "A")])
            raw3_rec, meta3_rec = cos.sign_compressed_tranche_spend(
                store=sa3_2.own_store, vault=va3_2, branch="immediate_recovery", pool=ra3_2.own_owner_pool,
                funding_txid=ftx3_2, vout=0, amount_sats=42_500, dest_spk=fresh_p2wsh_dest("s3-A-rec"), fee_sats=1_250,
                locktime=0, verifier=args.verifier, oracle_secret=sec3_a,
            )
            # AUDIT FINDING #5 LIVE CHECK 1: With nLockTime=0 (< expiry), third party trying to strip S_A and flip
            # Branch 2 [S_A, b"\x01", b""] -> Branch 3 [b"", b""] MUST BE REJECTED by CLTV consensus!
            mal_pre = parse_tx(raw3_rec)
            # Witness ends with: [cosig_X, S_A, b"\x01", b"", script] -> replace [S_A, b"\x01", b""] with [b"", b""]
            mal_pre.inputs[0].witness = mal_pre.inputs[0].witness[:-4] + [b"", b"", va3_2.script]
            pre_expiry_wtxid_malleation_blocked = not sc.verify_consensus_input(args.verifier, mal_pre.serialize().hex(), va3_2.spk, 42_500, 0)
            assert pre_expiry_wtxid_malleation_blocked

            # Mine BOTH immediate recovery (R_A) AND beneficiary claim (R_B) strictly BEFORE expiry!
            m3_rec = mine_and_verify(node, raw3_rec)
            h_after_rec = node.call("getblockcount")
            assert h_after_rec < exp3_2

            # One-disclosure check: single local own_pool_fence blocks any later refund
            later_ref_blocked = False
            try:
                cos.sign_compressed_tranche_spend(
                    store=sa3_2.own_store, vault=va3_2, branch="refund", pool=ra3_2.own_owner_pool,
                    funding_txid=ftx3_2, vout=0, amount_sats=42_500, dest_spk=fresh_p2wsh_dest("s3-dup"), fee_sats=1_250,
                    locktime=exp3_2, verifier=args.verifier, oracle_secret=None,
                )
            except CustodyError:
                later_ref_blocked = True
            assert later_ref_blocked

            raw3_win, meta3_win = cos.sign_compressed_tranche_spend(
                store=sa3_2.settle_store, vault=vb3_2, branch="settle", pool=ra3_2.opposing_settle_pool,
                funding_txid=ftx3_2, vout=1, amount_sats=42_500, dest_spk=fresh_p2wsh_dest("s3-A-win"), fee_sats=1_250,
                locktime=0, verifier=args.verifier, oracle_secret=sec3_a,
            )
            m3_win = mine_and_verify(node, raw3_win)
            assert node.call("getblockcount") < exp3_2

            # Branch 3 (Oracle unavailable -> Timelocked refund after expiry) + AUDIT FINDING #5 LIVE CHECK 2!
            ora3_3 = to.DealerFreeThresholdSha256Oracle("pq-dlc-06-evt-3ref")
            ra3_3, rb3_3, va3_3, vb3_3, sa3_3, sb3_3, ftx3_3, exp3_3, _, _ = build_compressed_contract(
                label="s3_6a_b3_refund", oracle=ora3_3,
                n_pool=53, h=9, c=4, cutoff=120, mode="compressed_imm_rec_6a",
            )
            raw3_ref, meta3_ref = cos.sign_compressed_tranche_spend(
                store=sa3_3.own_store, vault=va3_3, branch="refund", pool=ra3_3.own_owner_pool,
                funding_txid=ftx3_3, vout=0, amount_sats=42_500, dest_spk=fresh_p2wsh_dest("s3-A-ref"), fee_sats=1_250,
                locktime=exp3_3, verifier=args.verifier, oracle_secret=None,
            )
            assert node.call("testmempoolaccept", [raw3_ref.hex()])[0]["allowed"] is False

            # AUDIT FINDING #5 LIVE CHECK 2: If S_A were publicly known alongside a nLockTime=expiry refund tx,
            # swapping [b"", b""] -> [S_A, b"\x01", b""] changes ONLY wtxid while preserving exact txid & outputs!
            pub_sec3_3a = to.shamir_reconstruct_gf256([(1, ora3_3._shares_a[0]), (2, ora3_3._shares_a[1]), (3, ora3_3._shares_a[2])])
            mal_post = parse_tx(raw3_ref)
            mal_post.inputs[0].witness = mal_post.inputs[0].witness[:-3] + [pub_sec3_3a, b"\x01", b"", va3_3.script]
            mal_post_raw = mal_post.serialize()
            post_expiry_wtxid_malleation_consensus_valid = sc.verify_consensus_input(args.verifier, mal_post_raw.hex(), va3_3.spk, 42_500, 0)
            orig_txid = node.call("decoderawtransaction", raw3_ref.hex())["txid"]
            orig_wtxid = node.call("decoderawtransaction", raw3_ref.hex())["hash"]
            mal_dec = node.call("decoderawtransaction", mal_post_raw.hex())
            assert post_expiry_wtxid_malleation_consensus_valid
            assert mal_dec["txid"] == orig_txid and mal_dec["hash"] != orig_wtxid

            # Mine the original untouched Branch 3 refund after expiry
            node.call("generatetoaddress", exp3_3 - node.call("getblockcount"), node.addr)
            m3_ref = mine_and_verify(node, raw3_ref)

            scenarios["scenario_3_compressed_imm_rec_6a_53_9_4_and_audit5"] = {
                "passed": True,
                "layout": "53/9/4",
                "script_ops": va3_1.counted_ops,
                "script_bytes": len(va3_1.script),
                "branch1_beneficiary_settle": {**m3_set, "witness_items": meta3_set["witness_items"]},
                "branch2_owner_immediate_recovery_before_expiry": {
                    **m3_rec,
                    "witness_items": meta3_rec["witness_items"],
                    "mined_height": h_after_rec,
                    "expiry_height": exp3_2,
                    "blocks_saved_before_expiry": exp3_2 - h_after_rec,
                    "winner_also_claimed_opposing_tranche_txid": m3_win["txid"],
                    "one_disclosure_fence_blocked_later_refund": later_ref_blocked,
                },
                "branch3_oracle_unavailable_refund": {**m3_ref, "witness_items": meta3_ref["witness_items"]},
                "combined_immediate_settlement_vB": m3_win["vsize"] + m3_rec["vsize"],
                "audit_finding_5_empirical_proof": {
                    "nLockTime_0_blocks_pre_expiry_wtxid_malleation": pre_expiry_wtxid_malleation_blocked,
                    "post_expiry_public_secret_wtxid_malleation_consensus_valid": post_expiry_wtxid_malleation_consensus_valid,
                    "txid_invariant": mal_dec["txid"] == orig_txid,
                    "wtxid_changed": mal_dec["hash"] != orig_wtxid,
                },
            }
            size_measurements.extend([
                {
                    "variant": "compressed_imm_rec_6a", "layout": "53/9/4", "branch": "settle",
                    "script_ops": va3_1.counted_ops, "script_bytes": len(va3_1.script),
                    "vsize": m3_set["vsize"], "weight": m3_set["weight"], "raw_bytes": m3_set["raw_bytes"],
                    "witness_items": meta3_set["witness_items"],
                    "search_trials": meta3_set["search"]["trials"],
                    "search_seconds": meta3_set["search"]["search_seconds"],
                },
                {
                    "variant": "compressed_imm_rec_6a", "layout": "53/9/4", "branch": "immediate_recovery",
                    "script_ops": va3_2.counted_ops, "script_bytes": len(va3_2.script),
                    "vsize": m3_rec["vsize"], "weight": m3_rec["weight"], "raw_bytes": m3_rec["raw_bytes"],
                    "witness_items": meta3_rec["witness_items"],
                    "search_trials": meta3_rec["search"]["trials"],
                    "search_seconds": meta3_rec["search"]["search_seconds"],
                },
                {
                    "variant": "compressed_imm_rec_6a", "layout": "53/9/4", "branch": "refund",
                    "script_ops": va3_3.counted_ops, "script_bytes": len(va3_3.script),
                    "vsize": m3_ref["vsize"], "weight": m3_ref["weight"], "raw_bytes": m3_ref["raw_bytes"],
                    "witness_items": meta3_ref["witness_items"],
                    "search_trials": meta3_ref["search"]["trials"],
                    "search_seconds": meta3_ref["search"]["search_seconds"],
                },
            ])
            print(
                f"  OK Scenario 3 (Compressed Design 6A 53/9/4): Settle={m3_set['vsize']} vB, ImmRec={m3_rec['vsize']} vB "
                f"(mined @h={h_after_rec}<exp={exp3_2}, total={m3_win['vsize']+m3_rec['vsize']} vB), Refund={m3_ref['vsize']} vB; Audit #5 confirmed!",
                flush=True,
            )

            # ------------------------------------------------------------------
            # SCENARIO 4: Design 6A + Maturity CLTV (75/7/6, 201 ops, +11 ops) + Chain Reorg & Identical-Byte Replay
            # ------------------------------------------------------------------
            print("\n=== [Scenario 4] Design 6A + Maturity CLTV (75/7/6, +11 ops) + Chain Reorg & Byte-Identical Replay ===", flush=True)
            ora4 = to.DealerFreeThresholdSha256Oracle("pq-dlc-06-evt-4")
            ra4, rb4, va4, vb4, sa4, sb4, ftx4, exp4, mat4, _ = build_compressed_contract(
                label="s4_6a_maturity_reorg", oracle=ora4,
                n_pool=75, h=7, c=6, cutoff=1, mode="compressed_imm_rec_6a",
                expiry_offset=8, maturity_offset=4,
            )
            assert mat4 is not None and va4.counted_ops <= 201 and len(va4.script) <= 3600
            sec4_a, _ = ora4.verify_and_reconstruct("A", [ora4.release_share(0, "A"), ora4.release_share(1, "A"), ora4.release_share(3, "A")])
            raw4_rec, meta4_rec = cos.sign_compressed_tranche_spend(
                store=sa4.own_store, vault=va4, branch="immediate_recovery", pool=ra4.own_owner_pool,
                funding_txid=ftx4, vout=0, amount_sats=42_500, dest_spk=fresh_p2wsh_dest("s4-A"), fee_sats=1_250,
                locktime=mat4, verifier=args.verifier, oracle_secret=sec4_a,
            )
            # Pre-maturity rejection even though threshold secret S_A was released early!
            assert node.call("testmempoolaccept", [raw4_rec.hex()])[0]["allowed"] is False
            node.call("generatetoaddress", mat4 - node.call("getblockcount"), node.addr)
            m4_orig = mine_and_verify(node, raw4_rec)

            # Chain reorg -> reopen R_A -> local fence refuses re-sign & serves exact byte-identical cached tx!
            node.call("invalidateblock", m4_orig["block"])
            e1 = node.call("generateblock", node.addr, [])["hash"]
            e2 = node.call("generateblock", node.addr, [])["hash"]
            assert node.call("gettxout", ftx4, 0, False) is not None
            resign_refused = False
            try:
                sa4.own_store.generate_once(b"resign-attempt", lambda _p: b"", lambda _p, _a: True)
            except CustodyError:
                resign_refused = True
            assert resign_refused
            replayed4 = sa4.own_store.release("broadcaster")
            assert replayed4 == raw4_rec
            if m4_orig["txid"] not in node.call("getrawmempool"):
                node.call("sendrawtransaction", replayed4.hex())
            remined4_blk = node.call("generatetoaddress", 1, node.addr)[0]
            assert node.call("getrawtransaction", m4_orig["txid"], True, remined4_blk)["confirmations"] == 1

            scenarios["scenario_4_6a_maturity_cltv_and_reorg_replay"] = {
                "passed": True,
                "layout": "75/7/6",
                "script_ops": va4.counted_ops,
                "script_bytes": len(va4.script),
                "maturity_height": mat4,
                "early_release_blocked_before_maturity": True,
                "mined_at_maturity": m4_orig,
                "reorg_empty_blocks": [e1, e2],
                "fence_refused_resign": resign_refused,
                "replayed_bytes_identical": True,
                "remined_block": remined4_blk,
                "signer_calls_total": meta4_rec["signer_calls"],
            }
            size_measurements.append({
                "variant": "compressed_imm_rec_6a_maturity", "layout": "75/7/6", "branch": "immediate_recovery",
                "script_ops": va4.counted_ops, "script_bytes": len(va4.script),
                "vsize": m4_orig["vsize"], "weight": m4_orig["weight"], "raw_bytes": m4_orig["raw_bytes"],
                "witness_items": meta4_rec["witness_items"],
                "search_trials": meta4_rec["search"]["trials"],
                "search_seconds": meta4_rec["search"]["search_seconds"],
            })
            print(f"  OK Scenario 4 (Design 6A + Maturity CLTV 75/7/6): Early release blocked until h={mat4}, mined ({m4_orig['vsize']} vB), reorg+identical replay passed!", flush=True)

            elapsed = time.perf_counter() - t_start
            receipt = {
                "schema": "shz-pq-dlc-06/regtest-compressed-oracle/v1",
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
                "openssl": ssl_info,
                "oracle_slh_dsa_keygen_seconds": slh_oracles.keygen_seconds,
                "host": {"platform": platform.platform(), "python": platform.python_version(), "logical_cpus": os.cpu_count()},
                "security_scope_disclaimer": (
                    "Reduced-work smoke DER limits (D=(59,)*h) on full 201-opcode compressed single-SHA256 oracle-gated "
                    "P2WSH scripts with ordinary SIGHASH_ALL. Validates dealer-free GF(2^8) VSS + SPDZ Boolean SHA-256 MPC, "
                    "SLH-DSA-SHA2-128s announcements, consensus/relay mechanics, sizes, local one-disclosure fences, and "
                    "Audit Finding #5 ONLY — NOT production PQSB security levels. Production custody disabled."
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
            print(f"\n=== ALL {len(scenarios)} PQ-DLC-06 LIVE REGTEST SCENARIOS PASSED in {elapsed:.2f}s ===", flush=True)
            print(f"Wrote {args.receipt}", flush=True)
        finally:
            node.stop()


if __name__ == "__main__":
    main()
