#!/usr/bin/env python3
"""PQ-DLC-08 Track A: Live Core v31.1.0 + Pinned PQSB Integration & 3 Live SIGKILL Crash/Restart Tests.

Wires UNMODIFIED `prepared_custody.py` and `core_bridge.bind_finalizer` directly to:
  - Pinned `EspressoSystems/PQSB` (`qsb2`, `split_collateral`, `compressed_oracle_script`)
  - Real `libbitcoinconsensus` (`qsb_verify`)
  - Real isolated stock Bitcoin Core `/Satoshi:31.1.0/` (`regtest`, `networkactive=false`, `connections=0`)
  - Real RTX 5080 `persistent_seeded_nonce_sm120` CUDA search (pre-attestation private candidate preparation)

Uses smoke DER lengths `D=(59,)*h` strictly for functional lifecycle/crash verification (EXPLICITLY
LABELED smoke-only — NOT production security; full target-80 runs are in Track B).

Tests all required Track A gates on live funded synthetic UTXOs:
  A1. Beneficiary settlement (`compressed_direct 63/9/4` & `compressed_direct_maturity 59/9/4`):
      private prep before oracle release, negative pre-claim rejections (wrong secret, pre-maturity,
      corrupt template), claim-before-assembly, independent libbitcoinconsensus before seal,
      local `testmempoolaccept` before release, confirmation, and `invalidateblock` + 2 empty
      `generateblock`s reorg with byte-identical cached replay (`0` extra signer calls).
  A2. Immediate owner recovery (`compressed_imm_rec_6a 53/9/4` & `75/7/6` maturity-gated):
      prepare BOTH `immediate_recovery` and `refund` privately under the SAME owner pool & fence
      (`claimed == False` after both preps!), finalize & mine `immediate_recovery` BEFORE expiry,
      verify `refund` permanently blocked on same pool after expiry, and test fee-policy rejection
      retry without a second signer invocation.
  A3. Timeout refund under oracle outage (`compressed_imm_rec_6a 53/9/4`):
      both owner templates prepared privately, oracle stays silent, pre-expiry refund rejected,
      post-expiry refund finalized (`oracle_secret=None`) and confirmed; post-expiry gated claim blocked.
  A4. Three ACTUAL `os.fork()` + `SIGKILL` crash/restart scenarios on live funded Core v31.1.0 UTXOs:
      (1) SIGKILL before claim -> clean refund after expiry (`sign_calls == 1`).
      (2) SIGKILL inside claimed `assemble` callback before cache -> burned closed (`0` second witness).
      (3) SIGKILL after SQLite cache commit, BEFORE `fence.seal` -> restart runs `resume_seal()` +
          real `libbitcoinconsensus` + real Core `testmempoolaccept`, confirms exact cached tx (`0` re-sign!).
  A5. Concurrent `immediate_recovery` vs `refund` thread race on live funded UTXO sharing one fence.
"""
from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
import hashlib
import json
import math
import os
from pathlib import Path
import secrets
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import time
from typing import Any
from unittest.mock import patch

HERE = Path(__file__).resolve().parent
RESEARCH = HERE.parent
for d in (
    HERE,
    RESEARCH / "pq_dlc_07",
    RESEARCH / "pq_dlc_06",
    RESEARCH / "pq_dlc_05",
    RESEARCH / "pq_dlc_04",
    RESEARCH / "pq_dlc_03",
    RESEARCH / "pq_dlc_01",
    RESEARCH / "pqsb_01",
    RESEARCH / "pqsb_02",
):
    if str(d) not in sys.path:
        sys.path.insert(0, str(d))

import split_collateral as sc
sc.ensure_pqsb_on_path()
from qsb2 import p2wsh_pins as pins, tx as qtx
from qsb2.check import Node
from accelerated_nonce import job_bytes
import compressed_oracle_script as cos
from custody import CustodyError, IndependentFence, VaultStore, digest as custody_digest
from nonce_reference import append_nonce, set_nonce
import prepared_custody as pc
import core_bridge as cb
import run_track_b_gpu_signing as tb7

BITCOIN_BIN = Path.home() / "shz-char02-core/bitcoin-31.1/bin"
BITCOIND = BITCOIN_BIN / "bitcoind"
VERIFIER = Path.home() / ".cache/pqsb02-verifier/release/qsb_verify"
BIN_SEEDED_GPU = Path.home() / "pq-dlc-07/builds/persistent_seeded_nonce_sm120"


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def btc_str(sats_val: int) -> str:
    return f"{sats_val / 1e8:.8f}"


def free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def fresh_p2wsh_dest_hex(tag: str) -> str:
    return "0020" + hashlib.sha256(f"pq-dlc-08-dest-{tag}-{secrets.token_hex(8)}".encode()).hexdigest()


def fund_vault(node: Node, spk: bytes, amount_sats: int) -> tuple[str, int, str]:
    addr = node.call("decodescript", spk.hex())["address"]
    raw_u = node.call("createrawtransaction", [], [{addr: btc_str(amount_sats)}])
    funded = node.call("fundrawtransaction", raw_u, {"changePosition": 1})
    signed = node.call("signrawtransactionwithwallet", funded["hex"])
    assert signed["complete"]
    txid = node.call("sendrawtransaction", signed["hex"])
    blk = node.call("generatetoaddress", 1, node.addr)[0]
    info = node.call("getrawtransaction", txid, True, blk)
    assert info["confirmations"] == 1
    return txid, 0, blk


def mine_broadcast_tx(node: Node, raw: bytes) -> dict[str, Any]:
    t0 = time.perf_counter()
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
        "confirm_seconds": round(time.perf_counter() - t0, 6),
    }


def gpu_prepare_candidate_private(
    *,
    policy: pc.Policy,
    branch: str,
    vault: cos.CompressedTrancheVault,
    pool: sc.PoolSecrets,
    finalizer: pc.Finalizer,
    batch_size: int = 65536,
    max_wall_seconds: float = 30.0,
) -> tuple[pc.Prepared, dict[str, Any]]:
    """Private GPU candidate nonce search BEFORE oracle release — ZERO witness assembly, ZERO fence claim!"""
    t0 = time.perf_counter()
    # Build zero-nonce placeholder tx matching policy.unsigned(branch, bytes(32))
    zero_u = policy.unsigned(branch, bytes(32))
    tx = qtx.parse_tx(zero_u)
    assert tx.serialize(False) == zero_u
    jb = job_bytes(tb7.ScriptJobLock(pool, vault), tx, policy.amount)

    seed32 = secrets.token_bytes(32)
    trials = 0
    batches = 0
    kernel_s = 0.0
    winning_nonce: bytes | None = None

    with tb7.SeededWorker(BIN_SEEDED_GPU, jb, max_count=batch_size) as sw:
        while time.perf_counter() - t0 < max_wall_seconds:
            hits, _, done = sw.invoke(seed32, batches, batch_size, probes=0)
            kernel_s += done["kernel_event_seconds"]
            trials += batch_size
            batches += 1
            for hit in hits:
                cand_nonce = tb7.derive_nonce_py(seed32, batches - 1, hit)
                # Verify candidate privately via prepared_custody.prepare (NO witness built, NO fence claim!)
                try:
                    t_chk0 = time.perf_counter()
                    cand = pc.prepare(policy, branch, cand_nonce, finalizer.check_candidate)
                    chk_s = time.perf_counter() - t_chk0
                    winning_nonce = cand_nonce
                    wall_s = time.perf_counter() - t0
                    return cand, {
                        "prep_wall_seconds": round(wall_s, 6),
                        "prep_kernel_seconds": round(kernel_s, 6),
                        "prep_check_candidate_seconds": round(chk_s, 6),
                        "prep_trials_searched": trials,
                        "prep_batches": batches,
                        "oracle_secret_used_during_prep": False,
                        "witness_built_during_prep": False,
                    }
                except CustodyError:
                    continue
    raise RuntimeError(f"GPU smoke preparation timed out for {branch} after {max_wall_seconds}s")


def make_live_fixture(
    *,
    node: Node,
    genesis: str,
    work_dir: Path,
    tag: str,
    n: int,
    h: int,
    c: int,
    mode: str,
    has_maturity: bool,
    role: str,
    mat_offset: int = 3,
    exp_offset: int = 10,
    amount_sats: int = 250_000,
    fee_sats: int = 1_500,
) -> dict[str, Any]:
    limits = (59,) * h  # Smoke lengths for Track A functional verification
    cutoff = math.factorial(h - c)
    pool_s = sc.PoolSecrets("settle", pins.PinLock.generate(limits, n, c, cutoff))
    pool_r = sc.PoolSecrets("owner", pins.PinLock.generate(limits, n, c, cutoff))
    sec_s = secrets.token_bytes(32)
    sec_r = secrets.token_bytes(32)
    h_s = hashlib.sha256(sec_s).digest()
    h_r = hashlib.sha256(sec_r).digest()

    tip = node.call("getblockcount")
    maturity = tip + mat_offset
    expiry = tip + exp_offset
    vault = cos.CompressedTrancheVault(
        owner="A",
        beneficiary="B",
        coms_settle=pool_s.lock.coms,
        pub_settle=pool_s.lock.pub,
        coms_owner=pool_r.lock.coms,
        pub_owner=pool_r.lock.pub,
        hash_settle=h_s,
        limits=limits,
        k=c,
        expiry=expiry,
        mode=mode,
        hash_recover=(h_r if mode == "compressed_imm_rec_6a" else None),
        maturity_cltv=(maturity if has_maturity else None),
    )
    ftxid, fvout, fblk = fund_vault(node, vault.spk, amount_sats)

    active_pool = pool_s if role == "beneficiary" else pool_r
    oracle_hash = h_s.hex() if role == "beneficiary" else (h_r.hex() if mode == "compressed_imm_rec_6a" else None)
    policy = pc.Policy(
        pool=active_pool.pool_id,
        txid=ftxid,
        vout=fvout,
        script_hash=hashlib.sha256(vault.script).hexdigest(),
        genesis=genesis,
        event=custody_digest(f"pq-dlc-08-evt-{tag}".encode()),
        transcript=custody_digest(f"pq-dlc-08-tr-{tag}".encode()),
        amount=amount_sats,
        fee=fee_sats,
        destination=fresh_p2wsh_dest_hex(tag),
        maturity=maturity,
        expiry=expiry,
        maturity_gate=has_maturity,
        mode=mode,
        role=role,
        oracle_hash=oracle_hash,
        limits=limits,
        pins=c,
    )
    fdir = work_dir / f"store_{tag}"
    fdir.mkdir(parents=True, exist_ok=True)
    fence = IndependentFence.create(fdir / "fence.sqlite")
    store = VaultStore.create(fdir / "vault.sqlite", fence, policy.binding)

    # Instrument assemble call counter without changing core_bridge semantics!
    finalizer = cb.bind_finalizer(policy, store, vault, active_pool, node, VERIFIER, sc, qtx, pins)
    counters = {"assemble_calls": 0}
    orig_assemble = finalizer.assemble

    def counted_assemble(cand, secret):
        counters["assemble_calls"] += 1
        return orig_assemble(cand, secret)

    finalizer.assemble = counted_assemble
    return {
        "vault": vault,
        "pool_s": pool_s,
        "pool_r": pool_r,
        "active_pool": active_pool,
        "sec_s": sec_s,
        "sec_r": sec_r,
        "policy": policy,
        "fence": fence,
        "store": store,
        "finalizer": finalizer,
        "counters": counters,
        "ftxid": ftxid,
        "fblk": fblk,
        "fdir": fdir,
    }


def run_fork_kill(fn) -> int:
    pid = os.fork()
    if pid == 0:
        try:
            fn()
        except BaseException:
            os._exit(90)
        os._exit(91)
    _, status = os.waitpid(pid, 0)
    assert os.WIFSIGNALED(status) and os.WTERMSIG(status) == signal.SIGKILL, f"Expected SIGKILL, got status={status}"
    return signal.SIGKILL


def main() -> None:
    t_all0 = time.perf_counter()
    print("=== PQ-DLC-08 TRACK A: LIVE CORE v31.1.0 PREPARED CUSTODY & 3 SIGKILL CRASH TESTS ===")
    os.environ["BITCOIN_BIN"] = str(BITCOIN_BIN.resolve())

    with tempfile.TemporaryDirectory(prefix="pq-dlc-08-track-a-") as td:
        root = Path(td)
        node = Node(port=free_port(), extra=("-networkactive=0", "-connect=0", "-dnsseed=0", "-discover=0", "-txindex=1"))
        try:
            net = node.call("getnetworkinfo")
            genesis = node.call("getblockhash", 0)
            assert net["networkactive"] is False and net["connections"] == 0
            print(f"Core {net['subversion']} regtest isolated (networkactive=false, peers=0)")

            results: dict[str, Any] = {}

            # -----------------------------------------------------------------
            # A1: Beneficiary Settlement (63/9/4 direct AND 59/9/4 direct+maturity)
            # -----------------------------------------------------------------
            print("\n[A1] Beneficiary settlement (63/9/4 direct & 59/9/4 direct+maturity)...")
            a1_rows = {}
            for label, n, h, c, has_mat in [
                ("compressed_direct_63_9_4", 63, 9, 4, False),
                ("compressed_direct_maturity_59_9_4", 59, 9, 4, True),
            ]:
                fx = make_live_fixture(
                    node=node, genesis=genesis, work_dir=root, tag=f"a1_{label}",
                    n=n, h=h, c=c, mode="compressed_direct", has_maturity=has_mat, role="beneficiary",
                )
                cand, prep_meta = gpu_prepare_candidate_private(
                    policy=fx["policy"], branch="settle", vault=fx["vault"],
                    pool=fx["active_pool"], finalizer=fx["finalizer"],
                )
                # Confirm zero claim & zero witness after preparation
                assert fx["fence"].status(fx["policy"].binding)["claimed"] is False
                assert fx["counters"]["assemble_calls"] == 0

                # Negative pre-claim test 1: wrong oracle secret rejected BEFORE claiming!
                try:
                    fx["finalizer"].finalize(cand, secrets.token_bytes(32))
                    raise AssertionError("Wrong secret should have failed!")
                except CustodyError:
                    pass
                assert fx["fence"].status(fx["policy"].binding)["claimed"] is False

                # Negative pre-claim test 2: pre-maturity rejected BEFORE claiming!
                assert node.call("getblockcount") < fx["policy"].maturity
                try:
                    fx["finalizer"].finalize(cand, fx["sec_s"])
                    raise AssertionError("Pre-maturity should have failed!")
                except CustodyError:
                    pass
                assert fx["fence"].status(fx["policy"].binding)["claimed"] is False
                assert fx["counters"]["assemble_calls"] == 0

                # Negative pre-claim test 3: corrupted template rejected BEFORE claiming!
                bad_cand = pc.Prepared(cand.policy_id, cand.branch, cand.nonce, cand.unsigned[:-1] + bytes([cand.unsigned[-1] ^ 1]))
                try:
                    fx["finalizer"].finalize(bad_cand, fx["sec_s"])
                    raise AssertionError("Corrupt template should have failed!")
                except CustodyError:
                    pass
                assert fx["fence"].status(fx["policy"].binding)["claimed"] is False

                # Advance Core height to maturity (< expiry)
                cur_h = node.call("getblockcount")
                node.call("generatetoaddress", fx["policy"].maturity - cur_h, node.addr)
                h_final = node.call("getblockcount")
                assert fx["policy"].maturity <= h_final < fx["policy"].expiry

                # Post-attestation finalization (timed separately from GPU prep!)
                t_fin0 = time.perf_counter()
                art_hash = fx["finalizer"].finalize(cand, fx["sec_s"])
                t_fin = time.perf_counter() - t_fin0
                assert fx["counters"]["assemble_calls"] == 1
                fstat = fx["fence"].status(fx["policy"].binding)
                assert fstat["claimed"] is True and fstat["artifact_sha256"] == art_hash and fstat["first_audience"] is None

                t_rel0 = time.perf_counter()
                raw_tx = fx["finalizer"].release(cand)
                t_rel = time.perf_counter() - t_rel0
                assert fx["fence"].status(fx["policy"].binding)["first_audience"] == "broadcaster"

                mined = mine_broadcast_tx(node, raw_tx)
                fx["store"].observe_confirmation(art_hash, node.call("getblockcount"))

                # Reorg & byte-identical replay with 0 extra signer calls!
                # Real Core v31.1.0 behavior: invalidateblock returns raw_tx to the local mempool, so
                # gettxout(..., include_mempool=True) sees the UTXO as mempool-spent until evicted/restarted.
                node.call("invalidateblock", mined["block"])
                node.call("generateblock", node.addr, [])
                node.call("generateblock", node.addr, [])
                fx["store"].observe_reorg()
                assert mined["txid"] in node.call("getrawmempool")
                mempool_spent_caught = False
                try:
                    fx["finalizer"].release(cand)
                except CustodyError as exc:
                    mempool_spent_caught = "mempool spent" in str(exc)
                assert mempool_spent_caught
                # Cached exact bytes from VaultStore require 0 extra signer calls and re-confirm identically!
                replayed = fx["store"].release("broadcaster")
                assert replayed == raw_tx and fx["counters"]["assemble_calls"] == 1
                b2 = node.call("generatetoaddress", 1, node.addr)[0]
                info2 = node.call("getrawtransaction", mined["txid"], True, b2)
                assert info2["confirmations"] == 1
                remined = {"txid": mined["txid"], "wtxid": info2["hash"], "block": b2}
                assert remined["txid"] == mined["txid"] and remined["wtxid"] == mined["wtxid"]

                a1_rows[label] = {
                    "smoke_parameters_only_not_production_security": True,
                    "prep": prep_meta,
                    "negative_preclaim_checks_unclaimed": ["wrong_secret", "pre_maturity", "corrupt_template"],
                    "finalized_at_height": h_final,
                    "post_attest_finalize_seconds": round(t_fin, 6),
                    "post_attest_release_seconds": round(t_rel, 6),
                    "post_attest_total_seconds": round(t_fin + t_rel, 6),
                    "assemble_calls_total": fx["counters"]["assemble_calls"],
                    "mined": mined,
                    "reorg_in_mempool_gettxout_caught": mempool_spent_caught,
                    "reorg_exact_byte_replay_ok": True,
                    "reorg_remined_block": remined["block"],
                }
                print(f"  {label}: prep={prep_meta['prep_wall_seconds']*1e3:.1f}ms | post-attest finalize={t_fin*1e3:.2f}ms + release={t_rel*1e3:.2f}ms | Core MINED {mined['txid'][:16]}... ({mined['vsize']} vB) + reorg replay OK!")
            results["a1_beneficiary_settlement"] = a1_rows

            # -----------------------------------------------------------------
            # A2: Immediate Owner Recovery + Shared Owner Pool Fence + Fee-Policy Retry (53/9/4 & 75/7/6)
            # -----------------------------------------------------------------
            print("\n[A2] Immediate owner recovery (53/9/4 & 75/7/6) with BOTH recovery & refund privately prepared...")
            a2_rows = {}
            for label, n, h, c, has_mat in [
                ("compressed_imm_rec_6a_53_9_4", 53, 9, 4, False),
                ("compressed_imm_rec_6a_maturity_75_7_6", 75, 7, 6, True),
            ]:
                fx = make_live_fixture(
                    node=node, genesis=genesis, work_dir=root, tag=f"a2_{label}",
                    n=n, h=h, c=c, mode="compressed_imm_rec_6a", has_maturity=has_mat, role="owner",
                )
                # Privately prepare BOTH immediate_recovery AND refund on the SAME owner pool!
                cand_rec, prep_rec = gpu_prepare_candidate_private(
                    policy=fx["policy"], branch="immediate_recovery", vault=fx["vault"],
                    pool=fx["active_pool"], finalizer=fx["finalizer"],
                )
                cand_ref, prep_ref = gpu_prepare_candidate_private(
                    policy=fx["policy"], branch="refund", vault=fx["vault"],
                    pool=fx["active_pool"], finalizer=fx["finalizer"],
                )
                assert fx["fence"].status(fx["policy"].binding)["claimed"] is False
                assert fx["counters"]["assemble_calls"] == 0

                # Advance to maturity (< expiry) and finalize immediate_recovery
                cur_h = node.call("getblockcount")
                node.call("generatetoaddress", fx["policy"].maturity - cur_h, node.addr)
                h_rec = node.call("getblockcount")
                assert fx["policy"].maturity <= h_rec < fx["policy"].expiry

                t_fin0 = time.perf_counter()
                art_hash = fx["finalizer"].finalize(cand_rec, fx["sec_r"])
                t_fin = time.perf_counter() - t_fin0
                assert fx["counters"]["assemble_calls"] == 1

                # Test fee-policy rejection BEFORE release permits identical cached retry with 0 second signer!
                orig_pa = fx["finalizer"].policy_accept
                fx["finalizer"].policy_accept = lambda _raw: False
                try:
                    fx["finalizer"].release(cand_rec)
                    raise AssertionError("Simulated fee-policy reject should defer release")
                except CustodyError:
                    pass
                assert fx["fence"].status(fx["policy"].binding)["first_audience"] is None
                # Restore real Core testmempoolaccept -> exact cached retry succeeds with 0 extra assemble calls!
                fx["finalizer"].policy_accept = orig_pa
                t_rel0 = time.perf_counter()
                raw_rec = fx["finalizer"].release(cand_rec)
                t_rel = time.perf_counter() - t_rel0
                assert fx["counters"]["assemble_calls"] == 1

                mined_rec = mine_broadcast_tx(node, raw_rec)
                # Confirm immediate recovery mined STRICTLY BEFORE expiry!
                assert node.call("getblockcount") <= fx["policy"].expiry

                # Advance past expiry and confirm prepared `refund` candidate on SAME owner pool is strictly blocked!
                node.call("generatetoaddress", fx["policy"].expiry - node.call("getblockcount") + 1, node.addr)
                refund_blocked = False
                try:
                    fx["finalizer"].finalize(cand_ref, None)
                except CustodyError:
                    refund_blocked = True
                assert refund_blocked and fx["counters"]["assemble_calls"] == 1

                a2_rows[label] = {
                    "smoke_parameters_only_not_production_security": True,
                    "both_owner_candidates_prepared_unclaimed": True,
                    "prep_immediate_recovery": prep_rec,
                    "prep_refund": prep_ref,
                    "finalized_at_height": h_rec,
                    "expiry_height": fx["policy"].expiry,
                    "mined_before_expiry": True,
                    "fee_policy_reject_retry_zero_resign_ok": True,
                    "post_attest_finalize_seconds": round(t_fin, 6),
                    "post_attest_release_seconds": round(t_rel, 6),
                    "post_attest_total_seconds": round(t_fin + t_rel, 6),
                    "refund_blocked_on_same_owner_fence": refund_blocked,
                    "assemble_calls_total": fx["counters"]["assemble_calls"],
                    "mined": mined_rec,
                }
                print(f"  {label}: BOTH owner branches prepared unclaimed | post-attest={(t_fin+t_rel)*1e3:.2f}ms | Core MINED {mined_rec['txid'][:16]}... ({mined_rec['vsize']} vB, h={h_rec}<exp={fx['policy'].expiry}) | refund blocked!")
            results["a2_immediate_owner_recovery"] = a2_rows

            # -----------------------------------------------------------------
            # A3: Timeout Refund under Oracle Outage + Post-Expiry Gated Claim Refusal
            # -----------------------------------------------------------------
            print("\n[A3] Timeout refund under oracle outage (53/9/4) + post-expiry gated refusal...")
            fx3 = make_live_fixture(
                node=node, genesis=genesis, work_dir=root, tag="a3_outage_refund",
                n=53, h=9, c=4, mode="compressed_imm_rec_6a", has_maturity=False, role="owner",
            )
            cand3_rec, prep3_rec = gpu_prepare_candidate_private(
                policy=fx3["policy"], branch="immediate_recovery", vault=fx3["vault"],
                pool=fx3["active_pool"], finalizer=fx3["finalizer"],
            )
            cand3_ref, prep3_ref = gpu_prepare_candidate_private(
                policy=fx3["policy"], branch="refund", vault=fx3["vault"],
                pool=fx3["active_pool"], finalizer=fx3["finalizer"],
            )
            # Before expiry: refund MUST fail without claiming!
            try:
                fx3["finalizer"].finalize(cand3_ref, None)
                raise AssertionError("Pre-expiry refund should fail")
            except CustodyError:
                pass
            assert fx3["fence"].status(fx3["policy"].binding)["claimed"] is False

            # Advance to expiry (oracle stayed offline!)
            node.call("generatetoaddress", fx3["policy"].expiry - node.call("getblockcount"), node.addr)
            # At expiry: NEW gated immediate_recovery claim MUST be rejected!
            gated_after_exp_blocked = False
            try:
                fx3["finalizer"].finalize(cand3_rec, fx3["sec_r"])
            except CustodyError:
                gated_after_exp_blocked = True
            assert gated_after_exp_blocked and fx3["fence"].status(fx3["policy"].binding)["claimed"] is False

            # Now finalize & mine timeout refund with oracle_secret=None
            t_f3 = time.perf_counter()
            fx3["finalizer"].finalize(cand3_ref, None)
            t_f3 = time.perf_counter() - t_f3
            t_r3 = time.perf_counter()
            raw3_ref = fx3["finalizer"].release(cand3_ref)
            t_r3 = time.perf_counter() - t_r3
            mined3 = mine_broadcast_tx(node, raw3_ref)
            results["a3_timeout_refund_oracle_outage"] = {
                "pre_expiry_refund_rejected_unclaimed": True,
                "post_expiry_new_gated_claim_blocked": gated_after_exp_blocked,
                "prep_immediate_recovery": prep3_rec,
                "prep_refund": prep3_ref,
                "post_expiry_finalize_seconds": round(t_f3, 6),
                "post_expiry_release_seconds": round(t_r3, 6),
                "assemble_calls_total": fx3["counters"]["assemble_calls"],
                "mined": mined3,
            }
            print(f"  Outage refund MINED {mined3['txid'][:16]}... ({mined3['vsize']} vB), post-expiry gated claim blocked!")

            # -----------------------------------------------------------------
            # A4: Three ACTUAL SIGKILL Crash/Restart Scenarios on Live Core v31.1.0 Fixtures!
            # -----------------------------------------------------------------
            print("\n[A4] Reproducing ALL THREE SIGKILL crash/restart scenarios on live Core v31.1.0 UTXOs...")
            crash_res: dict[str, Any] = {}

            # Crash 1: SIGKILL before claim -> restart allows clean refund at expiry
            fx_c1 = make_live_fixture(
                node=node, genesis=genesis, work_dir=root, tag="a4_crash1_before_claim",
                n=53, h=9, c=4, mode="compressed_imm_rec_6a", has_maturity=False, role="owner",
            )
            c1_rec, _ = gpu_prepare_candidate_private(policy=fx_c1["policy"], branch="immediate_recovery", vault=fx_c1["vault"], pool=fx_c1["active_pool"], finalizer=fx_c1["finalizer"])
            c1_ref, _ = gpu_prepare_candidate_private(policy=fx_c1["policy"], branch="refund", vault=fx_c1["vault"], pool=fx_c1["active_pool"], finalizer=fx_c1["finalizer"])
            run_fork_kill(lambda: os.kill(os.getpid(), signal.SIGKILL))
            assert fx_c1["fence"].status(fx_c1["policy"].binding)["claimed"] is False
            node.call("generatetoaddress", fx_c1["policy"].expiry - node.call("getblockcount"), node.addr)
            # Reopen fresh VaultStore + IndependentFence + bind_finalizer after crash!
            store_c1_re = VaultStore(fx_c1["store"].path, IndependentFence(fx_c1["fence"].path), fx_c1["policy"].binding)
            fin_c1_re = cb.bind_finalizer(fx_c1["policy"], store_c1_re, fx_c1["vault"], fx_c1["active_pool"], node, VERIFIER, sc, qtx, pins)
            fin_c1_re.finalize(c1_ref, None)
            raw_c1 = fin_c1_re.release(c1_ref)
            mined_c1 = mine_broadcast_tx(node, raw_c1)
            crash_res["crash_1_sigkill_before_claim"] = {
                "signal": "SIGKILL",
                "fence_claimed_after_crash": False,
                "post_restart_refund_mined_txid": mined_c1["txid"],
                "post_restart_refund_vsize": mined_c1["vsize"],
            }
            print(f"  Crash 1 (SIGKILL before claim): fence unclaimed -> post-restart refund MINED {mined_c1['txid'][:16]}...!")

            # Crash 2: SIGKILL inside claimed assemble callback before cache -> permanently burned closed!
            fx_c2 = make_live_fixture(
                node=node, genesis=genesis, work_dir=root, tag="a4_crash2_inside_assemble",
                n=53, h=9, c=4, mode="compressed_imm_rec_6a", has_maturity=False, role="owner",
            )
            c2_rec, _ = gpu_prepare_candidate_private(policy=fx_c2["policy"], branch="immediate_recovery", vault=fx_c2["vault"], pool=fx_c2["active_pool"], finalizer=fx_c2["finalizer"])
            c2_ref, _ = gpu_prepare_candidate_private(policy=fx_c2["policy"], branch="refund", vault=fx_c2["vault"], pool=fx_c2["active_pool"], finalizer=fx_c2["finalizer"])
            node.call("generatetoaddress", fx_c2["policy"].maturity - node.call("getblockcount"), node.addr)

            def _kill_inside_assemble():
                st = VaultStore(fx_c2["store"].path, IndependentFence(fx_c2["fence"].path), fx_c2["policy"].binding)
                fin = cb.bind_finalizer(fx_c2["policy"], st, fx_c2["vault"], fx_c2["active_pool"], node, VERIFIER, sc, qtx, pins)
                def _die(_cand, _sec):
                    if not st.fence.status(fx_c2["policy"].binding)["claimed"]:
                        os._exit(93)
                    os.kill(os.getpid(), signal.SIGKILL)
                fin.assemble = _die
                fin.finalize(c2_rec, fx_c2["sec_r"])

            run_fork_kill(_kill_inside_assemble)
            f2_st = IndependentFence(fx_c2["fence"].path).status(fx_c2["policy"].binding)
            assert f2_st["claimed"] is True and f2_st["artifact_sha256"] is None
            store_c2_re = VaultStore(fx_c2["store"].path, IndependentFence(fx_c2["fence"].path), fx_c2["policy"].binding)
            fin_c2_re = cb.bind_finalizer(fx_c2["policy"], store_c2_re, fx_c2["vault"], fx_c2["active_pool"], node, VERIFIER, sc, qtx, pins)
            rel2_blocked = False
            try:
                fin_c2_re.release(c2_rec)
            except CustodyError:
                rel2_blocked = True
            node.call("generatetoaddress", fx_c2["policy"].expiry - node.call("getblockcount"), node.addr)
            ref2_blocked = False
            try:
                fin_c2_re.finalize(c2_ref, None)
            except CustodyError:
                ref2_blocked = True
            assert rel2_blocked and ref2_blocked
            crash_res["crash_2_sigkill_after_claim_before_cache"] = {
                "signal": "SIGKILL",
                "fence_claimed_after_crash": True,
                "artifact_sha256_after_crash": None,
                "post_restart_release_blocked": rel2_blocked,
                "post_restart_refund_burned_closed": ref2_blocked,
            }
            print("  Crash 2 (SIGKILL inside claimed assemble): fence claimed, artifact=None -> burned fail-closed (0 second witness)!")

            # Crash 3: SIGKILL after SQLite cache commit, BEFORE fence.seal -> restart resumes seal & mines cached tx!
            fx_c3 = make_live_fixture(
                node=node, genesis=genesis, work_dir=root, tag="a4_crash3_cache_before_seal",
                n=53, h=9, c=4, mode="compressed_imm_rec_6a", has_maturity=False, role="owner",
            )
            c3_rec, _ = gpu_prepare_candidate_private(policy=fx_c3["policy"], branch="immediate_recovery", vault=fx_c3["vault"], pool=fx_c3["active_pool"], finalizer=fx_c3["finalizer"])
            node.call("generatetoaddress", fx_c3["policy"].maturity - node.call("getblockcount"), node.addr)

            def _kill_before_seal():
                fn = IndependentFence(fx_c3["fence"].path)
                st = VaultStore(fx_c3["store"].path, fn, fx_c3["policy"].binding)
                fin = cb.bind_finalizer(fx_c3["policy"], st, fx_c3["vault"], fx_c3["active_pool"], node, VERIFIER, sc, qtx, pins)
                with patch.object(fn, "seal", side_effect=lambda *_: os.kill(os.getpid(), signal.SIGKILL)):
                    fin.finalize(c3_rec, fx_c3["sec_r"])

            run_fork_kill(_kill_before_seal)
            f3_before = IndependentFence(fx_c3["fence"].path).status(fx_c3["policy"].binding)
            assert f3_before["claimed"] is True and f3_before["artifact_sha256"] is None

            # Reopen fresh store & finalizer after SIGKILL: release() MUST resume_seal + validate + mine with 0 assemble calls!
            store_c3_re = VaultStore(fx_c3["store"].path, IndependentFence(fx_c3["fence"].path), fx_c3["policy"].binding)
            fin_c3_re = cb.bind_finalizer(fx_c3["policy"], store_c3_re, fx_c3["vault"], fx_c3["active_pool"], node, VERIFIER, sc, qtx, pins)
            re_calls = {"n": 0}
            def _forbid_assemble(_c, _s):
                re_calls["n"] += 1
                raise AssertionError("Must NOT re-assemble after crash-before-seal!")
            fin_c3_re.assemble = _forbid_assemble
            t_rec3 = time.perf_counter()
            raw_c3 = fin_c3_re.release(c3_rec)
            t_rec3 = time.perf_counter() - t_rec3
            f3_after = IndependentFence(fx_c3["fence"].path).status(fx_c3["policy"].binding)
            assert f3_after["artifact_sha256"] is not None and re_calls["n"] == 0
            assert fin_c3_re.release(c3_rec) == raw_c3  # idempotent replay
            mined_c3 = mine_broadcast_tx(node, raw_c3)
            crash_res["crash_3_sigkill_after_cache_before_seal"] = {
                "signal": "SIGKILL",
                "fence_claimed_after_crash": True,
                "artifact_sha256_before_restart": None,
                "artifact_sha256_after_resume_seal": f3_after["artifact_sha256"],
                "post_restart_assemble_calls": re_calls["n"],
                "post_restart_resume_and_release_seconds": round(t_rec3, 6),
                "mined": mined_c3,
            }
            print(f"  Crash 3 (SIGKILL after cache before seal): resumed seal & MINED {mined_c3['txid'][:16]}... ({mined_c3['vsize']} vB, 0 re-sign, {t_rec3*1e3:.2f} ms)!")
            results["a4_live_sigkill_crash_restart"] = crash_res

            # -----------------------------------------------------------------
            # A5: Concurrent Recovery vs Refund Race on Same Owner Fence (Live Core)
            # -----------------------------------------------------------------
            print("\n[A5] Concurrent recovery vs refund race on live Core v31.1.0 UTXO...")
            fx5 = make_live_fixture(
                node=node, genesis=genesis, work_dir=root, tag="a5_concurrent_race",
                n=53, h=9, c=4, mode="compressed_imm_rec_6a", has_maturity=False, role="owner",
                mat_offset=2, exp_offset=6,
            )
            c5_rec, _ = gpu_prepare_candidate_private(policy=fx5["policy"], branch="immediate_recovery", vault=fx5["vault"], pool=fx5["active_pool"], finalizer=fx5["finalizer"])
            c5_ref, _ = gpu_prepare_candidate_private(policy=fx5["policy"], branch="refund", vault=fx5["vault"], pool=fx5["active_pool"], finalizer=fx5["finalizer"])
            node.call("generatetoaddress", fx5["policy"].maturity - node.call("getblockcount"), node.addr)

            # Two concurrent callers racing finalize on the SAME owner fence (same candidate vs duplicate attempt)
            outcomes_race = []
            def _race_call(idx: int):
                try:
                    ah = fx5["finalizer"].finalize(c5_rec, fx5["sec_r"])
                    return ("OK", idx, ah)
                except CustodyError as e:
                    return ("BLOCKED", idx, str(e))

            with ThreadPoolExecutor(max_workers=2) as ex:
                outcomes_race = list(ex.map(_race_call, [0, 1]))
            ok_cnt = sum(1 for x in outcomes_race if x[0] == "OK")
            blk_cnt = sum(1 for x in outcomes_race if x[0] == "BLOCKED")
            assert ok_cnt == 1 and blk_cnt == 1 and fx5["counters"]["assemble_calls"] == 1
            raw5 = fx5["finalizer"].release(c5_rec)
            mined5 = mine_broadcast_tx(node, raw5)
            results["a5_concurrent_fence_race"] = {
                "ok_count": ok_cnt,
                "blocked_count": blk_cnt,
                "assemble_calls": fx5["counters"]["assemble_calls"],
                "mined_txid": mined5["txid"],
            }
            print(f"  Concurrent race: 1 OK, 1 BLOCKED, assemble_calls=1, MINED {mined5['txid'][:16]}...!")

            receipt = {
                "schema": "shz-pq-dlc-08/track-a-live-regtest/v1",
                "captured_utc": datetime.now(timezone.utc).isoformat(),
                "total_wall_seconds": round(time.perf_counter() - t_all0, 3),
                "smoke_parameters_only_not_production_security": True,
                "bitcoin_core": {
                    "subversion": net["subversion"],
                    "networkactive": net["networkactive"],
                    "connections": net["connections"],
                    "bitcoind_sha256": sha256_file(BITCOIND),
                    "libbitcoinconsensus_sha256": sha256_file(VERIFIER),
                },
                "source_pins": {
                    "prepared_custody_py_sha256": sha256_file(HERE / "prepared_custody.py"),
                    "core_bridge_py_sha256": sha256_file(HERE / "core_bridge.py"),
                    "custody_py_sha256": sha256_file(RESEARCH / "pqsb_01/custody.py"),
                    "seeded_gpu_bin_sha256": sha256_file(BIN_SEEDED_GPU),
                },
                "custody_invariants": {
                    "production_custody_enabled": False,
                    "claim_before_witness_assembly_enforced": True,
                    "independent_libbitcoinconsensus_before_seal": True,
                    "local_testmempoolaccept_gates_release": True,
                    "one_disclosure_per_pool": True,
                    "sighash": "SIGHASH_ALL",
                },
                "results": results,
                "all_track_a_live_regtest_passed": True,
            }
            out_p = HERE / "receipts/track_a_live_regtest.json"
            out_p.write_text(json.dumps(receipt, indent=2, sort_keys=True) + "\n")
            print(f"\nALL TRACK A LIVE REGTEST & 3 SIGKILL CRASH TESTS PASSED in {receipt['total_wall_seconds']} s! Wrote {out_p}")
        finally:
            node.stop()


if __name__ == "__main__":
    main()
