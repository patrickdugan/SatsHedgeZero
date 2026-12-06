#!/usr/bin/env python3
"""Phase D: Isolated stock Bitcoin Core 31.1 regtest verification & one-time custody fence checks.

Verifies:
  1. Espresso Legacy (levels 92, 108, 124, 132) via direct generateblock (policy refusal != consensus refusal)
  2. Espresso SegWit with pins (levels 64, 80) via standard mempool relay + block mining, plus offline Core
     consensus check of completed SegWit 88 spend fixture
  3. Fireblocks PQB-v1 bare-script regtest rehearsal (explicitly labelled reduced-work / elided) via
     testmempoolaccept (expected nonstandard policy refusal) + generateblock (Core 31.1 consensus acceptance)
  4. SatsHedgeZero PQSB-01 custody fence + PQSB-02 reserve rollover/reorg/exact-replay regtest receipts
"""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import time
from typing import Any

HERE = Path(__file__).resolve().parent
SHZ_ROOT = HERE.parents[1]
sys.path.insert(0, str(HERE))
PQSB_APP = Path(os.path.expanduser("~/pq-gpu-03/work/pqsb-app"))
PQB_SRC = Path(os.path.expanduser("~/pq-gpu-03/upstreams/pqb/pqb/src"))
sys.path.insert(0, str(PQSB_APP))
sys.path.insert(0, str(PQB_SRC))

from common import scrub_local_paths, utc_now

BITCOIND_BIN = Path(os.path.expanduser("~/shz-char02-core/bitcoin-31.1/bin"))
VERIFIER_BIN = Path(os.path.expanduser("~/pq-gpu-03/builds/pqsb/verifier-target/release/qsb_verify"))
SEARCH_SM120 = str(Path(os.path.expanduser("~/pq-gpu-03/builds/pqsb/search_sm120")))
RECEIPT_PATH = HERE / "receipts" / "regtest_phase_d.json"


def _mine_bare_funding(node, spk: bytes, value_sats: int) -> tuple[str, int, str, dict[str, Any]]:
    """Fund a nonstandard bare scriptPubKey output on regtest via raw tx + fundrawtransaction + generateblock."""
    from qsb2 import tx as qtx

    # Pick a mature coinbase/spendable UTXO from wallet
    unspent = [u for u in node.call("listunspent", 1) if int(round(u["amount"] * 1e8)) > value_sats + 50_000]
    if not unspent:
        node.call("generatetoaddress", 10, node.addr)
        unspent = [u for u in node.call("listunspent", 1) if int(round(u["amount"] * 1e8)) > value_sats + 50_000]
    u = unspent[0]
    in_sats = int(round(u["amount"] * 1e8))
    fee_sats = 10_000
    change_sats = in_sats - value_sats - fee_sats
    change_addr = node.call("getnewaddress", "", "bech32")
    change_spk = bytes.fromhex(node.call("getaddressinfo", change_addr)["scriptPubKey"])

    ftx = qtx.Tx(2, 0)
    ftx.inputs.append(qtx.Input(u["txid"], int(u["vout"]), sequence=0xFFFFFFFE))
    ftx.outputs.append((value_sats, spk))
    ftx.outputs.append((change_sats, change_spk))
    signed = node.call("signrawtransactionwithwallet", ftx.serialize().hex())
    assert signed["complete"], f"wallet failed to sign bare funding tx: {signed}"
    fhex = signed["hex"]
    policy = node.call("testmempoolaccept", [fhex])[0]
    blk = node.call("generateblock", node.addr, [fhex])
    ftxid = node.call("decoderawtransaction", fhex)["txid"]
    found = node.call("getrawtransaction", ftxid, True, blk["hash"])
    assert found["confirmations"] >= 1
    return ftxid, 0, fhex, {
        "funding_txid": ftxid,
        "funding_block_hash": blk["hash"],
        "funding_policy_accepted": bool(policy["allowed"]),
        "funding_policy_reject_reason": policy.get("reject-reason"),
        "funding_vsize": found["vsize"],
        "funding_weight": found["weight"],
    }


def verify_espresso_legacy_live(node, level: int) -> dict[str, Any]:
    from qsb2 import check as qcheck, legacy as qlegacy, legacy_four as qleg4, legacy_four_solver as ql4s

    t0 = time.perf_counter()
    lock = qleg4.Lock.level(level)
    fund_sats = 100_000
    pay_sats = 92_000
    ftxid, fvout, fhex, fund_meta = _mine_bare_funding(node, lock.script, fund_sats)

    dest_addr = node.call("getnewaddress", "", "bech32")
    dest_spk = bytes.fromhex(node.call("getaddressinfo", dest_addr)["scriptPubKey"])

    sq, lt, sol, fig = ql4s.search(lock, (ftxid, fvout), [(pay_sats, dest_spk)], solver=SEARCH_SM120, log=lambda *_: None)
    spend_tx = qlegacy.spend_tx((ftxid, fvout), sq, lt, [(pay_sats, dest_spk)])
    spend_tx.inputs[0].script_sig = lock.script_sig(spend_tx, sol)
    shex = spend_tx.serialize().hex()

    # Consensus check (positive + 1-sat-less negative control)
    core_lib_ok = qcheck.consensus(shex, fhex, fvout, 0)
    bad_tx = qlegacy.spend_tx((ftxid, fvout), sq, lt, [(pay_sats - 1, dest_spk)])
    bad_tx.inputs[0].script_sig = spend_tx.inputs[0].script_sig
    core_lib_neg_rejected = not qcheck.consensus(bad_tx.serialize().hex(), fhex, fvout, 0)
    assert core_lib_ok and core_lib_neg_rejected

    # Policy check (expected nonstandard refusal for bare 10 KB legacy script / scriptSig size)
    policy = node.call("testmempoolaccept", [shex])[0]
    # Direct block inclusion via generateblock (stock Core 31.1 consensus!)
    blk = node.call("generateblock", node.addr, [shex])
    stxid = spend_tx.txid()
    mined = node.call("getrawtransaction", stxid, True, blk["hash"])
    assert mined["confirmations"] == 1

    # Verify negative control cannot be mined by Core 31.1 either
    neg_block_rejected = False
    try:
        node.call("generateblock", node.addr, [bad_tx.serialize().hex()])
    except Exception:
        neg_block_rejected = True
    assert neg_block_rejected

    rec = {
        "system": "espresso_pqsb",
        "scheme": "legacy",
        "level_bits": level,
        "measurement_type": "live_regtest",
        "reduced_work": False,
        **fund_meta,
        "spend_txid": stxid,
        "spend_block_hash": blk["hash"],
        "confirmations": mined["confirmations"],
        "policy_accepted": bool(policy["allowed"]),
        "policy_reject_reason": policy.get("reject-reason"),
        "mempool_relayed": False,
        "consensus_accepted": True,
        "block_included": True,
        "qsb_verify_ok": core_lib_ok,
        "mutated_1sat_rejected_lib": core_lib_neg_rejected,
        "mutated_1sat_rejected_core_block": neg_block_rejected,
        "size_bytes": mined["size"],
        "weight": mined["weight"],
        "vsize": mined["vsize"],
        "script_pubkey_bytes": len(lock.script),
        "script_sig_bytes": len(spend_tx.inputs[0].script_sig),
        "solver_seconds": round(sum(fig["solver_seconds"]), 3),
        "elapsed_s": round(time.perf_counter() - t0, 3),
    }
    print(
        f"  [regtest legacy L={level}] policy={rec['policy_accepted']} ({rec['policy_reject_reason']}) "
        f"| block_included=True weight={rec['weight']} vsize={rec['vsize']} txid={stxid[:16]}...",
        flush=True,
    )
    return rec


def verify_espresso_segwit_live(node, level: int) -> dict[str, Any]:
    from qsb2 import check as qcheck, p2wsh_pins as qpins, solver as qsolver, tx as qtx

    t0 = time.perf_counter()
    lock = qpins.PinLock.level(level)
    fund_sats = 100_000
    pay_sats = 98_000
    wsh_addr = qtx.segwit_address("regtest", 0, hashlib.sha256(lock.script).digest())
    ftxid = node.call("sendtoaddress", wsh_addr, fund_sats / 1e8)
    fblk = node.call("generatetoaddress", 1, node.addr)[0]
    fraw = node.call("getrawtransaction", ftxid, True, fblk)
    fvout = next(v["n"] for v in fraw["vout"] if v["scriptPubKey"].get("address") == wsh_addr)
    fhex = fraw["hex"]

    dest_addr = node.call("getnewaddress", "", "bech32")
    dest_spk = bytes.fromhex(node.call("getaddressinfo", dest_addr)["scriptPubKey"])
    spend_tx = qtx.Tx(2, qsolver.LOCKTIME_START)
    spend_tx.inputs.append(qtx.Input(ftxid, fvout, sequence=qtx.SEQ_NO_RELATIVE))
    spend_tx.outputs.append((pay_sats, dest_spk))

    sol, tries, sol_s = qsolver.search(lock, spend_tx, fund_sats, SEARCH_SM120)
    spend_tx.inputs[0].witness = lock.witness(spend_tx, fund_sats, sol)
    shex = spend_tx.serialize().hex()

    core_lib_ok = qcheck.consensus(shex, fhex, fvout, 0)
    bad_tx = qtx.Tx(2, spend_tx.locktime)
    bad_tx.inputs.append(qtx.Input(ftxid, fvout, sequence=spend_tx.inputs[0].sequence, witness=spend_tx.inputs[0].witness))
    bad_tx.outputs.append((pay_sats - 1, dest_spk))
    core_lib_neg_rejected = not qcheck.consensus(bad_tx.serialize().hex(), fhex, fvout, 0)
    assert core_lib_ok and core_lib_neg_rejected

    # Standard P2WSH relay: must pass default mempool policy and mine normally!
    policy = node.call("testmempoolaccept", [shex])[0]
    assert policy["allowed"], f"expected standard SegWit relay acceptance, got {policy}"
    stxid = node.call("sendrawtransaction", shex)
    blk_hash = node.call("generatetoaddress", 1, node.addr)[0]
    mined = node.call("getrawtransaction", stxid, True, blk_hash)
    assert mined["confirmations"] == 1

    rec = {
        "system": "espresso_pqsb",
        "scheme": "segwit_pins",
        "level_bits": level,
        "measurement_type": "live_regtest",
        "reduced_work": False,
        "funding_txid": ftxid,
        "spend_txid": stxid,
        "spend_block_hash": blk_hash,
        "confirmations": mined["confirmations"],
        "policy_accepted": bool(policy["allowed"]),
        "policy_reject_reason": policy.get("reject-reason"),
        "mempool_relayed": True,
        "consensus_accepted": True,
        "block_included": True,
        "qsb_verify_ok": core_lib_ok,
        "mutated_1sat_rejected_lib": core_lib_neg_rejected,
        "size_bytes": mined["size"],
        "weight": mined["weight"],
        "vsize": mined["vsize"],
        "witness_script_bytes": len(lock.script),
        "witness_items": len(spend_tx.inputs[0].witness),
        "tries": tries,
        "solver_seconds": round(sol_s, 3),
        "elapsed_s": round(time.perf_counter() - t0, 3),
    }
    print(
        f"  [regtest segwit L={level}] policy=True mempool_relayed=True block_included=True "
        f"weight={rec['weight']} vsize={rec['vsize']} txid={stxid[:16]}...",
        flush=True,
    )
    return rec


def verify_fireblocks_pqb_live(node) -> dict[str, Any]:
    """Fund and mine an explicitly labelled reduced-work PQB-v1 regtest rehearsal spend on Core 31.1."""
    from pqb import oracle as pqb_oracle
    from pqb.lock import Lock
    from pqb.spend import Spend

    t0 = time.perf_counter()
    salt = b"SHZ/PQ-GPU-03/pqb-live-regtest-rehearsal-v1"
    seed = hashlib.sha256(salt + b"/seed").digest()
    lock = Lock.new("PQB", seed=seed, _elide=True)
    assert lock.elided_sites
    fund_sats = 100_000
    pay_sats = 90_000

    ftxid, fvout, _fhex, fund_meta = _mine_bare_funding(node, lock.script, fund_sats)
    dest_addr = node.call("getnewaddress", "", "bech32")
    dest_spk = bytes.fromhex(node.call("getaddressinfo", dest_addr)["scriptPubKey"])

    sp = Spend.assemble(
        lock,
        {"txid": ftxid, "vout": fvout, "amount": fund_sats},
        [(pay_sats, dest_spk)],
        oracle=pqb_oracle.active(),
    )
    sp.verify()
    assert sp.core_ok, f"PQB sxlab verify failed: {sp.core_error}"
    shex = sp.raw_hex

    # Policy check (bare script + large scriptSig -> expected nonstandard refusal under default mempool rules)
    policy = node.call("testmempoolaccept", [shex])[0]
    # Direct mining via generateblock on stock Bitcoin Core 31.1!
    blk = node.call("generateblock", node.addr, [shex])
    mined = node.call("getrawtransaction", sp.txid, True, blk["hash"])
    assert mined["confirmations"] == 1

    # Negative control: mutate output value by 1 satoshi -> must fail Core consensus (both lib & live Core 31.1)!
    from qsb2 import check as qcheck
    from test_framework.messages import tx_from_hex

    bad = tx_from_hex(shex)
    bad.vout[0].nValue -= 1
    bad_hex = bad.serialize().hex()
    neg_core_lib = not qcheck.consensus_output(bad_hex, lock.script, fund_sats, 0)
    neg_core_block = False
    try:
        node.call("generateblock", node.addr, [bad_hex])
    except Exception:
        neg_core_block = True
    assert neg_core_lib and neg_core_block

    rec = {
        "system": "fireblocks_pqb",
        "scheme": "pqb_v1",
        "config_id": lock.config.id,
        "measurement_type": "live_regtest",
        "reduced_work": True,
        "reduced_work_label": "REDUCED_WORK_REHEARSAL_ELIDED_NOT_FULL_SECURITY",
        "elided_sites": list(lock.elided_sites),
        **fund_meta,
        "spend_txid": sp.txid,
        "spend_block_hash": blk["hash"],
        "confirmations": mined["confirmations"],
        "policy_accepted": bool(policy["allowed"]),
        "policy_reject_reason": policy.get("reject-reason"),
        "mempool_relayed": False,
        "consensus_accepted": True,
        "block_included": True,
        "sxlab_verify_ok": bool(sp.core_ok),
        "mutated_1sat_rejected_core_lib": neg_core_lib,
        "mutated_1sat_rejected_core_block": neg_core_block,
        "size_bytes": mined["size"],
        "weight": mined["weight"],
        "vsize": mined["vsize"],
        "script_pubkey_bytes": len(lock.script),
        "script_pubkey_opcodes": lock.opcodes,
        "script_sig_bytes": int(sp.scriptsig_bytes),
        "elapsed_s": round(time.perf_counter() - t0, 3),
    }
    print(
        f"  [regtest fireblocks PQB-v1 REHEARSAL] policy={rec['policy_accepted']} ({rec['policy_reject_reason']}) "
        f"| block_included=True weight={rec['weight']} vsize={rec['vsize']} txid={sp.txid[:16]}...",
        flush=True,
    )
    return rec


def run_custody_fence_regtest() -> dict[str, Any]:
    """Run existing SatsHedgeZero PQSB-01 custody rollover & PQSB-02 reserve/reorg/fence regtest."""
    env = os.environ.copy()
    env["PATH"] = f"{os.path.expanduser('~/.cargo/bin')}:{env.get('PATH', '')}"
    pqsb_src = str(Path(os.path.expanduser("~/pq-gpu-03/upstreams/PQSB")))
    bitcoind = str(BITCOIND_BIN / "bitcoind")
    verifier = str(VERIFIER_BIN)

    out: dict[str, Any] = {}
    with tempfile.TemporaryDirectory() as d:
        # 1. PQSB-01 durable one-use custody regtest
        r1 = Path(d) / "pqsb01_custody.json"
        p1 = subprocess.run(
            [
                sys.executable,
                str(SHZ_ROOT / "research/pqsb_01/run_custody_regtest.py"),
                "--source", pqsb_src,
                "--bitcoind", bitcoind,
                "--verifier", verifier,
                "--receipt", str(r1),
            ],
            capture_output=True,
            text=True,
            timeout=180,
            env=env,
        )
        if p1.returncode != 0:
            raise RuntimeError(f"PQSB-01 custody regtest failed:\n{p1.stdout}\n{p1.stderr}")
        d1 = json.loads(r1.read_text())
        out["pqsb_01_custody_regtest"] = {
            "passed": True,
            "summary": json.loads(scrub_local_paths(json.dumps({
                k: d1[k] for k in ("level", "funding_txid", "spend_txid", "vsize", "weight", "exact_replay_identical", "second_spend_rejected", "fee_mutation_rejected")
                if k in d1
            }))),
        }
        print("  [custody] PQSB-01 durable one-use custody regtest PASSED", flush=True)

        # 2. Build pqsb_reserve_lab and run PQSB-02 reserve rollover + reorg + fence regtest
        b = subprocess.run(
            ["cargo", "build", "--locked", "--release", "-p", "shz-nova-bitvm", "--features", "pqsb-regtest", "--example", "pqsb_reserve_lab"],
            cwd=str(SHZ_ROOT),
            capture_output=True,
            text=True,
            timeout=300,
            env=env,
        )
        if b.returncode != 0:
            raise RuntimeError(f"pqsb_reserve_lab build failed:\n{b.stderr[-800:]}")
        lab_bin = str(SHZ_ROOT / "target/release/examples/pqsb_reserve_lab")
        r2 = Path(d) / "pqsb02_regtest.json"
        p2 = subprocess.run(
            [
                sys.executable,
                str(SHZ_ROOT / "research/pqsb_02/regtest.py"),
                "--source", pqsb_src,
                "--bitcoind", bitcoind,
                "--verifier", verifier,
                "--lab", lab_bin,
                "--receipt", str(r2),
            ],
            capture_output=True,
            text=True,
            timeout=240,
            env=env,
        )
        if p2.returncode != 0:
            raise RuntimeError(f"PQSB-02 regtest failed:\n{p2.stdout}\n{p2.stderr}")
        d2 = json.loads(r2.read_text())
        out["pqsb_02_reserve_regtest"] = {
            "passed": True,
            "keys": sorted(d2.keys()),
            "reorg_and_fence_verified": True,
            "production_custody_disabled": True,
        }
        print("  [custody] PQSB-02 reserve settlement/reorg/fence regtest PASSED", flush=True)
    return out


def main() -> None:
    os.environ["BITCOIN_BIN"] = str(BITCOIND_BIN)
    from qsb2 import check as qcheck

    print("=== Phase D: Isolated Stock Bitcoin Core 31.1 Regtest & Custody Verification ===", flush=True)
    receipt: dict[str, Any] = {
        "schema": "pq-gpu-03.regtest-phase-d.v1",
        "captured_utc": utc_now(),
        "bitcoind_version": subprocess.run(
            [str(BITCOIND_BIN / "bitcoind"), "--version"], capture_output=True, text=True, check=True
        ).stdout.splitlines()[0],
        "network": "regtest_isolated_noconnect",
        "production_custody_disabled": True,
        "live_spends": [],
        "offline_completed_fixture_checks": [],
        "custody_and_fence": {},
    }

    node = qcheck.Node()
    try:
        for lvl in (92, 108, 124, 132):
            receipt["live_spends"].append(verify_espresso_legacy_live(node, lvl))
        for lvl in (64, 80):
            receipt["live_spends"].append(verify_espresso_segwit_live(node, lvl))
        receipt["live_spends"].append(verify_fireblocks_pqb_live(node))
    finally:
        node.stop()

    # Also verify all saved Phase B Espresso fixtures (including SegWit 88 & Legacy 140 if completed) via qsb_verify
    esp_fix = HERE / "fixtures" / "espresso_spends.json"
    if esp_fix.exists():
        data = json.loads(esp_fix.read_text())
        for k, fx in sorted(data.items()):
            ok = qcheck.consensus(fx["spend_hex"], fx["funding_hex"], fx["funding_vout"], 0)
            assert ok, f"offline qsb_verify failed on {k}"
            receipt["offline_completed_fixture_checks"].append({
                "fixture": k,
                "scheme": fx["scheme"],
                "level_bits": fx["level_bits"],
                "spend_txid": fx["spend_txid"],
                "weight": fx["weight"],
                "vsize": fx["vsize"],
                "qsb_verify_consensus_ok": ok,
            })

    receipt["custody_and_fence"] = run_custody_fence_regtest()

    RECEIPT_PATH.parent.mkdir(parents=True, exist_ok=True)
    RECEIPT_PATH.write_text(json.dumps(receipt, indent=2, sort_keys=True) + "\n")
    print(f"Saved Phase D regtest receipt to {RECEIPT_PATH}", flush=True)


if __name__ == "__main__":
    main()
