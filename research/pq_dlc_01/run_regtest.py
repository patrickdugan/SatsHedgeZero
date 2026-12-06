#!/usr/bin/env python3
"""Private Bitcoin Core regtest harness for PQ-DLC-01 (trusted custody service, not a trustless DLC).

Reuses PQSB-01 durable custody/adapter infrastructure, PQSB-02 reserve registry, pinned Espresso PQSB
source (944bc932151ea61bfd4774b6855a36a2b96b62bb), stock Bitcoin Core 31.1, and OpenSSL >= 3.5
SLH-DSA-SHA2-128s test keys. Never uses live keys, real wallets, or connected networks. Never
generates multiple disclosed witnesses from any commitment pool.
"""
from __future__ import annotations

import argparse
from dataclasses import replace
from datetime import datetime, timezone
from decimal import Decimal
import hashlib
import itertools
import json
import os
from pathlib import Path
import platform
import re
import shutil
import subprocess
import sys
import tempfile
import time

HERE = Path(__file__).resolve().parent
RESEARCH = HERE.parent
for folder in (HERE, RESEARCH / "pqsb_01", RESEARCH / "pqsb_02"):
    if str(folder) not in sys.path:
        sys.path.insert(0, str(folder))

from custody import CustodyError, IndependentFence, VaultBinding, VaultStore, digest, required_child_fee
from nonce_reference import digest_parity, search
from pinned_source import PIN, sha256, snapshot
import policy
from policy import Observation, OUTCOMES, Terms, authorize, instruction, verify_slh
from reserve_manager import PARAMETERS, Registry
from run_custody_regtest import key_identity, validate_adapter, validate_frozen_template
from run_reference import free_port, mutate_spend

COIN = Decimal(100_000_000)
FUNDING_SATS = 100_000
FEE_SATS = 2_500
PAYOUTS = ((90_000, 7_500), (7_500, 90_000), (48_750, 48_750))
LEVEL = 64


def sats(value) -> int:
    exact = Decimal(str(value)) * COIN
    if exact != exact.to_integral_value():
        raise ValueError(f"nonintegral Core BTC amount: {value!r}")
    return int(exact)


def expect_error(operation, exc_type, fragment: str) -> str:
    try:
        operation()
    except exc_type as exc:
        msg = str(exc)
        if fragment not in msg:
            raise AssertionError(f"expected {exc_type.__name__} containing {fragment!r}, got {msg!r}") from exc
        return msg
    raise AssertionError(f"expected {exc_type.__name__} containing {fragment!r}, but call succeeded")


def configure_openssl(openssl_path: Path | None, bin_dir: Path) -> dict:
    """Ensure `openssl` on PATH is >= 3.5 with SLH-DSA-SHA2-128s support."""
    if openssl_path is not None:
        target = openssl_path.resolve(strict=True)
        link = bin_dir / "openssl"
        link.symlink_to(target)
        os.environ["PATH"] = f"{bin_dir}{os.pathsep}{os.environ.get('PATH', '')}"
        resolved = target
    else:
        found = shutil.which("openssl")
        if not found:
            raise RuntimeError("openssl not found on PATH; pass --openssl")
        resolved = Path(found).resolve(strict=True)
    version_out = subprocess.check_output(["openssl", "version"], text=True).strip()
    match = re.search(r"OpenSSL\s+(\d+)\.(\d+)\.(\d+)", version_out)
    if not match:
        raise RuntimeError(f"unrecognized OpenSSL version string: {version_out!r}")
    major, minor, patch = map(int, match.groups())
    if (major, minor) < (3, 5):
        raise RuntimeError(f"OpenSSL >= 3.5 required for SLH-DSA-SHA2-128s; found {version_out}")
    algos = subprocess.check_output(["openssl", "list", "-signature-algorithms"], text=True)
    if "SLH-DSA-SHA2-128s" not in algos:
        raise RuntimeError("OpenSSL does not advertise SLH-DSA-SHA2-128s")
    return {
        "version": version_out,
        "parsed_version": [major, minor, patch],
        "binary_sha256": sha256(resolved),
        "signature_algorithm": "SLH-DSA-SHA2-128s",
    }


def generate_oracle_keys(key_dir: Path, count: int = 4) -> tuple[list[Path], tuple[bytes, ...], float]:
    """Generate ephemeral SLH-DSA-SHA2-128s test keys inside an unpersisted temp directory."""
    started = time.perf_counter()
    priv_paths: list[Path] = []
    pub_keys: list[bytes] = []
    for i in range(count):
        priv = key_dir / f"oracle_{i}.pem"
        subprocess.run(
            ["openssl", "genpkey", "-algorithm", "SLH-DSA-SHA2-128s", "-out", str(priv)],
            check=True,
            capture_output=True,
            timeout=30,
        )
        pub = subprocess.check_output(
            ["openssl", "pkey", "-in", str(priv), "-pubout", "-outform", "DER"],
            timeout=10,
        )
        assert len(pub) == 50 and pub.startswith(policy.SPKI_PREFIX)
        priv_paths.append(priv)
        pub_keys.append(pub)
    return priv_paths, tuple(pub_keys), time.perf_counter() - started


def sign_contract_outcomes(key_dir: Path, priv_paths: list[Path], terms: Terms) -> tuple[dict, dict]:
    """Sign both A and B messages with all 4 ephemeral oracle keys (test fixture only)."""
    sigs: dict[tuple[str, int], bytes] = {}
    sign_started = time.perf_counter()
    for outcome in ("A", "B"):
        msg_path = key_dir / f"msg_{terms.contract_id[:12]}_{outcome}.bin"
        msg_path.write_bytes(terms.message(outcome))
        for idx, priv in enumerate(priv_paths):
            sig = subprocess.check_output(
                ["openssl", "pkeyutl", "-sign", "-rawin", "-inkey", str(priv), "-in", str(msg_path)],
                timeout=30,
            )
            assert len(sig) == 7856, f"unexpected SLH-DSA-SHA2-128s signature length: {len(sig)}"
            sigs[(outcome, idx)] = sig
    sign_seconds = time.perf_counter() - sign_started

    verify_started = time.perf_counter()
    for (outcome, idx), sig in sigs.items():
        if not verify_slh(terms.oracle_keys[idx], terms.message(outcome), sig):
            raise RuntimeError(f"fresh oracle signature failed verification for {(outcome, idx)}")
    verify_seconds = time.perf_counter() - verify_started
    return sigs, {
        "signatures_generated": len(sigs),
        "signature_bytes": 7856,
        "quorum_certificate_bytes": 3 * 7856,
        "sign_all_8_seconds": sign_seconds,
        "verify_all_8_seconds": verify_seconds,
    }


def make_core_observer(node, txid: str, vout: int):
    """Trusted local Core adapter reading confirmed UTXO state directly from bitcoind."""
    def observe() -> Observation:
        info = node.call("getblockchaininfo")
        genesis = node.call("getblockhash", 0)
        utxo = node.call("gettxout", txid, vout, False)
        if utxo is None:
            raise ValueError("funding UTXO is absent or spent in Core")
        return Observation(
            height=info["blocks"],
            genesis=genesis,
            txid=txid,
            vout=vout,
            amount=sats(utxo["value"]),
            script=bytes.fromhex(utxo["scriptPubKey"]["hex"]),
            confirmations=utxo["confirmations"],
            network=info["chain"],
        )
    return observe


def verify_all_templates_frozen(terms: Terms) -> dict:
    """Cross-check all three unsigned templates with pinned qsb2.tx.parse_tx and validate_frozen_template."""
    from qsb2.tx import parse_tx

    checked = {}
    for outcome in OUTCOMES:
        plan = terms.plan(outcome)
        parsed = parse_tx(plan)
        assert parsed.serialize(False) == plan
        assert parsed.version == 2
        assert len(parsed.inputs) == 1 and parsed.inputs[0].sequence == 0xFFFFFFFE
        assert (parsed.inputs[0].txid, parsed.inputs[0].vout) == (terms.txid, terms.vout)
        expected_a, expected_b = terms.payouts[OUTCOMES.index(outcome)]
        assert parsed.outputs == [(expected_a, terms.script_a), (expected_b, terms.script_b)]
        expected_locktime = terms.expiry if outcome == "refund" else terms.maturity
        assert parsed.locktime == expected_locktime
        # Check validate_frozen_template accepts canonical plan + one zero-value 32B OP_RETURN nonce.
        with_nonce = parse_tx(plan)
        with_nonce.outputs.append((0, b"\x6a\x20" + bytes(32)))
        validated = validate_frozen_template(plan, with_nonce.serialize())
        assert len(validated.outputs) == 3
        checked[outcome] = {
            "template_bytes": len(plan),
            "template_sha256": digest(plan),
            "unsigned_txid": parsed.txid(),
            "locktime": parsed.locktime,
            "payout_a_sats": expected_a,
            "payout_b_sats": expected_b,
            "fee_sats": terms.fee,
        }
    return checked


def verify_tx_payouts_and_fee(node, txid: str, block_hash: str, terms: Terms, outcome: str, raw_hex: str) -> dict:
    """Independently verify both P2WSH payouts, OP_RETURN nonce, spent input, and fee conservation in Core."""
    expected_a, expected_b = terms.payouts[OUTCOMES.index(outcome)]
    chain_tx = node.call("getrawtransaction", txid, True, block_hash)
    assert chain_tx["confirmations"] >= 1
    assert chain_tx["hex"] == raw_hex
    assert len(chain_tx["vout"]) == 3

    out_a = node.call("gettxout", txid, 0, False)
    out_b = node.call("gettxout", txid, 1, False)
    out_nonce = node.call("gettxout", txid, 2, False)
    spent_funding = node.call("gettxout", terms.txid, terms.vout, False)

    assert out_a is not None and out_b is not None
    assert out_nonce is None, "OP_RETURN nonce output must be unspendable"
    assert spent_funding is None, "funding outpoint must be spent"

    got_a = sats(out_a["value"])
    got_b = sats(out_b["value"])
    assert got_a == expected_a, f"payout A mismatch: {got_a} != {expected_a}"
    assert got_b == expected_b, f"payout B mismatch: {got_b} != {expected_b}"
    assert out_a["scriptPubKey"]["hex"] == terms.script_a.hex()
    assert out_b["scriptPubKey"]["hex"] == terms.script_b.hex()

    nonce_vout = chain_tx["vout"][2]
    nonce_hex = nonce_vout["scriptPubKey"]["hex"]
    assert sats(nonce_vout["value"]) == 0
    assert len(nonce_hex) == 68 and nonce_hex.startswith("6a20")

    fee_sats = terms.amount - got_a - got_b - sats(nonce_vout["value"])
    assert fee_sats == terms.fee, f"fee conservation failed: {fee_sats} != {terms.fee}"
    return {
        "txid": txid,
        "wtxid": chain_tx["hash"],
        "confirmations": chain_tx["confirmations"],
        "weight": chain_tx["weight"],
        "vsize": chain_tx["vsize"],
        "locktime": chain_tx["locktime"],
        "payout_a_sats": got_a,
        "payout_b_sats": got_b,
        "payout_a_script_matches": True,
        "payout_b_script_matches": True,
        "op_return_nonce_bytes": (len(nonce_hex) - 4) // 2,
        "op_return_value_sats": 0,
        "funding_utxo_spent": True,
        "fee_sats": fee_sats,
        "fee_conserved": True,
    }


def run_spend_scenario(
    *,
    name: str,
    outcome: str,
    quorum_ids: tuple[int, ...] | None,
    node,
    registry: Registry,
    fence: IndependentFence,
    pool_ctx: dict,
    max_trials: int,
    timeout_seconds: float,
    root: Path,
    test_nlocktime_pre_final: bool = False,
) -> dict:
    """Execute one full PQ-DLC-01 spend lifecycle (authorize -> sign -> validate -> mine -> reorg -> replay)."""
    from qsb2 import check, model
    from qsb2.tx import parse_tx

    lock = pool_ctx["funding_lock"]
    terms: Terms = pool_ctx["terms"]
    binding: VaultBinding = pool_ctx["binding"]
    vault: VaultStore = pool_ctx["vault"]
    funding_spk: bytes = pool_ctx["funding_spk"]
    sigs: dict = pool_ctx["sigs"]
    observe = make_core_observer(node, terms.txid, terms.vout)

    expected_plan = terms.plan(outcome)
    approvals = () if outcome == "refund" else tuple((i, sigs[(outcome, i)]) for i in quorum_ids)

    stale_path = root / f"stale_{name}.sqlite"
    shutil.copyfile(vault.path, stale_path)

    signer_calls = 0
    search_metrics: dict = {}
    adapter_result: dict = {}

    def sign_once(template: bytes) -> bytes:
        nonlocal signer_calls
        signer_calls += 1
        if not fence.status(binding)["claimed"]:
            raise AssertionError("signer invoked before durable independent fence claim")
        tx = parse_tx(template)
        selected, metrics = search(lock, tx, terms.amount, max_trials=max_trials, timeout_seconds=timeout_seconds)
        search_metrics.update(metrics)
        if selected is None:
            raise CustodyError("CPU puzzle search exhausted; claim remains burned")
        asm_started = time.perf_counter()
        tx.inputs[0].witness = lock.witness(tx, terms.amount, selected)
        search_metrics["assemble_seconds"] = time.perf_counter() - asm_started
        return tx.serialize()

    def validate(template: bytes, raw: bytes) -> bool:
        val_started = time.perf_counter()
        checked = validate_adapter(lock, expected_plan, template, raw, binding, terms.amount, funding_spk)
        tx = parse_tx(raw)
        exp_a, exp_b = terms.payouts[OUTCOMES.index(outcome)]
        assert tx.outputs[0] == (exp_a, terms.script_a)
        assert tx.outputs[1] == (exp_b, terms.script_b)
        assert checked["fee_sats"] == terms.fee
        assert tx.locktime == (terms.expiry if outcome == "refund" else terms.maturity)
        adapter_result.update(checked)
        search_metrics["adapter_seconds"] = time.perf_counter() - val_started
        return True

    auth_started = time.perf_counter()
    artifact_hash = authorize(registry, terms, outcome, approvals, observe, sign_once, validate)
    auth_seconds = time.perf_counter() - auth_started

    assert signer_calls == 1
    assert artifact_hash == adapter_result["artifact_sha256"]
    assert fence.status(binding)["claimed"] is True
    assert fence.status(binding)["artifact_sha256"] == artifact_hash

    # Verify rollback detection on pre-claim vault snapshot.
    rolled = VaultStore(stale_path, fence, binding)
    expect_error(rolled.status, CustodyError, "rollback")
    expect_error(lambda: rolled.generate_once(expected_plan, sign_once, validate), CustodyError, "reserved")

    # Release cached bytes and verify first audience and idempotency.
    raw = vault.release("broadcaster")
    assert digest(raw) == artifact_hash
    assert fence.status(binding)["first_audience"] == "broadcaster"
    assert vault.release("counterparty") == raw
    assert fence.status(binding)["first_audience"] == "broadcaster"

    # Competing outcome and repeat signing are blocked before signer executes.
    rival_outcome = "B" if outcome == "A" else "A"
    rival_votes = tuple((i, sigs[(rival_outcome, i)]) for i in (0, 1, 2))
    if outcome != "refund":
        expect_error(
            lambda: authorize(registry, terms, rival_outcome, rival_votes, observe, sign_once, validate),
            CustodyError,
            "another settlement",
        )
    expect_error(
        lambda: authorize(registry, terms, outcome, approvals, observe, sign_once, validate),
        CustodyError,
        "already reserved",
    )
    assert signer_calls == 1

    # Mutation controls with repaired ECDSA cosignature so PQSB gates are tested directly.
    tx_obj = parse_tx(raw)
    mutation_results = []
    for mname, bad_tx, bad_amount in mutate_spend(lock, tx_obj, terms.amount):
        m_ok, m_reason, _ = model.run(lock.script, bad_tx.inputs[0].witness[:-1], bad_tx, 0, bad_amount, legacy=False)
        c_ok = check.consensus_output(bad_tx.serialize().hex(), funding_spk, bad_amount)
        assert m_ok is False, f"model unexpectedly accepted mutation {mname}"
        assert c_ok is False, f"consensus unexpectedly accepted mutation {mname}"
        entry = {
            "name": mname,
            "ordinary_cosignature_repaired": True,
            "model_rejected": True,
            "model_reason": m_reason,
            "consensus_rejected": True,
        }
        if mname in ("payment_minus_one_sat", "nonce_bit_flip", "nonce_removed"):
            mp = node.call("testmempoolaccept", [bad_tx.serialize().hex()])[0]
            assert mp["allowed"] is False, f"mempool accepted mutation {mname}"
            entry["mempool_rejected"] = True
            entry["mempool_reason"] = mp.get("reject-reason")
        mutation_results.append(entry)

    # Optional on-chain nLockTime non-final verification using exact same signed bytes (no extra signing!).
    nlocktime_check = None
    if test_nlocktime_pre_final:
        tip_hash = node.call("getbestblockhash")
        tip_height = node.call("getblockcount")
        node.call("invalidateblock", tip_hash)
        assert node.call("getblockcount") == tip_height - 1
        pre_verdict = node.call("testmempoolaccept", [raw.hex()])[0]
        assert pre_verdict["allowed"] is False, "refund tx with locktime=expiry must be non-final at expiry-1"
        node.call("reconsiderblock", tip_hash)
        assert node.call("getblockcount") == tip_height
        nlocktime_check = {
            "checked_height_below_locktime": tip_height - 1,
            "tx_locktime": tx_obj.locktime,
            "rejected_as_non_final": True,
            "reject_reason": pre_verdict.get("reject-reason"),
        }

    # Mempool policy acceptance and independent fee verification.
    verdict = node.call("testmempoolaccept", [raw.hex()])[0]
    assert verdict["allowed"] is True, f"Core mempool rejected {name}: {verdict}"
    assert sats(verdict["fees"]["base"]) == terms.fee

    txid = node.call("sendrawtransaction", raw.hex())
    assert txid == adapter_result["txid"]
    mempool_entry = node.call("getmempoolentry", txid)
    assert sats(mempool_entry["fees"]["base"]) == terms.fee

    # Mine block and verify confirmation, both P2WSH payouts, and fee conservation.
    block_before_reorg = node.call("generatetoaddress", 1, node.addr)[0]
    height_before_reorg = node.call("getblockcount")
    vault.observe_confirmation(artifact_hash, height_before_reorg)
    first_confirmation = verify_tx_payouts_and_fee(node, txid, block_before_reorg, terms, outcome, raw.hex())

    # Reorg: invalidate mined block, verify fence persists, competing attempts blocked, identical-byte replay.
    node.call("invalidateblock", block_before_reorg)
    assert node.call("gettxout", terms.txid, terms.vout, False) is not None
    assert node.call("gettxout", txid, 0, False) is None
    assert node.call("gettxout", txid, 1, False) is None

    vault.observe_reorg()
    assert vault.status()["confirmed_height"] is None
    assert fence.status(binding)["claimed"] is True

    # Competing outcome and competing refund are still denied after reorg.
    if outcome != "refund":
        expect_error(
            lambda: authorize(registry, terms, rival_outcome, rival_votes, observe, sign_once, validate),
            CustodyError,
            "another settlement",
        )
        # Also prove registry/fence refuses refund template even if observation is at expiry height.
        refund_plan, refund_ins = instruction(
            terms,
            "refund",
            (),
            Observation(terms.expiry, terms.genesis, terms.txid, terms.vout, terms.amount, funding_spk, 1),
        )
        expect_error(
            lambda: registry.authorize(terms.pool, refund_plan, refund_ins, sign_once, validate),
            CustodyError,
            "another settlement",
        )
    else:
        # Prove registry/fence refuses settlement A even if observation were in settlement window.
        settle_plan, settle_ins = instruction(
            terms,
            "A",
            tuple((i, sigs[("A", i)]) for i in (0, 1, 2)),
            Observation(terms.maturity, terms.genesis, terms.txid, terms.vout, terms.amount, funding_spk, 1),
        )
        expect_error(
            lambda: registry.authorize(terms.pool, settle_plan, settle_ins, sign_once, validate),
            CustodyError,
            "another settlement",
        )

    # Reopen registry & fence from disk and replay identical cached bytes.
    reopened_registry = Registry(registry.directory, IndependentFence(fence.path))
    reopened_vault, _, pinned = reopened_registry.open(terms.pool)
    assert pinned == (digest(terms.message(outcome)), digest(expected_plan))
    replay = reopened_vault.release("broadcaster")
    assert replay == raw
    assert signer_calls == 1

    in_mempool_after_reorg = txid in node.call("getrawmempool")
    assert node.call("sendrawtransaction", replay.hex()) == txid

    final_block = node.call("generatetoaddress", 1, node.call("getnewaddress"))[0]
    assert final_block != block_before_reorg
    final_height = node.call("getblockcount")
    reopened_vault.observe_confirmation(artifact_hash, final_height)
    final_confirmation = verify_tx_payouts_and_fee(node, txid, final_block, terms, outcome, raw.hex())

    return {
        "scenario": name,
        "outcome": outcome,
        "quorum_members": list(quorum_ids) if quorum_ids is not None else [],
        "contract_id": terms.contract_id,
        "funding": {
            "pool": terms.pool,
            "witness_script_sha256": terms.script_hash,
            "txid": terms.txid,
            "vout": terms.vout,
            "amount_sats": terms.amount,
            "recipient_a_pool": pool_ctx["recipient_a_pool"],
            "recipient_b_pool": pool_ctx["recipient_b_pool"],
            "recipient_a_script": terms.script_a.hex(),
            "recipient_b_script": terms.script_b.hex(),
            "funding_tx_hex": pool_ctx["funding_tx_hex"],
        },
        "templates_cross_checked": pool_ctx["templates_checked"],
        "oracle_signing": pool_ctx["oracle_metrics"],
        "authorize_total_seconds": auth_seconds,
        "search": search_metrics,
        "adapter": adapter_result,
        "mempool": {
            "allowed": verdict["allowed"],
            "vsize": verdict["vsize"],
            "fee_sats": sats(verdict["fees"]["base"]),
            "estimated_cpfp_fee_sats_at_5sat_vb_for_110vb_child": required_child_fee(
                verdict["vsize"], terms.fee, 110, 5_000
            ),
        },
        "nlocktime_pre_final_check": nlocktime_check,
        "first_confirmation": dict(first_confirmation, block=block_before_reorg, height=height_before_reorg),
        "reorg": {
            "invalidated_block": block_before_reorg,
            "final_block": final_block,
            "final_height": final_height,
            "distinct_remined_block": final_block != block_before_reorg,
            "tx_returned_to_mempool_on_disconnect": in_mempool_after_reorg,
            "fence_kept_claimed": True,
            "competing_outcome_and_refund_denied": True,
            "identical_bytes_replayed": True,
            "final_confirmation": final_confirmation,
        },
        "rollback_detected_and_blocked": True,
        "mutations_rejected": mutation_results,
        "signer_calls": signer_calls,
        "raw_tx_hex": raw.hex(),
        "passed": True,
    }


def run(args) -> dict:
    run_started = time.perf_counter()
    with tempfile.TemporaryDirectory(prefix="pq-dlc-01-live-") as tmp:
        root = Path(tmp)
        bin_dir = root / "bin"
        bin_dir.mkdir()
        openssl_info = configure_openssl(args.openssl, bin_dir)

        key_dir = root / "ephemeral_oracles"
        key_dir.mkdir(mode=0o700)
        priv_paths, oracle_pubkeys, keygen_seconds = generate_oracle_keys(key_dir, count=4)

        with snapshot(args.source) as (_app, provenance):
            from qsb2 import check, p2wsh_pins as pins
            from qsb2.tx import parse_tx, p2wsh_address

            check.VERIFIER = str(args.verifier.resolve(strict=True))
            check.bitcoind = lambda: str(args.bitcoind.resolve(strict=True))

            node = check.Node(
                port=free_port(),
                extra=("-networkactive=0", "-connect=0", "-dnsseed=0", "-discover=0"),
            )
            try:
                net_info = node.call("getnetworkinfo")
                chain_info = node.call("getblockchaininfo")
                assert chain_info["chain"] == "regtest"
                assert net_info["networkactive"] is False
                assert net_info["connections"] == 0
                genesis = node.call("getblockhash", 0)
                initial_height = chain_info["blocks"]

                # Generate 12 completely fresh level-64 pools: 4 funding + 8 recipients.
                pool_gen_started = time.perf_counter()
                scenario_names = ("outcome_A", "outcome_B", "refund", "crash_after_claim")
                all_locks = []
                scenario_locks = {}
                for sname in scenario_names:
                    f_lock = pins.PinLock.level(LEVEL)
                    a_lock = pins.PinLock.level(LEVEL)
                    b_lock = pins.PinLock.level(LEVEL)
                    scenario_locks[sname] = (f_lock, a_lock, b_lock)
                    all_locks.extend((f_lock, a_lock, b_lock))
                pool_gen_seconds = time.perf_counter() - pool_gen_started

                # Assert strict pairwise commitment disjointness and distinct pool/script identities.
                all_ids = [key_identity(lk) for lk in all_locks]
                all_script_hashes = [hashlib.sha256(lk.script).hexdigest() for lk in all_locks]
                all_coms = [c for lk in all_locks for c in lk.coms]
                assert len(set(all_ids)) == len(all_locks) == 12
                assert len(set(all_script_hashes)) == len(all_locks) == 12
                assert len(set(all_coms)) == len(all_coms) == 12 * PARAMETERS["commitments"]

                # Fund all 4 funding pools in separate transactions and confirm in 1 block.
                funded_meta = {}
                for sname in scenario_names:
                    f_lock, _, _ = scenario_locks[sname]
                    f_spk = b"\x00\x20" + hashlib.sha256(f_lock.script).digest()
                    f_addr = p2wsh_address("regtest", f_lock.script)
                    f_txid = node.call("sendtoaddress", f_addr, f"{Decimal(FUNDING_SATS) / COIN:.8f}")
                    f_raw_hex = node.call("gettransaction", f_txid)["hex"]
                    f_tx = parse_tx(bytes.fromhex(f_raw_hex))
                    (vout,) = [i for i, (_, spk) in enumerate(f_tx.outputs) if spk == f_spk]
                    assert f_tx.outputs[vout][0] == FUNDING_SATS
                    funded_meta[sname] = (f_txid, vout, f_spk, f_raw_hex)

                node.call("generatetoaddress", 1, node.addr)
                funded_height = node.call("getblockcount")
                maturity = funded_height + 4
                expiry = maturity + 5

                # Create one independent fence and one reserve registry for all 4 contracts.
                fence = IndependentFence.create(root / "independent" / "fence.sqlite")
                registry = Registry.create(root / "ledger", fence)

                contexts = {}
                for idx, sname in enumerate(scenario_names):
                    f_lock, a_lock, b_lock = scenario_locks[sname]
                    f_txid, vout, f_spk, f_raw_hex = funded_meta[sname]
                    utxo = node.call("gettxout", f_txid, vout, False)
                    assert utxo is not None and utxo["confirmations"] == 1
                    assert sats(utxo["value"]) == FUNDING_SATS and utxo["scriptPubKey"]["hex"] == f_spk.hex()

                    script_hash = hashlib.sha256(f_lock.script).hexdigest()
                    script_a = b"\x00\x20" + hashlib.sha256(a_lock.script).digest()
                    script_b = b"\x00\x20" + hashlib.sha256(b_lock.script).digest()
                    event_id = digest(f"SHZ/PQ-DLC-01/regtest-event/{idx}/{sname}".encode())
                    terms = Terms(
                        pool=key_identity(f_lock),
                        txid=f_txid,
                        vout=vout,
                        script_hash=script_hash,
                        genesis=genesis,
                        event=event_id,
                        amount=FUNDING_SATS,
                        fee=FEE_SATS,
                        maturity=maturity,
                        expiry=expiry,
                        script_a=script_a,
                        script_b=script_b,
                        payouts=PAYOUTS,
                        oracle_keys=oracle_pubkeys,
                    )
                    templates_checked = verify_all_templates_frozen(terms)
                    sigs, oracle_metrics = sign_contract_outcomes(key_dir, priv_paths, terms)
                    binding = VaultBinding(terms.pool, terms.txid, terms.vout, terms.script_hash, genesis, terms.contract_id)
                    vault, _, _ = registry.enroll(binding, FUNDING_SATS, f_spk)
                    expect_error(lambda b=binding, s=f_spk: registry.enroll(b, FUNDING_SATS, s), CustodyError, "already enrolled")

                    contexts[sname] = {
                        "funding_lock": f_lock,
                        "recipient_a_pool": key_identity(a_lock),
                        "recipient_b_pool": key_identity(b_lock),
                        "funding_spk": f_spk,
                        "funding_tx_hex": f_raw_hex,
                        "terms": terms,
                        "binding": binding,
                        "vault": vault,
                        "sigs": sigs,
                        "oracle_metrics": oracle_metrics,
                        "templates_checked": templates_checked,
                    }

                # Check BIP143 digest parity (256 public vectors) on Outcome A's funding lock and plan.
                parity_result = digest_parity(
                    contexts["outcome_A"]["funding_lock"],
                    parse_tx(contexts["outcome_A"]["terms"].plan("A")),
                    FUNDING_SATS,
                    count=256,
                )

                # Verify all 8 valid outcome/quorum combinations pass policy.instruction at maturity height.
                ctx_a = contexts["outcome_A"]
                all_quorum_checks = 0
                for out in ("A", "B"):
                    for subset in itertools.combinations(range(4), 3):
                        votes = tuple((i, ctx_a["sigs"][(out, i)]) for i in subset)
                        plan, ins = instruction(
                            ctx_a["terms"],
                            out,
                            votes,
                            Observation(maturity, genesis, ctx_a["terms"].txid, ctx_a["terms"].vout,
                                        FUNDING_SATS, ctx_a["funding_spk"], 1),
                        )
                        assert ins["template_sha256"] == digest(plan)
                        all_quorum_checks += 1
                assert all_quorum_checks == 8

                # --- Pre-claim failure controls BEFORE maturity ---
                pre_claim_controls = []
                obs_a = make_core_observer(node, ctx_a["terms"].txid, ctx_a["terms"].vout)

                def forbidden_signer(_plan):
                    raise AssertionError("signer must not be called on failed pre-claim control")

                def forbidden_validator(_plan, _raw):
                    raise AssertionError("validator must not be called on failed pre-claim control")

                valid_a_012 = tuple((i, ctx_a["sigs"][("A", i)]) for i in (0, 1, 2))
                expect_error(
                    lambda: authorize(registry, ctx_a["terms"], "A", valid_a_012, obs_a, forbidden_signer, forbidden_validator),
                    ValueError,
                    "outside settlement window",
                )
                assert fence.status(ctx_a["binding"])["claimed"] is False
                pre_claim_controls.append("settlement_before_maturity_unclaimed")

                expect_error(
                    lambda: authorize(registry, ctx_a["terms"], "refund", (), obs_a, forbidden_signer, forbidden_validator),
                    ValueError,
                    "refund height or approvals invalid",
                )
                assert fence.status(ctx_a["binding"])["claimed"] is False
                pre_claim_controls.append("refund_before_maturity_unclaimed")

                # Mine to maturity height.
                node.call("generatetoaddress", maturity - node.call("getblockcount"), node.addr)
                assert node.call("getblockcount") == maturity

                # --- Pre-claim failure controls AT maturity (bad quorum / corrupted sig / wrong outcome / early refund) ---
                bad_sig = bytes([ctx_a["sigs"][("A", 0)][0] ^ 1]) + ctx_a["sigs"][("A", 0)][1:]
                bad_cases = [
                    ("two_of_four_quorum", "A", valid_a_012[:2], "three approvals required"),
                    ("duplicate_oracle_index", "A", ((0, ctx_a["sigs"][("A", 0)]), (0, ctx_a["sigs"][("A", 0)]), (1, ctx_a["sigs"][("A", 1)])), "invalid or duplicate oracle index"),
                    ("corrupted_slh_signature", "A", ((0, bad_sig), valid_a_012[1], valid_a_012[2]), "invalid oracle signature"),
                    ("wrong_outcome_signatures", "A", tuple((i, ctx_a["sigs"][("B", i)]) for i in (0, 1, 2)), "invalid oracle signature"),
                    ("early_refund_at_maturity", "refund", (), "refund height or approvals invalid"),
                ]
                for cname, out, votes, expected_msg in bad_cases:
                    expect_error(
                        lambda o=out, v=votes: authorize(registry, ctx_a["terms"], o, v, obs_a, forbidden_signer, forbidden_validator),
                        ValueError,
                        expected_msg,
                    )
                    assert fence.status(ctx_a["binding"])["claimed"] is False
                    pre_claim_controls.append(f"{cname}_unclaimed")

                expect_error(
                    lambda: authorize(
                        registry,
                        replace(ctx_a["terms"], event="ff" * 32),
                        "A",
                        valid_a_012,
                        obs_a,
                        forbidden_signer,
                        forbidden_validator,
                    ),
                    ValueError,
                    "contract differs from enrolled binding",
                )
                assert fence.status(ctx_a["binding"])["claimed"] is False
                pre_claim_controls.append("mismatched_contract_binding_unclaimed")

                # --- Scenario 1: Outcome A (quorum 0, 1, 2) ---
                res_a = run_spend_scenario(
                    name="outcome_A",
                    outcome="A",
                    quorum_ids=(0, 1, 2),
                    node=node,
                    registry=registry,
                    fence=fence,
                    pool_ctx=contexts["outcome_A"],
                    max_trials=args.max_trials,
                    timeout_seconds=args.timeout_seconds,
                    root=root,
                )

                # --- Scenario 2: Outcome B (quorum 0, 2, 3) ---
                assert maturity <= node.call("getblockcount") < expiry
                res_b = run_spend_scenario(
                    name="outcome_B",
                    outcome="B",
                    quorum_ids=(0, 2, 3),
                    node=node,
                    registry=registry,
                    fence=fence,
                    pool_ctx=contexts["outcome_B"],
                    max_trials=args.max_trials,
                    timeout_seconds=args.timeout_seconds,
                    root=root,
                )

                # --- Scenario 4 (Part 1): Crash after claim on fresh crash pool ---
                ctx_crash = contexts["crash_after_claim"]
                obs_crash = make_core_observer(node, ctx_crash["terms"].txid, ctx_crash["terms"].vout)
                crash_votes_a = tuple((i, ctx_crash["sigs"][("A", i)]) for i in (1, 2, 3))
                crash_votes_b = tuple((i, ctx_crash["sigs"][("B", i)]) for i in (0, 1, 3))
                crash_signer_calls = 0

                def crashing_signer(_plan):
                    nonlocal crash_signer_calls
                    crash_signer_calls += 1
                    assert fence.status(ctx_crash["binding"])["claimed"] is True
                    raise InterruptedError("simulated crash after independent fence claim")

                expect_error(
                    lambda: authorize(registry, ctx_crash["terms"], "A", crash_votes_a, obs_crash, crashing_signer, forbidden_validator),
                    InterruptedError,
                    "simulated crash",
                )
                assert crash_signer_calls == 1
                crash_fence_mid = fence.status(ctx_crash["binding"])
                assert crash_fence_mid["claimed"] is True and crash_fence_mid["artifact_sha256"] is None
                expect_error(lambda: ctx_crash["vault"].release("broadcaster"), CustodyError, "no recoverable")
                expect_error(
                    lambda: authorize(registry, ctx_crash["terms"], "B", crash_votes_b, obs_crash, forbidden_signer, forbidden_validator),
                    CustodyError,
                    "another settlement",
                )
                assert node.call("gettxout", ctx_crash["terms"].txid, ctx_crash["terms"].vout, False) is not None

                # --- Advance to expiry - 1 and verify early refund fails before claim ---
                if node.call("getblockcount") < expiry - 1:
                    node.call("generatetoaddress", (expiry - 1) - node.call("getblockcount"), node.addr)
                assert node.call("getblockcount") == expiry - 1
                ctx_ref = contexts["refund"]
                obs_ref = make_core_observer(node, ctx_ref["terms"].txid, ctx_ref["terms"].vout)
                expect_error(
                    lambda: authorize(registry, ctx_ref["terms"], "refund", (), obs_ref, forbidden_signer, forbidden_validator),
                    ValueError,
                    "refund height or approvals invalid",
                )
                assert fence.status(ctx_ref["binding"])["claimed"] is False
                pre_claim_controls.append("early_refund_at_expiry_minus_1_unclaimed")

                # --- Advance to expiry height ---
                node.call("generatetoaddress", 1, node.addr)
                assert node.call("getblockcount") == expiry

                # --- Scenario 4 (Part 2): Refund on burned crash pool at expiry MUST FAIL ---
                expect_error(
                    lambda: authorize(registry, ctx_crash["terms"], "refund", (), obs_crash, forbidden_signer, forbidden_validator),
                    CustodyError,
                    "another settlement",
                )
                assert node.call("gettxout", ctx_crash["terms"].txid, ctx_crash["terms"].vout, False) is not None
                res_crash = {
                    "scenario": "crash_after_claim",
                    "contract_id": ctx_crash["terms"].contract_id,
                    "funding_pool": ctx_crash["terms"].pool,
                    "funding_txid": ctx_crash["terms"].txid,
                    "funding_vout": ctx_crash["terms"].vout,
                    "claimed_before_crash": True,
                    "artifact_cached": False,
                    "release_rejected": True,
                    "competing_outcome_B_rejected": True,
                    "post_expiry_refund_rejected_as_expected": True,
                    "funding_utxo_remains_unspent": True,
                    "signer_calls": crash_signer_calls,
                    "fence_status": fence.status(ctx_crash["binding"]),
                    "passed": True,
                }

                # --- Post-expiry pre-claim controls on Refund pool ---
                ref_votes_a = tuple((i, ctx_ref["sigs"][("A", i)]) for i in (0, 1, 2))
                ref_votes_b = tuple((i, ctx_ref["sigs"][("B", i)]) for i in (0, 2, 3))
                expect_error(
                    lambda: authorize(registry, ctx_ref["terms"], "A", ref_votes_a, obs_ref, forbidden_signer, forbidden_validator),
                    ValueError,
                    "outside settlement window",
                )
                expect_error(
                    lambda: authorize(registry, ctx_ref["terms"], "B", ref_votes_b, obs_ref, forbidden_signer, forbidden_validator),
                    ValueError,
                    "outside settlement window",
                )
                expect_error(
                    lambda: authorize(registry, ctx_ref["terms"], "refund", ref_votes_a, obs_ref, forbidden_signer, forbidden_validator),
                    ValueError,
                    "refund height or approvals invalid",
                )
                assert fence.status(ctx_ref["binding"])["claimed"] is False
                pre_claim_controls.extend([
                    "settlement_A_at_expiry_unclaimed",
                    "settlement_B_at_expiry_unclaimed",
                    "refund_with_approvals_unclaimed",
                ])

                # --- Scenario 3: Refund (empty approvals, nLockTime=expiry, pre-final check + reorg + replay) ---
                res_refund = run_spend_scenario(
                    name="refund",
                    outcome="refund",
                    quorum_ids=None,
                    node=node,
                    registry=registry,
                    fence=fence,
                    pool_ctx=contexts["refund"],
                    max_trials=args.max_trials,
                    timeout_seconds=args.timeout_seconds,
                    root=root,
                    test_nlocktime_pre_final=True,
                )

                total_elapsed = time.perf_counter() - run_started
                return {
                    "schema": "shz-pq-dlc-01/regtest/v1",
                    "created_utc": datetime.now(timezone.utc).isoformat(),
                    "passed": all(r["passed"] for r in (res_a, res_b, res_refund, res_crash)),
                    "trust_model": "trusted single-custody service with 3-of-4 off-chain SLH-DSA-SHA2-128s oracle approvals and independent SQLite fence; NOT a trustless DLC; level 64 smoke only, not production secure",
                    "network": "private_regtest",
                    "mainnet_actions": False,
                    "production_enabled": False,
                    "gpu_executed": False,
                    "paid_compute": False,
                    "secret_material_persisted": False,
                    "multiple_disclosures_from_any_pool": False,
                    "host": {
                        "platform": platform.platform(),
                        "python": platform.python_version(),
                        "logical_cpus": os.cpu_count(),
                    },
                    "openssl": openssl_info,
                    "oracle_keygen_seconds": keygen_seconds,
                    "oracle_public_keys_der_hex": [k.hex() for k in oracle_pubkeys],
                    "upstream": provenance,
                    "core": {
                        "chain": chain_info["chain"],
                        "version": net_info["subversion"],
                        "networkactive": net_info["networkactive"],
                        "peer_connections": net_info["connections"],
                        "genesis": genesis,
                        "bitcoind_sha256": sha256(args.bitcoind),
                        "verifier_sha256": sha256(args.verifier),
                        "initial_height": initial_height,
                        "funded_height": funded_height,
                        "maturity_height": maturity,
                        "expiry_height": expiry,
                    },
                    "parameters": PARAMETERS,
                    "pool_hygiene": {
                        "total_fresh_pools_generated": len(all_locks),
                        "funding_pools": 4,
                        "recipient_pools": 8,
                        "distinct_pool_ids": len(set(all_ids)),
                        "distinct_script_hashes": len(set(all_script_hashes)),
                        "total_commitments": len(all_coms),
                        "all_commitments_pairwise_disjoint": True,
                        "pool_generation_seconds": pool_gen_seconds,
                    },
                    "source_sha256": {
                        "pq_dlc_01/run_regtest.py": sha256(Path(__file__)),
                        "pq_dlc_01/policy.py": sha256(HERE / "policy.py"),
                        "pq_dlc_01/refund_budget.py": sha256(HERE / "refund_budget.py"),
                        "pqsb_01/custody.py": sha256(RESEARCH / "pqsb_01" / "custody.py"),
                        "pqsb_01/nonce_reference.py": sha256(RESEARCH / "pqsb_01" / "nonce_reference.py"),
                        "pqsb_01/pinned_source.py": sha256(RESEARCH / "pqsb_01" / "pinned_source.py"),
                        "pqsb_01/run_custody_regtest.py": sha256(RESEARCH / "pqsb_01" / "run_custody_regtest.py"),
                        "pqsb_02/reserve_manager.py": sha256(RESEARCH / "pqsb_02" / "reserve_manager.py"),
                    },
                    "digest_parity_256_vectors": parity_result,
                    "valid_outcome_quorum_combinations_checked": all_quorum_checks,
                    "pre_claim_controls_rejected_without_claiming_fence": pre_claim_controls,
                    "scenarios": {
                        "outcome_A": res_a,
                        "outcome_B": res_b,
                        "refund": res_refund,
                        "crash_after_claim": res_crash,
                    },
                    "total_elapsed_seconds": total_elapsed,
                }
            finally:
                node.stop()


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", type=Path, required=True, help=f"Pinned EspressoSystems/PQSB git checkout ({PIN})")
    parser.add_argument("--bitcoind", type=Path, required=True, help="Stock Bitcoin Core 31.1 bitcoind binary")
    parser.add_argument("--verifier", type=Path, required=True, help="libbitcoinconsensus qsb_verify binary")
    parser.add_argument("--receipt", type=Path, required=True, help="Fresh JSON receipt output path")
    parser.add_argument("--openssl", type=Path, help="Optional path to OpenSSL >= 3.5 binary")
    parser.add_argument("--max-trials", type=int, default=2_000_000)
    parser.add_argument("--timeout-seconds", type=float, default=120.0)
    args = parser.parse_args()
    if args.max_trials < 1 or args.timeout_seconds <= 0:
        parser.error("positive search budgets required")
    if args.receipt.exists():
        parser.error(f"fresh receipt path required; already exists: {args.receipt}")

    result = run(args)
    args.receipt.parent.mkdir(parents=True, exist_ok=True)
    with args.receipt.open("x", encoding="utf-8") as handle:
        json.dump(result, handle, indent=2)
        handle.write("\n")

    summary = {
        "passed": result["passed"],
        "elapsed_seconds": round(result["total_elapsed_seconds"], 3),
        "scenarios": {
            k: {
                "passed": v["passed"],
                "txid": v.get("reorg", {}).get("final_confirmation", {}).get("txid"),
                "trials": v.get("search", {}).get("trials"),
                "search_seconds": round(v["search"]["search_seconds"], 4) if "search" in v else None,
                "fee_sats": v.get("mempool", {}).get("fee_sats"),
            }
            for k, v in result["scenarios"].items()
        },
        "receipt": str(args.receipt),
    }
    print(json.dumps(summary, indent=2))
    return 0 if result["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
