#!/usr/bin/env python3
"""PQ-DLC-04 live isolated Bitcoin Core v31.1.0 regtest & libbitcoinconsensus validation suite.

Exercises single-input outcome-dependent net-transfer settlement with ordinary SIGHASH_ALL,
PQ-DLC-02/03 dual-pool shared-verifier P2WSH scripts, 3-of-4 SLH-DSA-SHA2-128s oracle approvals,
one contract-wide monotone decision fence across both settlement pools, and two independent owner
CLTV refund fences.

Scenarios validated live on isolated stock Bitcoin Core v31.1.0 regtest + libbitcoinconsensus:
  1. Outcome A (d > 0, altstack 74/8/6): B's vault transfers (41,250 -> A, 7,500 -> B, fee 1,250),
     conflicting Outcome B across Vault A's settlement pool blocked by contract-wide fence,
     pre-claim oracle/terms/window negative controls, consensus mutation controls, early CLTV
     rejection, then Owner A independently refunds Vault A (48,750 -> A, fee 1,250).
  2. Outcome B (d < 0, altstack 74/8/6): mirror direction — A's vault transfers (7,500 -> A,
     41,250 -> B), conflicting Outcome A across Pool B blocked, Owner B independently refunds.
  3. Neutral Outcome (d = 0, altstack 74/8/6): 3-of-4 oracle authorizes neutral decision with
     ZERO CETs signed; blocks rival Outcome A/B on both pools; both owners independently refund.
  4. Endpoint zero-output omission (97,500, 0) + Core per-output dust boundary (329 sat rejected
     as 'dust', 330 sat accepted by Core mempool; not merely parent payout check).
  5. Settlement signer crash mid-claim: burns contract-wide fence (blocks retry & rival pool),
     leaves BOTH owner refund fences untouched; both owners independently refund post-expiry.
  6A. Winner refunds BEFORE losing-vault CET confirms: cached losing-vault CET STILL confirms
      (intentional semantic difference vs PQ-DLC-03's strict joint input consumption).
  6B. Loser refunds BEFORE losing-vault CET confirms: cached losing-vault CET rejected
      ('missing-inputs'); winner independently refunds baseline.
  6C. Post-expiry race where cached losing-vault CET wins after expiry (CLTV does not upper-bound
      settlement validity); loser's subsequent refund rejected ('missing-inputs'); winner refunds.
  7. Chain reorg + byte-identical replay: invalidateblock + competing empty blocks reopen losing
     vault; contract fence refuses re-signing & serves identical cached CET (0 extra signer calls).
  8. front_cosig (67/9/4, 201 ops, 3,177 B, D=(59,)*9): live single-input CET (2-output & 1-output)
     and independent refund measurements for direct comparison against PQ-DLC-03 two-input CETs.

Reduced-work smoke limits (D=(59,)*8 and D=(59,)*9) validate exact consensus/policy mechanics,
sizes, fees, dust, and fences ONLY — NOT production PQSB security levels. Production custody disabled.
"""
from __future__ import annotations

import argparse
from dataclasses import replace
from datetime import datetime, timezone
from decimal import Decimal
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import secrets
import shutil
import subprocess
import sys
import tempfile
import time
from typing import Any

HERE = Path(__file__).resolve().parent
RESEARCH = HERE.parent
for folder in (HERE, RESEARCH / "pq_dlc_03", RESEARCH / "pq_dlc_01", RESEARCH / "pqsb_01", RESEARCH / "pqsb_02"):
    if str(folder) not in sys.path:
        sys.path.insert(0, str(folder))

from custody import CustodyError, digest as custody_digest
import net_transfer as nt
from net_transfer_settlement import (
    DualVaultObservation,
    NetTransferContractTerms,
    NetTransferCustody,
    P2WSH_DUST_FLOOR_SATS,
    sign_independent_owner_refund,
    sign_losing_vault_cet,
    verify_oracle_instruction,
)
from run_reference import free_port
import split_collateral as sc

COIN = Decimal(100_000_000)
DEFAULT_BITCOIN_BIN = Path(os.path.expanduser("~/shz-char02-core/bitcoin-31.1/bin"))
DEFAULT_OPENSSL = Path("/opt/gitlab/embedded/bin/openssl")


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


def configure_openssl(openssl_path: Path | None, bin_dir: Path) -> dict[str, Any]:
    """Expose OpenSSL >= 3.5 (SLH-DSA-SHA2-128s) via an isolated symlink dir without shadowing python3."""
    if openssl_path is not None and openssl_path.exists():
        target = openssl_path.resolve(strict=True)
        link = bin_dir / "openssl"
        link.symlink_to(target)
        os.environ["PATH"] = f"{bin_dir}{os.pathsep}{os.environ.get('PATH', '')}"
        resolved = target
    else:
        found = shutil.which("openssl")
        if not found:
            raise RuntimeError("openssl not found; pass --openssl")
        resolved = Path(found).resolve(strict=True)
    version_out = subprocess.check_output(["openssl", "version"], text=True).strip()
    m = re.search(r"OpenSSL\s+(\d+)\.(\d+)\.(\d+)", version_out)
    if not m or (int(m.group(1)), int(m.group(2))) < (3, 5):
        raise RuntimeError(f"OpenSSL >= 3.5 required for SLH-DSA-SHA2-128s; got {version_out!r}")
    algos = subprocess.check_output(["openssl", "list", "-signature-algorithms"], text=True)
    if "SLH-DSA-SHA2-128s" not in algos:
        raise RuntimeError("OpenSSL does not support SLH-DSA-SHA2-128s")
    return {
        "version": version_out,
        "binary_sha256": sha256_file(resolved),
        "signature_algorithm": "SLH-DSA-SHA2-128s",
    }


class EphemeralSlhOracles:
    """Four ephemeral synthetic SLH-DSA-SHA2-128s oracle keypairs (never persisted outside tempdir)."""

    def __init__(self, tmp_dir: Path) -> None:
        self.dir = tmp_dir
        self.priv_paths: list[Path] = []
        pubs: list[bytes] = []
        t0 = time.perf_counter()
        for i in range(4):
            priv = tmp_dir / f"oracle_{i}.pem"
            subprocess.run(
                ["openssl", "genpkey", "-algorithm", "SLH-DSA-SHA2-128s", "-out", str(priv)],
                check=True,
                capture_output=True,
            )
            pub = subprocess.check_output(["openssl", "pkey", "-in", str(priv), "-pubout", "-outform", "DER"])
            self.priv_paths.append(priv)
            pubs.append(pub)
        self.pub_keys: tuple[bytes, bytes, bytes, bytes] = tuple(pubs)  # type: ignore[assignment]
        self.keygen_seconds = round(time.perf_counter() - t0, 4)

    def sign(self, idx: int, msg: bytes) -> bytes:
        mp = self.dir / f"msg_{secrets.token_hex(6)}"
        try:
            mp.write_bytes(msg)
            return subprocess.check_output(
                ["openssl", "pkeyutl", "-sign", "-rawin", "-inkey", str(self.priv_paths[idx]), "-in", str(mp)]
            )
        finally:
            mp.unlink(missing_ok=True)

    def quorum(self, msg: bytes, indices: tuple[int, int, int] = (0, 1, 2)) -> tuple[tuple[int, bytes], ...]:
        return tuple((i, self.sign(i, msg)) for i in indices)


def fresh_p2wsh_recipients(tag: str) -> tuple[bytes, bytes]:
    spk_a = b"\x00\x20" + hashlib.sha256(f"pq-dlc-04-recip-A-{tag}-{secrets.token_hex(8)}".encode()).digest()
    spk_b = b"\x00\x20" + hashlib.sha256(f"pq-dlc-04-recip-B-{tag}-{secrets.token_hex(8)}".encode()).digest()
    return spk_a, spk_b


def fund_dual_vaults(
    node,
    vault_a: sc.SplitDualPoolVault,
    vault_b: sc.SplitDualPoolVault,
    collateral_a: int,
    collateral_b: int,
) -> tuple[str, str, int]:
    """Fund Vault A (vout 0) and Vault B (vout 1) together in one confirmed regtest transaction."""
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
    assert signed["complete"]
    ftx = parse_tx(bytes.fromhex(signed["hex"]))
    assert ftx.outputs[0] == (collateral_a, vault_a.spk)
    assert ftx.outputs[1] == (collateral_b, vault_b.spk)
    ftxid = node.call("sendrawtransaction", signed["hex"])
    blk = node.call("generatetoaddress", 1, node.addr)[0]
    info = node.call("getrawtransaction", ftxid, True, blk)
    assert info["confirmations"] == 1
    return ftxid, blk, node.call("getblockcount")


def observe_dual_vaults(node, genesis: str, ftxid: str, vault_a: sc.SplitDualPoolVault, vault_b: sc.SplitDualPoolVault) -> DualVaultObservation:
    """Build a trusted local Core DualVaultObservation for both funding outputs."""
    height = node.call("getblockcount")
    u0 = node.call("gettxout", ftxid, 0, False)
    u1 = node.call("gettxout", ftxid, 1, False)
    assert u0 is not None and u1 is not None, "Expected both vaults unspent at observation time"
    return DualVaultObservation(
        height=height,
        genesis=genesis,
        txid=ftxid,
        vout_a=0,
        amount_a=sats(u0["value"]),
        script_a_vault=bytes.fromhex(u0["scriptPubKey"]["hex"]),
        vout_b=1,
        amount_b=sats(u1["value"]),
        script_b_vault=bytes.fromhex(u1["scriptPubKey"]["hex"]),
        confirmations=min(u0["confirmations"], u1["confirmations"]),
        network="regtest",
    )


def create_contract_bundle(
    *,
    node,
    genesis: str,
    oracles: EphemeralSlhOracles,
    label: str,
    n_pool: int = 74,
    h: int = 8,
    c: int = 6,
    cutoff: int = 2,
    limits: tuple[int, ...] = (59,) * 8,
    architecture: str = "altstack",
    collateral_a: int = 50_000,
    collateral_b: int = 50_000,
    fee_a: int = 1_250,
    fee_b: int = 1_250,
    outcomes: tuple[tuple[str, tuple[int, int]], ...] | None = None,
    global_seen_coms: set[bytes],
    fence_root: Path,
):
    """Create 4 fresh disjoint pools, fund both vaults on regtest, and initialize NetTransferContractTerms + Custody."""
    spk_a, spk_b = fresh_p2wsh_recipients(label)
    cur_h = node.call("getblockcount")
    # Funding mines +1 block -> maturity at cur_h + 2, expiry at cur_h + 6
    maturity = cur_h + 2
    expiry = cur_h + 6

    _, va, vb, ssec, ca, cb = sc.create_split_contract(
        contract_id=label,
        n_pool=n_pool,
        h=h,
        c=c,
        cutoff=cutoff,
        limits=limits,
        architecture=architecture,
        collateral_a_sats=collateral_a,
        collateral_b_sats=collateral_b,
        cet_fee_sats=fee_a + fee_b,
        refund_fee_sats=fee_a,
        expiry_height=expiry,
        recipient_spk_a=spk_a,
        recipient_spk_b=spk_b,
        payout_outcome_a=(90_000, 7_500),
        payout_outcome_b=(7_500, 90_000),
        global_seen_coms=global_seen_coms,
    )
    ftxid, fblk, fheight = fund_dual_vaults(node, va, vb, collateral_a, collateral_b)

    if outcomes is None:
        a0, b0 = collateral_a - fee_a, collateral_b - fee_b
        outcomes = (
            ("A", (90_000, 7_500)),
            ("B", (7_500, 90_000)),
            ("N", (a0, b0)),
        )

    event_id = hashlib.sha256(f"pq-dlc-04-event-{label}-{ftxid}".encode()).hexdigest()
    terms = NetTransferContractTerms(
        contract_label=label,
        funding_txid=ftxid,
        vout_a=0,
        vout_b=1,
        vault_a_script_sha256=va.script_sha256,
        vault_b_script_sha256=vb.script_sha256,
        genesis=genesis,
        event=event_id,
        collateral_a=collateral_a,
        collateral_b=collateral_b,
        fee_a=fee_a,
        fee_b=fee_b,
        maturity=maturity,
        expiry=expiry,
        script_a=spk_a,
        script_b=spk_b,
        outcomes=outcomes,
        oracle_keys=oracles.pub_keys,
        dust_floor=P2WSH_DUST_FLOOR_SATS,
    )
    custody = NetTransferCustody(fence_root / label, terms, va, vb)
    return terms, custody, va, vb, ssec, ca, cb, ftxid, fblk, fheight


def authorize_and_sign_cet(
    *,
    custody: NetTransferCustody,
    outcome: str,
    approvals: tuple[tuple[int, bytes], ...],
    observation: DualVaultObservation,
    va: sc.SplitDualPoolVault,
    vb: sc.SplitDualPoolVault,
    ssec: sc.SettlementSignerSecrets,
    verifier: Path,
) -> tuple[bytes, dict[str, Any]]:
    holder: dict[str, Any] = {"signer_calls": 0}

    def _signer(_plan: bytes, _meta: dict[str, Any]) -> bytes:
        holder["signer_calls"] += 1
        raw, smeta = sign_losing_vault_cet(
            terms=custody.terms,
            outcome=outcome,
            vault_a=va,
            vault_b=vb,
            signer_sec=ssec,
            verifier=verifier,
        )
        holder["cet_meta"] = smeta
        return raw

    def _validator(plan_b: bytes, art: bytes, meta: dict[str, Any]) -> bool:
        loser = meta["settlement_vault"]
        v = va if loser == "A" else vb
        amt = custody.terms.collateral_a if loser == "A" else custody.terms.collateral_b
        return sc.verify_consensus_input(verifier, art.hex(), v.spk, amt, 0)

    art, meta = custody.authorize_settlement(outcome, approvals, observation, _signer, _validator)
    meta["signer_calls"] = holder["signer_calls"]
    if "cet_meta" in holder:
        meta["cet"] = holder["cet_meta"]
    return art, meta


def mine_and_verify_tx(node, raw: bytes) -> dict[str, Any]:
    """Verify Core mempool acceptance, broadcast, mine 1 block, and return real Core vsize/weight/fee/outputs."""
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
        "outputs": [
            {"vout": o["n"], "sats": sats(o["value"]), "spk_hex": o["scriptPubKey"]["hex"]}
            for o in info["vout"]
        ],
    }


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--pqsb-app", type=Path, default=sc.DEFAULT_PQSB_APP)
    ap.add_argument("--bitcoin-bin", type=Path, default=DEFAULT_BITCOIN_BIN)
    ap.add_argument("--verifier", type=Path, default=sc.DEFAULT_VERIFIER)
    ap.add_argument("--openssl", type=Path, default=DEFAULT_OPENSSL)
    ap.add_argument("--receipt", type=Path, default=HERE / "receipts" / "regtest_net_transfer.json")
    args = ap.parse_args()

    t_start = time.perf_counter()
    sc.ensure_pqsb_on_path(args.pqsb_app)
    os.environ["BITCOIN_BIN"] = str(args.bitcoin_bin.resolve())

    from qsb2 import ecc
    from qsb2.check import Node
    from qsb2.tx import Input, Tx, parse_tx

    with tempfile.TemporaryDirectory(prefix="pqdlc04-work-") as work_str:
        work = Path(work_str)
        ssl_bin = work / "ssl-bin"
        ssl_bin.mkdir()
        ssl_info = configure_openssl(args.openssl, ssl_bin)

        oracle_dir = work / "oracles"
        oracle_dir.mkdir()
        oracles = EphemeralSlhOracles(oracle_dir)

        fence_root = work / "fences"
        fence_root.mkdir()

        port = free_port()
        node = Node(port=port, extra=("-networkactive=0", "-connect=0", "-dnsseed=0", "-discover=0", "-txindex=1"))

        global_coms: set[bytes] = set()
        total_contracts = 0
        scenarios: dict[str, Any] = {}
        size_measurements: list[dict[str, Any]] = []

        try:
            net = node.call("getnetworkinfo")
            chain = node.call("getblockchaininfo")["chain"]
            genesis = node.call("getblockhash", 0)
            mempool_info = node.call("getmempoolinfo")
            assert chain == "regtest" and net["networkactive"] is False and net["connections"] == 0
            print(
                f"=== Core {net['subversion']} regtest started (minrelaytxfee={mempool_info['minrelaytxfee']}, "
                f"OpenSSL={ssl_info['version']}) ===",
                flush=True,
            )

            # ------------------------------------------------------------------
            # SCENARIO 1: Outcome A (d > 0) + Pre-claim/Consensus Negative Controls + Conflicting Pool B/A Block + Owner A Refund
            # ------------------------------------------------------------------
            print("\n=== [Scenario 1] Outcome A (d > 0, altstack 74/8/6) + Negative Controls + Cross-Pool Conflict Block ===", flush=True)
            total_contracts += 1
            t1, cust1, va1, vb1, ssec1, ca1, cb1, ftx1, _, _ = create_contract_bundle(
                node=node, genesis=genesis, oracles=oracles, label="s1_outcome_A_altstack",
                global_seen_coms=global_coms, fence_root=fence_root,
            )
            msg1_a = t1.message("A")
            msg1_b = t1.message("B")
            q1_a = oracles.quorum(msg1_a, (0, 1, 2))
            q1_b = oracles.quorum(msg1_b, (0, 2, 3))

            # Pre-claim negative controls (NONE of these may burn the contract fence!)
            obs1_early = observe_dual_vaults(node, genesis, ftx1, va1, vb1)  # height = maturity - 1
            assert obs1_early.height == t1.maturity - 1
            pre_neg: dict[str, bool] = {}

            def _expect_val_err(fn) -> bool:
                try:
                    fn()
                    return False
                except ValueError:
                    return True

            # 1a. Before maturity
            pre_neg["before_maturity_rejected"] = _expect_val_err(lambda: verify_oracle_instruction(t1, "A", q1_a, obs1_early))
            # Advance 1 block to maturity
            node.call("generatetoaddress", 1, node.addr)
            obs1 = observe_dual_vaults(node, genesis, ftx1, va1, vb1)
            assert obs1.height == t1.maturity

            # 1b. Wrong oracle controls (2-of-4, duplicate index, 1-bit flipped SLH-DSA sig, wrong outcome sigs)
            pre_neg["two_of_four_quorum_rejected"] = _expect_val_err(lambda: verify_oracle_instruction(t1, "A", q1_a[:2], obs1))
            pre_neg["duplicate_oracle_index_rejected"] = _expect_val_err(lambda: verify_oracle_instruction(t1, "A", (q1_a[0], q1_a[0], q1_a[1]), obs1))
            bad_sig = bytes([q1_a[0][1][0] ^ 0x01]) + q1_a[0][1][1:]
            pre_neg["corrupted_slh_dsa_sig_rejected"] = _expect_val_err(lambda: verify_oracle_instruction(t1, "A", ((0, bad_sig), q1_a[1], q1_a[2]), obs1))
            pre_neg["wrong_outcome_quorum_rejected"] = _expect_val_err(lambda: verify_oracle_instruction(t1, "A", q1_b, obs1))

            # 1c. Wrong terms / wrong outpoint / wrong amount / height >= expiry
            t1_bad_event = replace(t1, event="aa" * 32)
            pre_neg["wrong_terms_event_rejected"] = _expect_val_err(lambda: verify_oracle_instruction(t1_bad_event, "A", q1_a, obs1))
            pre_neg["wrong_outpoint_txid_rejected"] = _expect_val_err(lambda: verify_oracle_instruction(t1, "A", q1_a, replace(obs1, txid="bb" * 32)))
            pre_neg["wrong_vault_amount_rejected"] = _expect_val_err(lambda: verify_oracle_instruction(t1, "A", q1_a, replace(obs1, amount_b=49_999)))
            pre_neg["at_expiry_height_rejected"] = _expect_val_err(lambda: verify_oracle_instruction(t1, "A", q1_a, replace(obs1, height=t1.expiry)))
            assert all(pre_neg.values()), f"Pre-claim negative control failed: {pre_neg}"
            assert cust1.fence_statuses()["contract_settlement"]["claimed"] is False

            # Authorize & sign Outcome A (spends Vault B ONLY: 41,250 -> A, 7,500 -> B, fee 1,250)
            cet1_raw, meta1 = authorize_and_sign_cet(
                custody=cust1, outcome="A", approvals=q1_a, observation=obs1,
                va=va1, vb=vb1, ssec=ssec1, verifier=args.verifier,
            )

            # Consensus negative controls on signed CET (all must fail libbitcoinconsensus)
            cons_neg: dict[str, bool] = {}
            # Payout mutation (-1 sat to A, +1 sat to B) WITH repaired ECDSA cosig
            bad_pay = parse_tx(cet1_raw)
            bad_pay.outputs[0] = (bad_pay.outputs[0][0] - 1, bad_pay.outputs[0][1])
            bad_pay.outputs[1] = (bad_pay.outputs[1][0] + 1, bad_pay.outputs[1][1])
            bad_pay.inputs[0].witness[0] = ecc.der(*ecc.sign(ssec1.settle_pool_b.lock.key, vb1.digests(bad_pay, 0, t1.collateral_b)[-1]))
            cons_neg["payout_mutation_with_repaired_cosig_rejected"] = not sc.verify_consensus_input(
                args.verifier, bad_pay.serialize().hex(), vb1.spk, t1.collateral_b, 0
            )
            # Mutated outpoint WITH repaired ECDSA cosig
            bad_op = parse_tx(cet1_raw)
            bad_op.inputs[0].vout = 0  # try spending Vault A's vout instead of Vault B's!
            bad_op.inputs[0].witness[0] = ecc.der(*ecc.sign(ssec1.settle_pool_b.lock.key, vb1.digests(bad_op, 0, t1.collateral_b)[-1]))
            cons_neg["mutated_outpoint_with_repaired_cosig_rejected"] = not sc.verify_consensus_input(
                args.verifier, bad_op.serialize().hex(), vb1.spk, t1.collateral_b, 0
            )
            # Selector flip (settle -> refund)
            bad_sel = parse_tx(cet1_raw)
            bad_sel.inputs[0].witness[-2] = b""
            cons_neg["selector_flip_rejected"] = not sc.verify_consensus_input(
                args.verifier, bad_sel.serialize().hex(), vb1.spk, t1.collateral_b, 0
            )
            # Cross-pool substitution: feed Vault B's witness against Vault A's scriptPubKey
            bad_pool = parse_tx(cet1_raw)
            bad_pool.inputs[0].witness[-1] = va1.script
            cons_neg["cross_pool_substitution_rejected"] = not sc.verify_consensus_input(
                args.verifier, bad_pool.serialize().hex(), va1.spk, t1.collateral_a, 0
            )
            # Incorrect input amount
            cons_neg["wrong_amount_rejected"] = not sc.verify_consensus_input(
                args.verifier, cet1_raw.hex(), vb1.spk, t1.collateral_b - 1, 0
            )
            assert all(cons_neg.values()), f"Consensus negative control failed: {cons_neg}"

            # Conflicting oracle outcome across DIFFERENT settlement pools:
            # Valid 3-of-4 quorum for Outcome B targets Vault A's settlement pool, MUST be blocked by contract-wide fence!
            pool_a_signer_called = False
            conflicting_b_blocked = False
            try:
                def _should_never_run(_p: bytes, _m: dict[str, Any]) -> bytes:
                    nonlocal pool_a_signer_called
                    pool_a_signer_called = True
                    return b""
                cust1.authorize_settlement("B", q1_b, obs1, _should_never_run, lambda _p, _a, _m: True)
            except CustodyError:
                conflicting_b_blocked = True
            assert conflicting_b_blocked and not pool_a_signer_called

            # Mine losing-vault B CET on Core 31.1
            mined_cet1 = mine_and_verify_tx(node, cet1_raw)
            assert node.call("gettxout", ftx1, 1, False) is None
            assert node.call("gettxout", ftx1, 0, False) is not None  # Winner A's vault still open!

            # Early Owner A refund check BEFORE expiry (sign Owner A refund once at nLockTime=expiry, test mempool rejects as non-final)
            assert node.call("getblockcount") < t1.expiry
            ref1a_raw, ref1a_meta = sign_independent_owner_refund(
                custody=cust1, owner="A", vault=va1, contrib_sec=ca1,
                dest_spk=t1.script_a, verifier=args.verifier,
            )
            early_tma = node.call("testmempoolaccept", [ref1a_raw.hex()])[0]
            assert early_tma["allowed"] is False and "non-final" in early_tma["reject-reason"]
            # Also check lowered nLockTime consensus CLTV rejection (without generating a second witness)
            low_lt = parse_tx(ref1a_raw)
            low_lt.locktime = t1.expiry - 1
            low_lt.inputs[0].witness[0] = ecc.der(*ecc.sign(ca1.refund_pool.lock.key, va1.digests(low_lt, 0, t1.collateral_a)[-1]))
            cltv_cons_rejected = not sc.verify_consensus_input(args.verifier, low_lt.serialize().hex(), va1.spk, t1.collateral_a, 0)
            assert cltv_cons_rejected

            # Advance to expiry and mine the SAME byte-identical Owner A refund (settlement signer completely uninvolved!)
            cur_h = node.call("getblockcount")
            node.call("generatetoaddress", t1.expiry - cur_h, node.addr)
            mined_ref1a = mine_and_verify_tx(node, ref1a_raw)
            assert node.call("gettxout", ftx1, 0, False) is None

            # Verify exact economic conservation across BOTH transactions!
            a_received = mined_cet1["outputs"][0]["sats"] + mined_ref1a["outputs"][0]["sats"]
            b_received = mined_cet1["outputs"][1]["sats"]
            total_fees = mined_cet1["fee_sats"] + mined_ref1a["fee_sats"]
            assert (a_received, b_received) == (90_000, 7_500)
            assert total_fees == t1.fee_a + t1.fee_b == 2_500
            assert a_received + b_received + total_fees == t1.collateral_a + t1.collateral_b == 100_000

            scenarios["scenario_1_outcome_A_altstack_and_negative_controls"] = {
                "passed": True,
                "funding_txid": ftx1,
                "contract_id": t1.contract_id,
                "decomposition": t1.decomposition("A"),
                "pre_claim_negative_controls": pre_neg,
                "consensus_negative_controls": cons_neg,
                "conflicting_outcome_B_across_pool_A_blocked_by_contract_fence": conflicting_b_blocked,
                "pool_A_signer_invoked_on_conflict": pool_a_signer_called,
                "early_refund_mempool_rejected_non_final": True,
                "lowered_locktime_cltv_consensus_rejected": cltv_cons_rejected,
                "losing_vault_B_cet": {**mined_cet1, "meta": meta1["cet"]},
                "winner_A_independent_refund": {**mined_ref1a, "meta": ref1a_meta},
                "combined_vsize_vB": mined_cet1["vsize"] + mined_ref1a["vsize"],
                "combined_weight_wu": mined_cet1["weight"] + mined_ref1a["weight"],
                "realized_receipts": {"A_sats": a_received, "B_sats": b_received, "total_fees_sats": total_fees},
                "fence_statuses": cust1.fence_statuses(),
            }
            size_measurements.extend([
                {
                    "architecture": "altstack", "layout": "74/8/6", "kind": "single_input_cet_2out",
                    "script_ops": va1.counted_ops, "script_bytes": len(va1.script),
                    "vsize": mined_cet1["vsize"], "weight": mined_cet1["weight"], "raw_bytes": mined_cet1["raw_bytes"],
                    "fee_sats": mined_cet1["fee_sats"], "feerate_sat_vb": mined_cet1["feerate_sat_vb"],
                    "witness_items": meta1["cet"]["witness_items"],
                    "search_trials": meta1["cet"]["search"]["trials"],
                    "search_seconds": meta1["cet"]["search"]["search_seconds"],
                },
                {
                    "architecture": "altstack", "layout": "74/8/6", "kind": "independent_owner_refund",
                    "script_ops": va1.counted_ops, "script_bytes": len(va1.script),
                    "vsize": mined_ref1a["vsize"], "weight": mined_ref1a["weight"], "raw_bytes": mined_ref1a["raw_bytes"],
                    "fee_sats": mined_ref1a["fee_sats"], "feerate_sat_vb": mined_ref1a["feerate_sat_vb"],
                    "witness_items": ref1a_meta["witness_items"],
                    "search_trials": ref1a_meta["search"]["trials"],
                    "search_seconds": ref1a_meta["search"]["search_seconds"],
                },
            ])
            print(
                f"  OK Scenario 1: CET_B={mined_cet1['vsize']} vB (fee={mined_cet1['fee_sats']} sat, "
                f"{meta1['cet']['search']['trials']} trials/{meta1['cet']['search']['search_seconds']:.4f}s), "
                f"Refund_A={mined_ref1a['vsize']} vB, combined={mined_cet1['vsize']+mined_ref1a['vsize']} vB, "
                f"receipts=(90000, 7500)",
                flush=True,
            )

            # ------------------------------------------------------------------
            # SCENARIO 2: Outcome B (d < 0, mirror direction) — Vault A transfers, Owner B refunds
            # ------------------------------------------------------------------
            print("\n=== [Scenario 2] Outcome B (d < 0, mirror direction: Vault A transfers, Owner B refunds) ===", flush=True)
            total_contracts += 1
            t2, cust2, va2, vb2, ssec2, ca2, cb2, ftx2, _, _ = create_contract_bundle(
                node=node, genesis=genesis, oracles=oracles, label="s2_outcome_B_altstack",
                global_seen_coms=global_coms, fence_root=fence_root,
            )
            node.call("generatetoaddress", 1, node.addr)
            obs2 = observe_dual_vaults(node, genesis, ftx2, va2, vb2)
            q2_b = oracles.quorum(t2.message("B"), (1, 2, 3))
            q2_a = oracles.quorum(t2.message("A"), (0, 1, 2))
            cet2_raw, meta2 = authorize_and_sign_cet(
                custody=cust2, outcome="B", approvals=q2_b, observation=obs2,
                va=va2, vb=vb2, ssec=ssec2, verifier=args.verifier,
            )
            # Rival Outcome A targeting Vault B's pool MUST be blocked!
            rival_a_blocked = False
            try:
                cust2.authorize_settlement("A", q2_a, obs2, lambda _p, _m: b"", lambda _p, _a, _m: True)
            except CustodyError:
                rival_a_blocked = True
            assert rival_a_blocked

            mined_cet2 = mine_and_verify_tx(node, cet2_raw)
            cur_h = node.call("getblockcount")
            node.call("generatetoaddress", t2.expiry - cur_h, node.addr)
            ref2b_raw, ref2b_meta = sign_independent_owner_refund(
                custody=cust2, owner="B", vault=vb2, contrib_sec=cb2,
                dest_spk=t2.script_b, verifier=args.verifier,
            )
            mined_ref2b = mine_and_verify_tx(node, ref2b_raw)
            a2_recv = mined_cet2["outputs"][0]["sats"]
            b2_recv = mined_cet2["outputs"][1]["sats"] + mined_ref2b["outputs"][0]["sats"]
            assert (a2_recv, b2_recv) == (7_500, 90_000)

            scenarios["scenario_2_outcome_B_mirror_direction"] = {
                "passed": True,
                "funding_txid": ftx2,
                "decomposition": t2.decomposition("B"),
                "conflicting_outcome_A_across_pool_B_blocked": rival_a_blocked,
                "losing_vault_A_cet": {**mined_cet2, "meta": meta2["cet"]},
                "winner_B_independent_refund": {**mined_ref2b, "meta": ref2b_meta},
                "realized_receipts": {"A_sats": a2_recv, "B_sats": b2_recv, "total_fees_sats": mined_cet2["fee_sats"] + mined_ref2b["fee_sats"]},
            }
            print(f"  OK Scenario 2: CET_A={mined_cet2['vsize']} vB, Refund_B={mined_ref2b['vsize']} vB, receipts=(7500, 90000)", flush=True)

            # ------------------------------------------------------------------
            # SCENARIO 3: Neutral Outcome (d = 0) — ZERO CETs signed; both owners independently refund
            # ------------------------------------------------------------------
            print("\n=== [Scenario 3] Neutral Outcome (d = 0: ZERO CETs signed, both owners independently refund) ===", flush=True)
            total_contracts += 1
            t3, cust3, va3, vb3, ssec3, ca3, cb3, ftx3, _, _ = create_contract_bundle(
                node=node, genesis=genesis, oracles=oracles, label="s3_neutral_outcome",
                global_seen_coms=global_coms, fence_root=fence_root,
            )
            node.call("generatetoaddress", 1, node.addr)
            obs3 = observe_dual_vaults(node, genesis, ftx3, va3, vb3)
            q3_n = oracles.quorum(t3.message("N"), (0, 1, 3))
            q3_a = oracles.quorum(t3.message("A"), (0, 1, 2))
            q3_b = oracles.quorum(t3.message("B"), (1, 2, 3))

            neutral_signer_calls = 0
            def _neutral_signer_never_called(_p: bytes, _m: dict[str, Any]) -> bytes:
                nonlocal neutral_signer_calls
                neutral_signer_calls += 1
                raise AssertionError("Neutral outcome must not invoke PQSB CET signer")

            neutral_art, meta3 = cust3.authorize_settlement(
                "N", q3_n, obs3, _neutral_signer_never_called, lambda _p, _a, _m: True
            )
            assert neutral_signer_calls == 0 and meta3["neutral_no_cet_signed"] is True

            # Verify neutral claim on contract-wide fence blocks BOTH Outcome A (Pool B) AND Outcome B (Pool A)!
            neutral_blocks_a = neutral_blocks_b = False
            try:
                cust3.authorize_settlement("A", q3_a, obs3, _neutral_signer_never_called, lambda _p, _a, _m: True)
            except CustodyError:
                neutral_blocks_a = True
            try:
                cust3.authorize_settlement("B", q3_b, obs3, _neutral_signer_never_called, lambda _p, _a, _m: True)
            except CustodyError:
                neutral_blocks_b = True
            assert neutral_blocks_a and neutral_blocks_b and neutral_signer_calls == 0

            # Advance to expiry and BOTH owners independently refund
            cur_h = node.call("getblockcount")
            node.call("generatetoaddress", t3.expiry - cur_h, node.addr)
            ref3a_raw, ref3a_meta = sign_independent_owner_refund(
                custody=cust3, owner="A", vault=va3, contrib_sec=ca3, dest_spk=t3.script_a, verifier=args.verifier
            )
            ref3b_raw, ref3b_meta = sign_independent_owner_refund(
                custody=cust3, owner="B", vault=vb3, contrib_sec=cb3, dest_spk=t3.script_b, verifier=args.verifier
            )
            mined_ref3a = mine_and_verify_tx(node, ref3a_raw)
            mined_ref3b = mine_and_verify_tx(node, ref3b_raw)
            assert mined_ref3a["outputs"][0]["sats"] == 48_750 and mined_ref3b["outputs"][0]["sats"] == 48_750

            scenarios["scenario_3_neutral_outcome_zero_cets"] = {
                "passed": True,
                "funding_txid": ftx3,
                "neutral_no_cet_signed": True,
                "pqsb_settlement_signer_calls": neutral_signer_calls,
                "neutral_decision_blocks_outcome_A": neutral_blocks_a,
                "neutral_decision_blocks_outcome_B": neutral_blocks_b,
                "refund_A": mined_ref3a,
                "refund_B": mined_ref3b,
                "realized_receipts": {"A_sats": 48_750, "B_sats": 48_750, "total_fees_sats": 2_500},
            }
            print(f"  OK Scenario 3 (Neutral): 0 CETs signed, rival A/B blocked, both refunds mined ({mined_ref3a['vsize']}+{mined_ref3b['vsize']} vB)", flush=True)

            # ------------------------------------------------------------------
            # SCENARIO 4: Endpoint Zero-Output Omission (97,500, 0) + Live Core Per-Output Dust Policy (329 vs 330 sat)
            # ------------------------------------------------------------------
            print("\n=== [Scenario 4] Endpoint Zero-Output Omission (97,500, 0) + Core Dust Boundary (329 vs 330 sat) ===", flush=True)
            total_contracts += 1
            t4, cust4, va4, vb4, ssec4, ca4, cb4, ftx4, _, _ = create_contract_bundle(
                node=node, genesis=genesis, oracles=oracles, label="s4_endpoint_zero_omitted",
                outcomes=(("ALL_A", (97_500, 0)), ("ALL_B", (0, 97_500)), ("N", (48_750, 48_750))),
                global_seen_coms=global_coms, fence_root=fence_root,
            )
            node.call("generatetoaddress", 1, node.addr)
            obs4 = observe_dual_vaults(node, genesis, ftx4, va4, vb4)
            q4 = oracles.quorum(t4.message("ALL_A"), (0, 1, 2))
            cet4_raw, meta4 = authorize_and_sign_cet(
                custody=cust4, outcome="ALL_A", approvals=q4, observation=obs4,
                va=va4, vb=vb4, ssec=ssec4, verifier=args.verifier,
            )
            # Must have ONLY 1 payout output (48,750 -> A) + 1 OP_RETURN nonce (zero-valued B output omitted!)
            assert len(parse_tx(cet4_raw).outputs) == 2
            mined_cet4 = mine_and_verify_tx(node, cet4_raw)
            cur_h = node.call("getblockcount")
            node.call("generatetoaddress", t4.expiry - cur_h, node.addr)
            ref4a_raw, _ = sign_independent_owner_refund(
                custody=cust4, owner="A", vault=va4, contrib_sec=ca4, dest_spk=t4.script_a, verifier=args.verifier
            )
            mined_ref4a = mine_and_verify_tx(node, ref4a_raw)
            assert mined_cet4["outputs"][0]["sats"] + mined_ref4a["outputs"][0]["sats"] == 97_500

            # Live Core per-output dust check: parent payout (97,171, 329) has nonzero B change = 329 sat (< 330 P2WSH dust)
            dust_terms_rejected = False
            try:
                nt.decompose(nt.Terms(50_000, 50_000, 1_250, 1_250), (97_171, 329), dust_floor=P2WSH_DUST_FLOOR_SATS)
            except ValueError:
                dust_terms_rejected = True
            assert dust_terms_rejected

            # Empirically verify Core 31.1 rejects 329-sat P2WSH output with 'dust' and accepts 330-sat P2WSH output!
            # Use two fresh wallet-funded P2WSH relay checks (never reusing any PQSB pool!)
            dst_a_addr = node.call("decodescript", t4.script_a.hex())["address"]
            dst_b_addr = node.call("decodescript", t4.script_b.hex())["address"]
            u_src = node.call("listunspent")[0]
            raw_329 = node.call("createrawtransaction", [{"txid": u_src["txid"], "vout": u_src["vout"]}], [{dst_a_addr: btc_str(sats(u_src["amount"]) - 2_000 - 329)}, {dst_b_addr: btc_str(329)}])
            sig_329 = node.call("signrawtransactionwithwallet", raw_329)["hex"]
            tma_329 = node.call("testmempoolaccept", [sig_329])[0]
            assert tma_329["allowed"] is False and tma_329["reject-reason"] == "dust"

            raw_330 = node.call("createrawtransaction", [{"txid": u_src["txid"], "vout": u_src["vout"]}], [{dst_a_addr: btc_str(sats(u_src["amount"]) - 2_000 - 330)}, {dst_b_addr: btc_str(330)}])
            sig_330 = node.call("signrawtransactionwithwallet", raw_330)["hex"]
            tma_330 = node.call("testmempoolaccept", [sig_330])[0]
            assert tma_330["allowed"] is True

            # Also test minimum Core relay fee boundary on a 1-output single-input tx (~1,445 vB):
            # 1,250 sats (~0.865 sat/vB) passed Core 31.1 default 0.1 sat/vB; verify 140 sats (< 0.1 sat/vB) fails!
            raw_lowfee = node.call("createrawtransaction", [{"txid": u_src["txid"], "vout": u_src["vout"]}], [{dst_a_addr: btc_str(sats(u_src["amount"]) - 10)}])
            sig_lowfee = node.call("signrawtransactionwithwallet", raw_lowfee)["hex"]
            tma_lowfee = node.call("testmempoolaccept", [sig_lowfee])[0]
            assert tma_lowfee["allowed"] is False and "min relay fee" in tma_lowfee["reject-reason"]

            scenarios["scenario_4_endpoint_zero_omission_and_core_dust_policy"] = {
                "passed": True,
                "funding_txid": ftx4,
                "endpoint_payout": [97_500, 0],
                "zero_output_omitted_payout_count": 1,
                "endpoint_cet_1out": {**mined_cet4, "meta": meta4["cet"]},
                "winner_A_refund": mined_ref4a,
                "total_received_A_sats": 97_500,
                "per_output_dust_check": {
                    "decompose_rejects_329_sat_under_330_floor": dust_terms_rejected,
                    "core_329_sat_p2wsh_rejected_reason": tma_329["reject-reason"],
                    "core_330_sat_p2wsh_accepted": tma_330["allowed"],
                    "core_minrelayfee_reject_reason": tma_lowfee["reject-reason"],
                },
            }
            size_measurements.append({
                "architecture": "altstack", "layout": "74/8/6", "kind": "single_input_cet_1out_endpoint",
                "script_ops": va4.counted_ops, "script_bytes": len(va4.script),
                "vsize": mined_cet4["vsize"], "weight": mined_cet4["weight"], "raw_bytes": mined_cet4["raw_bytes"],
                "fee_sats": mined_cet4["fee_sats"], "feerate_sat_vb": mined_cet4["feerate_sat_vb"],
                "witness_items": meta4["cet"]["witness_items"],
                "search_trials": meta4["cet"]["search"]["trials"],
                "search_seconds": meta4["cet"]["search"]["search_seconds"],
            })
            print(
                f"  OK Scenario 4: 1-out Endpoint CET={mined_cet4['vsize']} vB (zero B output omitted), "
                f"Core dust: 329 sat -> '{tma_329['reject-reason']}', 330 sat -> allowed",
                flush=True,
            )

            # ------------------------------------------------------------------
            # SCENARIO 5: Settlement Signer Crash Mid-Claim -> Both Owners Independently Refund
            # ------------------------------------------------------------------
            print("\n=== [Scenario 5] Settlement Signer Crash Mid-Claim -> Contract Fence Burned, Refunds Unclaimed ===", flush=True)
            total_contracts += 1
            t5, cust5, va5, vb5, ssec5, ca5, cb5, ftx5, _, _ = create_contract_bundle(
                node=node, genesis=genesis, oracles=oracles, label="s5_signer_crash",
                global_seen_coms=global_coms, fence_root=fence_root,
            )
            node.call("generatetoaddress", 1, node.addr)
            obs5 = observe_dual_vaults(node, genesis, ftx5, va5, vb5)
            q5_a = oracles.quorum(t5.message("A"), (0, 1, 2))
            q5_b = oracles.quorum(t5.message("B"), (1, 2, 3))

            crash_caught = False
            try:
                def _crashing(_p: bytes, _m: dict[str, Any]) -> bytes:
                    raise RuntimeError("Simulated mid-signing settlement crash after contract fence claim")
                cust5.authorize_settlement("A", q5_a, obs5, _crashing, lambda _p, _a, _m: True)
            except RuntimeError:
                crash_caught = True
            assert crash_caught

            # Burned contract fence blocks retry A, rival B on Pool A, and release without artifact
            retry_a_refused = rival_b_refused = release_refused = False
            try:
                cust5.authorize_settlement("A", q5_a, obs5, lambda _p, _m: b"", lambda _p, _a, _m: True)
            except CustodyError:
                retry_a_refused = True
            try:
                cust5.authorize_settlement("B", q5_b, obs5, lambda _p, _m: b"", lambda _p, _a, _m: True)
            except CustodyError:
                rival_b_refused = True
            try:
                cust5.replay_settlement()
            except CustodyError:
                release_refused = True
            assert retry_a_refused and rival_b_refused and release_refused

            fs5_crash = cust5.fence_statuses()
            assert fs5_crash["contract_settlement"]["claimed"] is True and fs5_crash["contract_settlement"]["artifact_sha256"] is None
            assert fs5_crash["refund_A"]["claimed"] is False and fs5_crash["refund_B"]["claimed"] is False

            cur_h = node.call("getblockcount")
            node.call("generatetoaddress", t5.expiry - cur_h, node.addr)
            ref5b_raw, _ = sign_independent_owner_refund(custody=cust5, owner="B", vault=vb5, contrib_sec=cb5, dest_spk=t5.script_b, verifier=args.verifier)
            ref5a_raw, _ = sign_independent_owner_refund(custody=cust5, owner="A", vault=va5, contrib_sec=ca5, dest_spk=t5.script_a, verifier=args.verifier)
            mined_5b = mine_and_verify_tx(node, ref5b_raw)
            mined_5a = mine_and_verify_tx(node, ref5a_raw)

            scenarios["scenario_5_signer_crash_isolation"] = {
                "passed": True,
                "funding_txid": ftx5,
                "crash_burned_contract_fence": True,
                "retry_A_refused": retry_a_refused,
                "rival_B_across_pool_A_refused": rival_b_refused,
                "release_without_artifact_refused": release_refused,
                "both_refund_fences_unclaimed_after_crash": True,
                "refund_B_mined": mined_5b,
                "refund_A_mined": mined_5a,
            }
            print("  OK Scenario 5: Crash burned contract fence, left both refund fences untouched, B & A refunded cleanly", flush=True)

            # ------------------------------------------------------------------
            # SCENARIO 6A: Winner Refunds BEFORE Losing-Vault CET Confirms -> CET STILL Confirms!
            # ------------------------------------------------------------------
            print("\n=== [Scenario 6A] Winner Refunds BEFORE Transfer Confirms -> Losing-Vault CET Still Confirms ===", flush=True)
            total_contracts += 1
            t6a, cust6a, va6a, vb6a, ssec6a, ca6a, cb6a, ftx6a, _, _ = create_contract_bundle(
                node=node, genesis=genesis, oracles=oracles, label="s6a_winner_refund_first",
                global_seen_coms=global_coms, fence_root=fence_root,
            )
            node.call("generatetoaddress", 1, node.addr)
            obs6a = observe_dual_vaults(node, genesis, ftx6a, va6a, vb6a)
            cet6a_raw, _ = authorize_and_sign_cet(
                custody=cust6a, outcome="A", approvals=oracles.quorum(t6a.message("A")),
                observation=obs6a, va=va6a, vb=vb6a, ssec=ssec6a, verifier=args.verifier,
            )
            # Advance to expiry; WINNER A confirms Refund A FIRST!
            cur_h = node.call("getblockcount")
            node.call("generatetoaddress", t6a.expiry - cur_h, node.addr)
            ref6a_raw, _ = sign_independent_owner_refund(custody=cust6a, owner="A", vault=va6a, contrib_sec=ca6a, dest_spk=t6a.script_a, verifier=args.verifier)
            mined_ref6a = mine_and_verify_tx(node, ref6a_raw)
            assert node.call("gettxout", ftx6a, 0, False) is None
            # NOW broadcast cached Losing-Vault B CET -> MUST STILL BE ACCEPTED & MINED!
            mined_cet6a = mine_and_verify_tx(node, cet6a_raw)
            assert mined_cet6a["outputs"][0]["sats"] + mined_ref6a["outputs"][0]["sats"] == 90_000
            assert mined_cet6a["outputs"][1]["sats"] == 7_500

            scenarios["scenario_6a_winner_refund_before_transfer_cet_still_confirms"] = {
                "passed": True,
                "funding_txid": ftx6a,
                "winner_A_refund_confirmed_first": mined_ref6a,
                "losing_vault_B_cet_confirmed_after_winner_refund": mined_cet6a,
                "semantic_note": "Intentional difference from PQ-DLC-03: winner's confirmed refund does not invalidate losing-vault CET.",
            }
            print("  OK Scenario 6A: Winner A refunded first, cached Losing-Vault B CET still confirmed cleanly!", flush=True)

            # ------------------------------------------------------------------
            # SCENARIO 6B: Loser Refunds BEFORE Transfer Confirms -> Cancels Transfer ('missing-inputs')
            # ------------------------------------------------------------------
            print("\n=== [Scenario 6B] Loser Refunds BEFORE Transfer Confirms -> Cancels Transfer ===", flush=True)
            total_contracts += 1
            t6b, cust6b, va6b, vb6b, ssec6b, ca6b, cb6b, ftx6b, _, _ = create_contract_bundle(
                node=node, genesis=genesis, oracles=oracles, label="s6b_loser_refund_first",
                global_seen_coms=global_coms, fence_root=fence_root,
            )
            node.call("generatetoaddress", 1, node.addr)
            obs6b = observe_dual_vaults(node, genesis, ftx6b, va6b, vb6b)
            cet6b_raw, _ = authorize_and_sign_cet(
                custody=cust6b, outcome="A", approvals=oracles.quorum(t6b.message("A")),
                observation=obs6b, va=va6b, vb=vb6b, ssec=ssec6b, verifier=args.verifier,
            )
            assert node.call("testmempoolaccept", [cet6b_raw.hex()])[0]["allowed"] is True

            cur_h = node.call("getblockcount")
            node.call("generatetoaddress", t6b.expiry - cur_h, node.addr)
            # LOSER B confirms Refund B FIRST!
            ref6b_b_raw, _ = sign_independent_owner_refund(custody=cust6b, owner="B", vault=vb6b, contrib_sec=cb6b, dest_spk=t6b.script_b, verifier=args.verifier)
            mined_ref6b_b = mine_and_verify_tx(node, ref6b_b_raw)
            tma_6b_after = node.call("testmempoolaccept", [cet6b_raw.hex()])[0]
            assert tma_6b_after["allowed"] is False and tma_6b_after["reject-reason"] == "missing-inputs"
            # Winner A refunds Vault A independently
            ref6b_a_raw, _ = sign_independent_owner_refund(custody=cust6b, owner="A", vault=va6b, contrib_sec=ca6b, dest_spk=t6b.script_a, verifier=args.verifier)
            mined_ref6b_a = mine_and_verify_tx(node, ref6b_a_raw)

            scenarios["scenario_6b_loser_refund_before_transfer_cancels_cet"] = {
                "passed": True,
                "funding_txid": ftx6b,
                "cet_valid_before_loser_refund": True,
                "loser_B_refund_mined_first": mined_ref6b_b,
                "cached_cet_reject_reason": tma_6b_after["reject-reason"],
                "winner_A_subsequent_refund": mined_ref6b_a,
            }
            print("  OK Scenario 6B: Loser B refunded first -> cached CET rejected ('missing-inputs'), Winner A refunded baseline", flush=True)

            # ------------------------------------------------------------------
            # SCENARIO 6C: Post-Expiry Race Where Cached Losing-Vault CET Wins After Expiry
            # ------------------------------------------------------------------
            print("\n=== [Scenario 6C] Post-Expiry Race: Cached Losing-Vault CET Wins After Expiry ===", flush=True)
            total_contracts += 1
            t6c, cust6c, va6c, vb6c, ssec6c, ca6c, cb6c, ftx6c, _, _ = create_contract_bundle(
                node=node, genesis=genesis, oracles=oracles, label="s6c_post_expiry_cet_wins",
                global_seen_coms=global_coms, fence_root=fence_root,
            )
            node.call("generatetoaddress", 1, node.addr)
            obs6c = observe_dual_vaults(node, genesis, ftx6c, va6c, vb6c)
            cet6c_raw, _ = authorize_and_sign_cet(
                custody=cust6c, outcome="B", approvals=oracles.quorum(t6c.message("B"), (0, 2, 3)),
                observation=obs6c, va=va6c, vb=vb6c, ssec=ssec6c, verifier=args.verifier,
            )
            # Advance PAST expiry (expiry + 2)
            cur_h = node.call("getblockcount")
            node.call("generatetoaddress", (t6c.expiry + 2) - cur_h, node.addr)
            bcast_h = node.call("getblockcount")
            assert bcast_h > t6c.expiry
            mined_cet6c = mine_and_verify_tx(node, cet6c_raw)
            # Loser A's subsequent refund rejected ('missing-inputs'); Winner B refunds cleanly
            ref6c_a_raw, _ = sign_independent_owner_refund(custody=cust6c, owner="A", vault=va6c, contrib_sec=ca6c, dest_spk=t6c.script_a, verifier=args.verifier)
            tma_6c_ref = node.call("testmempoolaccept", [ref6c_a_raw.hex()])[0]
            assert tma_6c_ref["allowed"] is False and tma_6c_ref["reject-reason"] == "missing-inputs"
            ref6c_b_raw, _ = sign_independent_owner_refund(custody=cust6c, owner="B", vault=vb6c, contrib_sec=cb6c, dest_spk=t6c.script_b, verifier=args.verifier)
            mined_ref6c_b = mine_and_verify_tx(node, ref6c_b_raw)

            scenarios["scenario_6c_post_expiry_cet_race_wins"] = {
                "passed": True,
                "funding_txid": ftx6c,
                "expiry_height": t6c.expiry,
                "broadcast_height": bcast_h,
                "cached_cet_mined_after_expiry": mined_cet6c,
                "loser_A_subsequent_refund_reject_reason": tma_6c_ref["reject-reason"],
                "winner_B_refund_mined": mined_ref6c_b,
            }
            print(f"  OK Scenario 6C: Cached CET mined at height {bcast_h} > expiry {t6c.expiry}; Loser A refund rejected", flush=True)

            # ------------------------------------------------------------------
            # SCENARIO 7: Chain Reorg + Identical-Byte Replay (0 extra signer calls)
            # ------------------------------------------------------------------
            print("\n=== [Scenario 7] Chain Reorg + Byte-Identical Replay ===", flush=True)
            total_contracts += 1
            t7, cust7, va7, vb7, ssec7, ca7, cb7, ftx7, _, _ = create_contract_bundle(
                node=node, genesis=genesis, oracles=oracles, label="s7_reorg_replay",
                global_seen_coms=global_coms, fence_root=fence_root,
            )
            node.call("generatetoaddress", 1, node.addr)
            obs7 = observe_dual_vaults(node, genesis, ftx7, va7, vb7)
            q7_a = oracles.quorum(t7.message("A"), (0, 1, 2))
            q7_b = oracles.quorum(t7.message("B"), (1, 2, 3))
            cet7_raw, meta7 = authorize_and_sign_cet(
                custody=cust7, outcome="A", approvals=q7_a, observation=obs7,
                va=va7, vb=vb7, ssec=ssec7, verifier=args.verifier,
            )
            mined_cet7_orig = mine_and_verify_tx(node, cet7_raw)
            assert node.call("gettxout", ftx7, 1, False) is None

            # Reorg out the block containing cet7_raw; clear mempool by mining 2 empty blocks on competing fork
            node.call("invalidateblock", mined_cet7_orig["block"])
            # Wait: invalidateblock puts cet7 back in mempool; generateblock with empty tx list creates 2 empty competing blocks
            empty1 = node.call("generateblock", node.addr, [])["hash"]
            empty2 = node.call("generateblock", node.addr, [])["hash"]
            assert node.call("gettxout", ftx7, 1, False) is not None  # Vault B reopened on-chain!

            # Fence MUST still refuse re-signing A OR switching to rival B across Pool A!
            resign_a_refused = switch_b_refused = False
            obs7_reorg = observe_dual_vaults(node, genesis, ftx7, va7, vb7)
            try:
                cust7.authorize_settlement("A", q7_a, replace(obs7_reorg, height=t7.maturity), lambda _p, _m: b"", lambda _p, _a, _m: True)
            except CustodyError:
                resign_a_refused = True
            try:
                cust7.authorize_settlement("B", q7_b, replace(obs7_reorg, height=t7.maturity), lambda _p, _m: b"", lambda _p, _a, _m: True)
            except CustodyError:
                switch_b_refused = True
            assert resign_a_refused and switch_b_refused

            # Replay exact byte-identical cached CET (0 additional signer calls) and re-mine!
            replayed_raw = cust7.replay_settlement("broadcaster")
            assert replayed_raw == cet7_raw
            # Tx may already be in mempool after invalidateblock; sendrawtransaction or mine directly
            in_mp = mined_cet7_orig["txid"] in node.call("getrawmempool")
            if not in_mp:
                assert node.call("testmempoolaccept", [replayed_raw.hex()])[0]["allowed"] is True
                node.call("sendrawtransaction", replayed_raw.hex())
            remined_blk = node.call("generatetoaddress", 1, node.addr)[0]
            remined_info = node.call("getrawtransaction", mined_cet7_orig["txid"], True, remined_blk)
            assert remined_info["confirmations"] == 1 and remined_blk != mined_cet7_orig["block"]

            scenarios["scenario_7_reorg_and_identical_byte_replay"] = {
                "passed": True,
                "funding_txid": ftx7,
                "cet_txid": mined_cet7_orig["txid"],
                "artifact_sha256": custody_digest(cet7_raw),
                "original_block": mined_cet7_orig["block"],
                "reorg_empty_blocks": [empty1, empty2],
                "vault_B_reopened_after_reorg": True,
                "fence_refused_resign_A": resign_a_refused,
                "fence_refused_rival_B": switch_b_refused,
                "replayed_bytes_identical": True,
                "remined_block": remined_blk,
                "confirmations_after_replay": remined_info["confirmations"],
                "signer_calls_total": meta7["signer_calls"],
            }
            print(f"  OK Scenario 7 (Reorg+Replay): Vault B reopened, fence blocked re-sign/rival, identical CET re-mined ({remined_blk[:16]}..)", flush=True)

            # ------------------------------------------------------------------
            # SCENARIO 8: front_cosig (67/9/4, 201 ops, 3,177 B, D=(59,)*9) Size & Cost Measurements
            # ------------------------------------------------------------------
            print("\n=== [Scenario 8] front_cosig (67/9/4, D=(59,)*9) Live Measurements (2-out CET, 1-out CET, Refund) ===", flush=True)
            total_contracts += 1
            t8, cust8, va8, vb8, ssec8, ca8, cb8, ftx8, _, _ = create_contract_bundle(
                node=node, genesis=genesis, oracles=oracles, label="s8_front_cosig_2out",
                n_pool=67, h=9, c=4, cutoff=120, limits=(59,) * 9, architecture="front_cosig",
                global_seen_coms=global_coms, fence_root=fence_root,
            )
            node.call("generatetoaddress", 1, node.addr)
            obs8 = observe_dual_vaults(node, genesis, ftx8, va8, vb8)
            cet8_raw, meta8 = authorize_and_sign_cet(
                custody=cust8, outcome="A", approvals=oracles.quorum(t8.message("A")),
                observation=obs8, va=va8, vb=vb8, ssec=ssec8, verifier=args.verifier,
            )
            mined_cet8 = mine_and_verify_tx(node, cet8_raw)
            cur_h = node.call("getblockcount")
            node.call("generatetoaddress", t8.expiry - cur_h, node.addr)
            ref8_raw, ref8_meta = sign_independent_owner_refund(
                custody=cust8, owner="A", vault=va8, contrib_sec=ca8, dest_spk=t8.script_a, verifier=args.verifier
            )
            mined_ref8 = mine_and_verify_tx(node, ref8_raw)

            # Also measure front_cosig 1-output endpoint CET
            total_contracts += 1
            t8e, cust8e, va8e, vb8e, ssec8e, ca8e, cb8e, ftx8e, _, _ = create_contract_bundle(
                node=node, genesis=genesis, oracles=oracles, label="s8e_front_cosig_1out",
                n_pool=67, h=9, c=4, cutoff=120, limits=(59,) * 9, architecture="front_cosig",
                outcomes=(("ALL_A", (97_500, 0)), ("ALL_B", (0, 97_500)), ("N", (48_750, 48_750))),
                global_seen_coms=global_coms, fence_root=fence_root,
            )
            node.call("generatetoaddress", 1, node.addr)
            obs8e = observe_dual_vaults(node, genesis, ftx8e, va8e, vb8e)
            cet8e_raw, meta8e = authorize_and_sign_cet(
                custody=cust8e, outcome="ALL_A", approvals=oracles.quorum(t8e.message("ALL_A")),
                observation=obs8e, va=va8e, vb=vb8e, ssec=ssec8e, verifier=args.verifier,
            )
            mined_cet8e = mine_and_verify_tx(node, cet8e_raw)

            scenarios["scenario_8_front_cosig_67_9_4_measurements"] = {
                "passed": True,
                "architecture": "front_cosig",
                "profile": "reduced_work_smoke_67_9_4_D59x9_NOT_production_security",
                "script_ops": va8.counted_ops,
                "script_bytes": len(va8.script),
                "cet_2out": {**mined_cet8, "meta": meta8["cet"]},
                "cet_1out_endpoint": {**mined_cet8e, "meta": meta8e["cet"]},
                "refund_A": {**mined_ref8, "meta": ref8_meta},
                "combined_2out_plus_refund_vB": mined_cet8["vsize"] + mined_ref8["vsize"],
                "combined_1out_plus_refund_vB": mined_cet8e["vsize"] + mined_ref8["vsize"],
            }
            size_measurements.extend([
                {
                    "architecture": "front_cosig", "layout": "67/9/4", "kind": "single_input_cet_2out",
                    "script_ops": va8.counted_ops, "script_bytes": len(va8.script),
                    "vsize": mined_cet8["vsize"], "weight": mined_cet8["weight"], "raw_bytes": mined_cet8["raw_bytes"],
                    "fee_sats": mined_cet8["fee_sats"], "feerate_sat_vb": mined_cet8["feerate_sat_vb"],
                    "witness_items": meta8["cet"]["witness_items"],
                    "search_trials": meta8["cet"]["search"]["trials"],
                    "search_seconds": meta8["cet"]["search"]["search_seconds"],
                },
                {
                    "architecture": "front_cosig", "layout": "67/9/4", "kind": "single_input_cet_1out_endpoint",
                    "script_ops": va8e.counted_ops, "script_bytes": len(va8e.script),
                    "vsize": mined_cet8e["vsize"], "weight": mined_cet8e["weight"], "raw_bytes": mined_cet8e["raw_bytes"],
                    "fee_sats": mined_cet8e["fee_sats"], "feerate_sat_vb": mined_cet8e["feerate_sat_vb"],
                    "witness_items": meta8e["cet"]["witness_items"],
                    "search_trials": meta8e["cet"]["search"]["trials"],
                    "search_seconds": meta8e["cet"]["search"]["search_seconds"],
                },
                {
                    "architecture": "front_cosig", "layout": "67/9/4", "kind": "independent_owner_refund",
                    "script_ops": va8.counted_ops, "script_bytes": len(va8.script),
                    "vsize": mined_ref8["vsize"], "weight": mined_ref8["weight"], "raw_bytes": mined_ref8["raw_bytes"],
                    "fee_sats": mined_ref8["fee_sats"], "feerate_sat_vb": mined_ref8["feerate_sat_vb"],
                    "witness_items": ref8_meta["witness_items"],
                    "search_trials": ref8_meta["search"]["trials"],
                    "search_seconds": ref8_meta["search"]["search_seconds"],
                },
            ])
            print(
                f"  OK Scenario 8 (front_cosig 67/9/4): 2-out CET={mined_cet8['vsize']} vB "
                f"({meta8['cet']['search']['trials']} trials/{meta8['cet']['search']['search_seconds']:.4f}s), "
                f"1-out CET={mined_cet8e['vsize']} vB, Refund={mined_ref8['vsize']} vB, "
                f"combined(2out+ref)={mined_cet8['vsize']+mined_ref8['vsize']} vB",
                flush=True,
            )

            # Compare directly against PQ-DLC-03 measured two-input sizes & CPU smoke costs
            dlc03_path = RESEARCH / "pq_dlc_03" / "receipts" / "regtest_split_collateral.json"
            dlc03 = json.loads(dlc03_path.read_text(encoding="utf-8"))
            dlc03_map = {(m["architecture"], m["kind"]): m for m in dlc03["measured_transaction_sizes_and_costs"]}
            dlc04_map = {(m["architecture"], m["kind"]): m for m in size_measurements}

            comparison_vs_pq_dlc_03 = {}
            for arch in ("altstack", "front_cosig"):
                c3 = dlc03_map[(arch, "atomic_two_input_cet")]
                r3 = dlc03_map[(arch, "independent_owner_refund")]
                c4_2 = dlc04_map[(arch, "single_input_cet_2out")]
                c4_1 = dlc04_map[(arch, "single_input_cet_1out_endpoint")]
                r4 = dlc04_map[(arch, "independent_owner_refund")]
                comb_2 = c4_2["vsize"] + r4["vsize"]
                comb_1 = c4_1["vsize"] + r4["vsize"]
                comparison_vs_pq_dlc_03[arch] = {
                    "pq_dlc_03_two_input_cet_vB": c3["vsize"],
                    "pq_dlc_03_two_input_cet_trials": c3["search_trials"],
                    "pq_dlc_03_two_input_cet_seconds": c3["search_seconds"],
                    "pq_dlc_04_single_input_cet_2out_vB": c4_2["vsize"],
                    "pq_dlc_04_single_input_cet_1out_vB": c4_1["vsize"],
                    "pq_dlc_04_winner_refund_vB": r4["vsize"],
                    "pq_dlc_04_total_blockspace_2out_plus_refund_vB": comb_2,
                    "pq_dlc_04_total_blockspace_1out_plus_refund_vB": comb_1,
                    "blockspace_delta_2out_vs_dlc03_vB": comb_2 - c3["vsize"],
                    "blockspace_delta_1out_vs_dlc03_vB": comb_1 - c3["vsize"],
                    "pq_dlc_04_single_input_cet_2out_trials": c4_2["search_trials"],
                    "pq_dlc_04_single_input_cet_2out_seconds": c4_2["search_seconds"],
                    "smoke_trial_reduction_factor_cet_only": round(c3["search_trials"] / max(1, c4_2["search_trials"]), 1),
                    "smoke_trial_reduction_factor_cet_plus_refund": round(c3["search_trials"] / max(1, c4_2["search_trials"] + r4["search_trials"]), 1),
                }

            elapsed = time.perf_counter() - t_start
            receipt = {
                "schema": "shz-pq-dlc-04/regtest-net-transfer/v1",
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
                "oracle_keygen_seconds": oracles.keygen_seconds,
                "oracle_public_keys_der_hex": [k.hex() for k in oracles.pub_keys],
                "host": {"platform": platform.platform(), "python": platform.python_version(), "logical_cpus": os.cpu_count()},
                "security_scope_disclaimer": (
                    "Reduced-work smoke limits (D=(59,)*8 for altstack 74/8/6 and D=(59,)*9 for front_cosig 67/9/4) "
                    "on full 201-opcode PQ-DLC-02 shared-verifier scripts with ordinary SIGHASH_ALL. Validates exact "
                    "consensus/policy mechanics, 3-of-4 SLH-DSA oracle approvals, fee/dust conservation, sizes, and "
                    "contract-wide decision fence ONLY — NOT production security parameters. Trusted settlement service "
                    "(not a trustless DLC). Production custody disabled; ACP 0x81 never used."
                ),
                "pool_hygiene": {
                    "total_contracts": total_contracts,
                    "total_fresh_disjoint_pools": total_contracts * 4,
                    "total_distinct_commitments": len(global_coms),
                    "multiple_disclosures_from_any_pool": False,
                    "acp_0x81_used": False,
                    "production_custody_enabled": False,
                },
                "measured_transaction_sizes_and_costs": size_measurements,
                "comparison_vs_pq_dlc_03": comparison_vs_pq_dlc_03,
                "scenarios": scenarios,
                "all_passed": all(s["passed"] for s in scenarios.values()),
            }
            args.receipt.parent.mkdir(parents=True, exist_ok=True)
            args.receipt.write_text(json.dumps(receipt, indent=2, sort_keys=True) + "\n", encoding="utf-8")
            print(f"\n=== ALL {len(scenarios)} PQ-DLC-04 REGTEST SCENARIOS PASSED in {elapsed:.2f}s ===", flush=True)
            print(f"Wrote {args.receipt}", flush=True)
        finally:
            node.stop()


if __name__ == "__main__":
    main()
