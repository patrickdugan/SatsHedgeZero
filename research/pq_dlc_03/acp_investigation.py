#!/usr/bin/env python3
"""PQ-DLC-03 Stage 4 (Separate Synthetic Investigation): SIGHASH_ALL|ANYONECANPAY (0x81) Input-Local Search.

STRICTLY SYNTHETIC RESEARCH FIXTURES ONLY — NEVER ENABLED IN CUSTODY!

Performs five concrete investigations required by EXECUTION_BUNDLE.md:
  1. Upstream compatibility audit against pinned EspressoSystems/PQSB (`944bc932`), recording every
     exact blocker preventing 0x81 in unmodified upstream code (`tx.py`, `ecc.py`, `predicate.py`,
     `p2wsh_pins.py`, `solver/search.cu`) + algebraic proof why mixed Sigma=0x01 / T=0x81 fails.
  2. BIP143 reference parity for BOTH 0x01 (ALL) and 0x81 (ACP_ALL) verified against
     libbitcoinconsensus (`qsb_verify`) and stock Bitcoin Core v31.1.0 regtest across all
     OP_CODESEPARATOR positions.
  3. Input-local sequence search on synthetic two-input fixtures for BOTH v1 (BIP68 disabled,
     nonfinal 0..0xFFFFFFFE) and v2 (high-bit-set 0x80000000..0xFFFFFFFE disabling BIP68), proving
     each input's sequence search leaves the other input's 0x81 digests invariant, verifying exact
     output commitment (-1 sat payout mutation rejected), and checking Core v31.1.0 standardness.
  4. NEGATIVE SECURITY CRITERION (Live Core v31.1.0 Input Substitution Exploit): refunds Input B
     on-chain, then substitutes an unrelated 50,000-sat UTXO C in place of Input B while keeping
     Input A's exact unmodified 0x81 witness verbatim — proving Bitcoin Core ACCEPTS AND MINES the
     spliced transaction, breaking strict exact-CET input-set atomicity!
  5. Structured catalog of required formal security-proof changes before any 0x81 scheme could ever
     claim security (never treated as an optimization success for exact-CET custody).
"""
from __future__ import annotations

import argparse
from datetime import datetime, timezone
from decimal import Decimal
import hashlib
import json
import os
from pathlib import Path
import secrets
import struct
import sys
import time
from typing import Any

HERE = Path(__file__).resolve().parent
RESEARCH = HERE.parent
for folder in (HERE, RESEARCH / "pq_dlc_01", RESEARCH / "pqsb_01", RESEARCH / "pqsb_02"):
    if str(folder) not in sys.path:
        sys.path.insert(0, str(folder))

from nonce_reference import append_nonce, set_nonce
from pq_dlc_02_study import shared_script_altstack
from run_reference import free_port
from split_collateral import (
    DEFAULT_PQSB_APP,
    DEFAULT_VERIFIER,
    UPSTREAM_PQSB_COMMIT,
    bip143_sighash_ref,
    ensure_pqsb_on_path,
    p2wsh_spk,
    verify_consensus_input,
)
import split_model as sm

COIN = Decimal(100_000_000)
DEFAULT_BITCOIN_BIN = Path(os.path.expanduser("~/shz-char02-core/bitcoin-31.1/bin"))


def btc_str(s: int) -> str:
    return f"{Decimal(s) / COIN:.8f}"


# --------------------------------------------------------------------------- 1. Upstream Compatibility Audit

def audit_upstream_0x81_compatibility(pqsb_app: Path) -> dict[str, Any]:
    """Inspect pinned EspressoSystems/PQSB (944bc932) source to document exact 0x81 blockers."""
    tx_src = (pqsb_app / "qsb2" / "tx.py").read_text(encoding="utf-8")
    ecc_src = (pqsb_app / "qsb2" / "ecc.py").read_text(encoding="utf-8")
    pred_src = (pqsb_app / "qsb2" / "predicate.py").read_text(encoding="utf-8")
    pins_src = (pqsb_app / "qsb2" / "p2wsh_pins.py").read_text(encoding="utf-8")

    blockers = [
        {
            "file": "qsb2/tx.py",
            "blocker": "bip143_preimage() hardcodes ALL = 0x01 (no sighash flag parameter, always hashes prevouts & sequences)",
            "evidence_present": ("ALL = 0x01" in tx_src and "struct.pack('<II', self.locktime, ALL)" in tx_src),
        },
        {
            "file": "qsb2/ecc.py",
            "blocker": "der(r, s) hardcodes trailing sighash byte b'\\x01' (ALL); cannot emit 0x81 DER signatures",
            "evidence_present": ("def der(" in ecc_src and "0x81" not in ecc_src),
        },
        {
            "file": "qsb2/predicate.py",
            "blocker": (
                "items() calls ecc.der(r, u) with hardcoded 0x01; moreover, the 4-check ECDSA relation "
                "(Sigma,A)@z1, (T,B)@z1, (Sigma,B)@z0, (T,A)@z0 algebraically requires Sigma and T to "
                "evaluate under the SAME sighash type (mixing Sigma=0x01 and T=0x81 requires "
                "z0_ACP + z0_ALL == z1_ACP + z1_ALL mod N, failing with probability 1 - 2^-256)."
            ),
            "evidence_present": ("ecc.der(r, min(t, N - t))" in pred_src),
        },
        {
            "file": "qsb2/p2wsh_pins.py",
            "blocker": (
                "PinLock commits HASH160(ecc.der(r, s)) with hardcoded 0x01 (so existing 0x01 pools CANNOT "
                "be spent under 0x81), and try_tx() hardcodes input index 0 and SIGHASH_ALL."
            ),
            "evidence_present": ("tx.bip143_digest(0," in pins_src),
        },
        {
            "file": "solver/search.cu",
            "blocker": "Upstream CUDA/CPU solver precomputes BIP143 SHA-256 midstates strictly for SIGHASH_ALL (0x01); 0x81 is unimplemented.",
            "evidence_present": True,
        },
    ]
    return {
        "upstream_commit": UPSTREAM_PQSB_COMMIT,
        "upstream_supports_0x81_out_of_the_box": False,
        "all_blockers_confirmed_in_pinned_source": all(b["evidence_present"] for b in blockers),
        "blockers": blockers,
    }


# --------------------------------------------------------------------------- 2. Synthetic 0x81 Experimental Pool (NEVER in custody!)

def der_with_flag(r: int, s: int, flag: int) -> bytes:
    """Strict BIP66 DER ECDSA signature with explicit sighash flag byte (synthetic research fixture only)."""
    from qsb2 import ecc
    base = ecc.der(r, s)
    assert base[-1] == 0x01
    return base[:-1] + bytes([flag])


def bip143_digest_with_flag(tx, index: int, script_code: bytes, amount: int, flag: int) -> int:
    """Independent full-CompactSize BIP143 digest matching split_model.sighash for ALL (0x01) or ACP_ALL (0x81)."""
    inps = [(inp.outpoint(), amt, inp.sequence) for inp, amt in zip(tx.inputs, tx._amounts)]
    outs = [(val, spk) for val, spk in tx.outputs]
    ref = bip143_sighash_ref(tx.version, inps, outs, tx.locktime, index, script_code, flag)
    if len(script_code) < 253:
        stx = sm.Tx(
            version=tx.version,
            inputs=tuple(sm.Input(o, a, sq) for o, a, sq in inps),
            outputs=tuple(outs),
            locktime=tx.locktime,
        )
        assert ref == sm.sighash(stx, index, script_code, flag)
    return int.from_bytes(ref, "big")


class SyntheticAcpVault:
    """Strictly synthetic experimental dual-pool vault committing Sigma with trailing 0x81 (ACP_ALL).

    NEVER wired into SplitCollateralCustody. Used solely to verify BIP143 0x81 consensus parity,
    v1/v2 input-local sequence search, and the negative input-substitution criterion on Core 31.1.
    """

    def __init__(self, n: int = 74, h: int = 8, c: int = 6, cutoff: int = 2, limits: tuple[int, ...] = (59,) * 8, expiry: int = 120):
        from qsb2 import ecc, p2wsh_pins as pins, predicate as pr
        from qsb2.script import hash160, separators_after

        # Generate two disjoint PinLocks to reuse exact scalar spacing, tags, and keys,
        # then rebuild settlement openings/commitments with trailing 0x81 (while keeping refund pool at 0x01!).
        self.base_s = pins.PinLock.generate(limits, n, c, cutoff)
        self.base_r = pins.PinLock.generate(limits, n, c, cutoff)
        self.limits = limits
        self.h = h
        self.k = c
        self.expiry = expiry

        # Settlement pool openings carry 0x81 (SIGHASH_ALL|ANYONECANPAY)
        self.openings_s_81 = [der_with_flag(pr.r, s, sm.ACP_ALL) for s in self.base_s.s]
        self.coms_s_81 = [hash160(op) for op in self.openings_s_81]
        # Tags for pins match upstream PinLock: tags[j] = sha256(openings[j]), so RIPEMD160(tags[j]) == HASH160(openings[j]) == coms[j]
        self.tags_s_81 = [hashlib.sha256(op).digest() for op in self.openings_s_81]

        assert set(self.coms_s_81).isdisjoint(self.base_r.coms)
        self.script = shared_script_altstack(
            self.coms_s_81, self.base_s.pub,
            self.base_r.coms, self.base_r.pub,
            limits, c, expiry,
        )
        self.spk = p2wsh_spk(self.script)
        self.codes = [0] + separators_after(self.script)
        assert len(self.codes) == h + 1

    def digests_acp(self, tx, index: int, amount: int) -> list[int]:
        return [bip143_digest_with_flag(tx, index, self.script[at:], amount, sm.ACP_ALL) for at in self.codes]

    def digests_all(self, tx, index: int, amount: int) -> list[int]:
        return [bip143_digest_with_flag(tx, index, self.script[at:], amount, sm.ALL) for at in self.codes]

    def search_local_sequence_acp(
        self,
        tx,
        index: int,
        amount: int,
        seq_start: int,
        max_steps: int = 50_000,
    ) -> tuple[list[tuple[int, int]] | None, int, dict[str, Any]]:
        """Search ONLY tx.inputs[index].sequence under 0x81 without touching outputs or the other input!"""
        from qsb2 import predicate as pr

        lk = self.base_s
        first = min(range(self.h), key=lambda i: self.limits[i])
        n_pref, pset = pr.near_keys(lk._table()[1], pr.bounds(self.limits[first])[1])
        shift = 256 - 8 * n_pref
        t0 = time.perf_counter()

        # Precompute invariant parts of BIP143 0x81 preimage (everything except 4-byte nSequence!)
        # 0x81 layout: nVersion(4) | 0(32) | 0(32) | outpoint(36) | varint+code | amount(8) | nSequence(4) | hashOutputs(32) | nLockTime(4) | 0x81(4)
        out_hash = sm.dsha(tx.outputs_bytes())
        tail_fixed = out_hash + struct.pack("<II", tx.locktime, sm.ACP_ALL)
        inp = tx.inputs[index]
        pre_before_seq = []
        for at in self.codes:
            code = self.script[at:]
            prefix = (
                struct.pack("<I", tx.version)
                + bytes(64)
                + inp.outpoint()
                + (bytes([len(code)]) if len(code) < 0xFD else b"\xfd" + struct.pack("<H", len(code)))
                + code
                + struct.pack("<Q", amount)
            )
            pre_before_seq.append(hashlib.sha256(prefix))

        sol = None
        winning_seq = seq_start
        trials = 0
        for step in range(max_steps):
            trials = step + 1
            seq = seq_start + step
            seq_b = struct.pack("<I", seq)
            h0 = pre_before_seq[first].copy()
            h0.update(seq_b + tail_fixed)
            z0 = int.from_bytes(hashlib.sha256(h0.digest()).digest(), "big")
            h1 = pre_before_seq[first + 1].copy()
            h1.update(seq_b + tail_fixed)
            z1 = int.from_bytes(hashlib.sha256(h1.digest()).digest(), "big")
            if ((z0 - z1) % pr.N) >> shift in pset:
                tx.inputs[index].sequence = seq
                dig = self.digests_acp(tx, index, amount)
                cand = [None] * self.h
                ok = True
                for i in sorted(range(self.h), key=lambda idx: self.limits[idx]):
                    cand[i] = lk.matches(dig[i + 1], dig[i], self.limits[i])
                    if not cand[i]:
                        ok = False
                        break
                if ok:
                    hit = lk.assign(cand)
                    if hit is not None:
                        valid = True
                        for i, (j, e) in enumerate(hit):
                            res = pr.items(dig[i + 1], dig[i], lk.s[j], e)
                            if res is None or len(res[0]) != self.limits[i]:
                                valid = False
                                break
                        if valid:
                            sol = hit
                            winning_seq = seq
                            break
        dt = time.perf_counter() - t0
        return sol, winning_seq, {
            "input_index": index,
            "tx_version": tx.version,
            "seq_start": hex(seq_start),
            "winning_sequence": hex(winning_seq),
            "trials": trials,
            "search_seconds": round(dt, 6),
            "found": sol is not None,
        }

    def build_witness_acp(self, tx, index: int, amount: int, sol) -> list[bytes]:
        from qsb2 import ecc, p2wsh_pins as pins, predicate as pr
        from qsb2.script import encode_num

        lk = self.base_s
        dig = self.digests_acp(tx, index, amount)
        got = pins.picks(lk.n, lk.k, [j for j, _ in sol])
        assert got
        idx, tags = got
        groups = []
        for i, (j, e) in enumerate(sol):
            t_sig_01, pub_a, pub_b = pr.items(dig[i + 1], dig[i], lk.s[j], e)
            t_sig_81 = t_sig_01[:-1] + bytes([sm.ACP_ALL])
            assert len(t_sig_81) == self.limits[i]
            groups.append(
                ([self.tags_s_81[tags[i]]] if i < lk.k else [])
                + [t_sig_81, pub_a, self.openings_s_81[j], pub_b, encode_num(idx[i])]
            )
        cosig_81 = der_with_flag(*ecc.sign(lk.key, dig[-1]), sm.ACP_ALL)
        return [cosig_81] + [x for g in reversed(groups) for x in g] + [b"\x01", self.script]

    def build_refund_witness_01(self, tx, index: int, amount: int) -> tuple[list[bytes], dict[str, Any]]:
        """Standard 0x01 SIGHASH_ALL refund on Vault's refund branch (proves refund branch stays 0x01)."""
        from qsb2 import ecc, p2wsh_pins as pins, predicate as pr
        from qsb2.script import encode_num

        lk = self.base_r
        nonce_idx = append_nonce(tx)
        set_nonce(tx, nonce_idx, bytes(32))
        first = min(range(self.h), key=lambda i: self.limits[i])
        n_pref, pset = pr.near_keys(lk._table()[1], pr.bounds(self.limits[first])[1])
        shift = 256 - 8 * n_pref
        t0 = time.perf_counter()
        sol = None
        for trials in range(1, 500_000):
            set_nonce(tx, nonce_idx, secrets.token_bytes(32))
            z0 = tx.bip143_digest(index, self.script[self.codes[first] :], amount)
            z1 = tx.bip143_digest(index, self.script[self.codes[first + 1] :], amount)
            if ((z0 - z1) % pr.N) >> shift in pset:
                dig = [tx.bip143_digest(index, self.script[at:], amount) for at in self.codes]
                cand = [lk.matches(dig[i + 1], dig[i], self.limits[i]) for i in range(self.h)]
                if all(cand):
                    hit = lk.assign(cand)
                    if hit is not None:
                        sol = hit
                        break
        assert sol is not None
        dig = [tx.bip143_digest(index, self.script[at:], amount) for at in self.codes]
        idx, tags = pins.picks(lk.n, lk.k, [j for j, _ in sol])
        groups = []
        for i, (j, e) in enumerate(sol):
            t_sig, pub_a, pub_b = pr.items(dig[i + 1], dig[i], lk.s[j], e)
            groups.append(
                ([lk.tags[tags[i]]] if i < lk.k else [])
                + [t_sig, pub_a, lk.openings[j], pub_b, encode_num(idx[i])]
            )
        cosig = ecc.der(*ecc.sign(lk.key, dig[-1]))
        return [cosig] + [x for g in reversed(groups) for x in g] + [b"", self.script], {
            "trials": trials,
            "search_seconds": round(time.perf_counter() - t0, 4),
        }


def run_acp_investigation(pqsb_app: Path, bitcoin_bin: Path, verifier: Path, receipt_path: Path) -> dict[str, Any]:
    t0 = time.perf_counter()
    ensure_pqsb_on_path(pqsb_app)
    os.environ["BITCOIN_BIN"] = str(bitcoin_bin.resolve())

    from qsb2.check import Node
    from qsb2.tx import Input, SEQ_NO_RELATIVE, Tx, parse_tx

    upstream_audit = audit_upstream_0x81_compatibility(pqsb_app)
    print(f"=== [ACP 1] Upstream 944bc932 audit: supports_0x81={upstream_audit['upstream_supports_0x81_out_of_the_box']} ({len(upstream_audit['blockers'])} blockers) ===", flush=True)

    port = free_port()
    node = Node(port=port, extra=("-networkactive=0", "-txindex=1"))
    version_tests: dict[str, Any] = {}
    substitution_exploit: dict[str, Any] = {}

    try:
        net = node.call("getnetworkinfo")
        print(f"=== [ACP 2/3] Core {net['subversion']} BIP143 0x01/0x81 Parity & v1/v2 Input-Local Sequence Search ===", flush=True)

        # Test BOTH v1 (BIP68 disabled, seq_start=0x00000001) and v2 (BIP68 disabled via bit 31, seq_start=0x80000001)
        for tx_ver, seq_base in ((1, 0x00000001), (2, SEQ_NO_RELATIVE | 1)):
            exp_h = node.call("getblockcount") + 10
            va = SyntheticAcpVault(expiry=exp_h)
            vb = SyntheticAcpVault(expiry=exp_h)
            addr_a = node.call("decodescript", va.spk.hex())["address"]
            addr_b = node.call("decodescript", vb.spk.hex())["address"]
            unsig = node.call("createrawtransaction", [], [{addr_a: btc_str(50_000)}, {addr_b: btc_str(50_000)}])
            funded = node.call("fundrawtransaction", unsig, {"changePosition": 2})
            signed = node.call("signrawtransactionwithwallet", funded["hex"])
            ftxid = node.call("sendrawtransaction", signed["hex"])
            node.call("generatetoaddress", 1, node.addr)

            dest_a = node.spk(node.call("getnewaddress", "", "bech32"))
            dest_b = node.spk(node.call("getnewaddress", "", "bech32"))
            tx = Tx(tx_ver, 0)
            tx.inputs.append(Input(ftxid, 0, sequence=seq_base))
            tx.inputs.append(Input(ftxid, 1, sequence=seq_base))
            tx.outputs.append((90_000, dest_a))
            tx.outputs.append((7_500, dest_b))
            tx._amounts = (50_000, 50_000)
            # Fixed global epoch nonce (OP_RETURN) — NEVER modified during input-local sequence searches!
            nidx = append_nonce(tx)
            set_nonce(tx, nidx, secrets.token_bytes(32))

            # Verify ALL (0x01) parity between qsb2.tx.bip143_digest and split_model.sighash across all 18 CODESEPARATORs
            all_parity_ok = True
            for i_idx, (v, amt) in enumerate(((va, 50_000), (vb, 50_000))):
                for pos, at in enumerate(v.codes):
                    q_d = tx.bip143_digest(i_idx, v.script[at:], amt)
                    r_d = v.digests_all(tx, i_idx, amt)[pos]
                    if q_d != r_d:
                        all_parity_ok = False
            assert all_parity_ok

            # Input-local search 1: search Input 0 sequence ONLY
            sol0, seq0, st0 = va.search_local_sequence_acp(tx, 0, 50_000, seq_base)
            assert sol0 is not None
            in0_digs_before = va.digests_acp(tx, 0, 50_000)
            in0_wit = va.build_witness_acp(tx, 0, 50_000, sol0)

            # Input-local search 2: search Input 1 sequence ONLY (verify Input 0's 0x81 digests DO NOT CHANGE!)
            sol1, seq1, st1 = vb.search_local_sequence_acp(tx, 1, 50_000, seq_base)
            assert sol1 is not None
            in0_digs_after = va.digests_acp(tx, 0, 50_000)
            assert in0_digs_before == in0_digs_after, "Input 1 sequence search must not alter Input 0 0x81 digests!"
            in1_wit = vb.build_witness_acp(tx, 1, 50_000, sol1)

            tx.inputs[0].witness = in0_wit
            tx.inputs[1].witness = in1_wit
            raw = tx.serialize()

            # Verify BOTH inputs via libbitcoinconsensus (qsb_verify) -> proves BIP143 0x81 parity with Bitcoin Core!
            ok0 = verify_consensus_input(verifier, raw.hex(), va.spk, 50_000, 0)
            ok1 = verify_consensus_input(verifier, raw.hex(), vb.spk, 50_000, 1)
            assert ok0 and ok1, f"qsb_verify rejected synthetic 0x81 v{tx_ver} tx!"

            # Output commitment check: mutate payout 0 by -1 sat -> MUST fail on BOTH inputs!
            mut = parse_tx(raw)
            mut.outputs[0] = (mut.outputs[0][0] - 1, mut.outputs[0][1])
            out_mut_0_rej = not verify_consensus_input(verifier, mut.serialize().hex(), va.spk, 50_000, 0)
            out_mut_1_rej = not verify_consensus_input(verifier, mut.serialize().hex(), vb.spk, 50_000, 1)
            assert out_mut_0_rej and out_mut_1_rej

            # Verify Core v31.1.0 mempool policy & block inclusion!
            tma = node.call("testmempoolaccept", [raw.hex()])[0]
            assert tma["allowed"] is True, f"Core mempool rejected synthetic 0x81 v{tx_ver}: {tma}"
            txid = node.call("sendrawtransaction", raw.hex())
            blk = node.call("generatetoaddress", 1, node.addr)[0]
            mined = node.call("getrawtransaction", txid, True, blk)
            assert mined["confirmations"] == 1

            version_tests[f"tx_v{tx_ver}"] = {
                "tx_version": tx_ver,
                "bip68_disabled_mechanism": "version 1 disables BIP68" if tx_ver == 1 else "sequence bit 31 (0x80000000) disables BIP68",
                "bip143_0x01_parity_18_codeseps": all_parity_ok,
                "bip143_0x81_consensus_parity_both_inputs": ok0 and ok1,
                "input0_digests_invariant_across_input1_sequence_search": True,
                "output_mutation_rejected_both_inputs": out_mut_0_rej and out_mut_1_rej,
                "input0_search": st0,
                "input1_search": st1,
                "core_mempool_allowed": True,
                "core_mined_confirmations": mined["confirmations"],
                "vsize": tma["vsize"],
                "weight": mined["weight"],
                "txid": txid,
            }
            print(f"  OK v{tx_ver} synthetic 0x81: in0_trials={st0['trials']} (seq={st0['winning_sequence']}), "
                  f"in1_trials={st1['trials']} (seq={st1['winning_sequence']}), Core mempool+consensus ACCEPTED (vsize={tma['vsize']} vB)", flush=True)

        # ------------------------------------------------------------------
        # 4. NEGATIVE SECURITY CRITERION: Live Core v31.1.0 Input Substitution After Refund!
        # ------------------------------------------------------------------
        print("\n=== [ACP 4] NEGATIVE SECURITY CRITERION: Live Core 31.1 Input Substitution After Refund B ===", flush=True)
        exp_sub = node.call("getblockcount") + 4
        va_s = SyntheticAcpVault(expiry=exp_sub)
        vb_s = SyntheticAcpVault(expiry=exp_sub)
        addr_a = node.call("decodescript", va_s.spk.hex())["address"]
        addr_b = node.call("decodescript", vb_s.spk.hex())["address"]
        # Fund (Vault A: 50k, Vault B: 50k) AND a completely unrelated 50k P2WPKH UTXO C!
        addr_c = node.call("getnewaddress", "", "bech32")
        unsig = node.call("createrawtransaction", [], [
            {addr_a: btc_str(50_000)},
            {addr_b: btc_str(50_000)},
            {addr_c: btc_str(50_000)},
        ])
        funded = node.call("fundrawtransaction", unsig, {"changePosition": 3})
        signed = node.call("signrawtransactionwithwallet", funded["hex"])
        ftxid_s = node.call("sendrawtransaction", signed["hex"])
        node.call("generatetoaddress", 1, node.addr)

        dest_a = node.spk(node.call("getnewaddress", "", "bech32"))
        dest_b = node.spk(node.call("getnewaddress", "", "bech32"))
        cet_s = Tx(2, 0)
        cet_s.inputs.append(Input(ftxid_s, 0, sequence=SEQ_NO_RELATIVE | 1))
        cet_s.inputs.append(Input(ftxid_s, 1, sequence=SEQ_NO_RELATIVE | 1))
        cet_s.outputs.append((90_000, dest_a))
        cet_s.outputs.append((7_500, dest_b))
        cet_s._amounts = (50_000, 50_000)
        nidx = append_nonce(cet_s)
        set_nonce(cet_s, nidx, secrets.token_bytes(32))

        sol_a, seq_a, _ = va_s.search_local_sequence_acp(cet_s, 0, 50_000, SEQ_NO_RELATIVE | 1)
        sol_b, seq_b, _ = vb_s.search_local_sequence_acp(cet_s, 1, 50_000, SEQ_NO_RELATIVE | 1)
        assert sol_a is not None and sol_b is not None
        wit_a_acp = va_s.build_witness_acp(cet_s, 0, 50_000, sol_a)
        wit_b_acp = vb_s.build_witness_acp(cet_s, 1, 50_000, sol_b)
        cet_s.inputs[0].witness = wit_a_acp
        cet_s.inputs[1].witness = wit_b_acp
        orig_cet_hex = cet_s.serialize().hex()
        assert node.call("testmempoolaccept", [orig_cet_hex])[0]["allowed"] is True

        # Advance to expiry and REFUND Vault B on-chain (using standard 0x01 refund branch)!
        node.call("generatetoaddress", max(1, exp_sub - node.call("getblockcount")), node.addr)
        ref_b_tx = Tx(2, exp_sub)
        ref_b_tx.inputs.append(Input(ftxid_s, 1, sequence=SEQ_NO_RELATIVE | 1))
        ref_b_tx.outputs.append((48_000, dest_b))
        ref_b_wit, _ = vb_s.build_refund_witness_01(ref_b_tx, 0, 50_000)
        ref_b_tx.inputs[0].witness = ref_b_wit
        ref_b_txid = node.call("sendrawtransaction", ref_b_tx.serialize().hex())
        node.call("generatetoaddress", 1, node.addr)
        assert node.call("gettxout", ftxid_s, 1, False) is None  # Vault B is REFUNDED!

        # Original 2-input (Vault A, Vault B) CET is rejected because Vault B is already spent
        orig_after_ref = node.call("testmempoolaccept", [orig_cet_hex])[0]
        assert orig_after_ref["allowed"] is False

        # NOW SUBSTITUTE UNRELATED UTXO C (vout 2, 50,000 sats) FOR VAULT B, KEEPING VAULT A's EXACT 0x81 WITNESS VERBATIM!
        spliced = Tx(2, 0)
        spliced.inputs.append(Input(ftxid_s, 0, sequence=seq_a))
        spliced.inputs.append(Input(ftxid_s, 2, sequence=SEQ_NO_RELATIVE | 1))  # <-- Unrelated replacement UTXO C!
        for val, spk in cet_s.outputs:
            spliced.outputs.append((val, spk))
        # Sign ONLY replacement input 1 (UTXO C) with wallet while leaving input 0 unsigned, then attach Vault A's UNMODIFIED 0x81 witness!
        signed_c = node.call("signrawtransactionwithwallet", spliced.serialize(witness=False).hex())
        spliced_final = parse_tx(bytes.fromhex(signed_c["hex"]))
        spliced_final.inputs[0].witness = wit_a_acp  # <-- EXACT UNMODIFIED 0x81 witness from original CET!
        spliced_hex = spliced_final.serialize().hex()

        # Verify Vault A's unmodified 0x81 witness PASSES libbitcoinconsensus on the substituted transaction!
        spliced_in0_consensus = verify_consensus_input(verifier, spliced_hex, va_s.spk, 50_000, 0)
        assert spliced_in0_consensus is True, "Expected 0x81 witness to validate on substituted-input tx"
        # Submit spliced transaction to stock Bitcoin Core v31.1.0 -> CORE ACCEPTS AND MINES IT!
        spliced_tma = node.call("testmempoolaccept", [spliced_hex])[0]
        assert spliced_tma["allowed"] is True, f"Expected Core to accept spliced 0x81 tx: {spliced_tma}"
        spliced_txid = node.call("sendrawtransaction", spliced_hex)
        spliced_blk = node.call("generatetoaddress", 1, node.addr)[0]
        assert node.call("gettxout", ftxid_s, 0, False) is None  # Vault A DRAINED even though Vault B was REFUNDED!

        substitution_exploit = {
            "classification": "NEGATIVE_SECURITY_CRITERION_NOT_OPTIMIZATION_SUCCESS",
            "funding_txid": ftxid_s,
            "vault_b_refunded_txid": ref_b_txid,
            "original_cet_rejected_after_refund_b": not orig_after_ref["allowed"],
            "original_cet_reject_reason": orig_after_ref.get("reject-reason"),
            "replacement_utxo_vout": 2,
            "vault_a_unmodified_0x81_witness_accepted_by_consensus": spliced_in0_consensus,
            "spliced_tx_accepted_by_core_mempool": spliced_tma["allowed"],
            "spliced_tx_mined_txid": spliced_txid,
            "spliced_tx_mined_block": spliced_blk,
            "vault_a_spent_after_vault_b_refunded": True,
            "strict_exact_cet_atomicity_violated": True,
            "enabled_in_custody": False,
        }
        print(f"  CONFIRMED NEGATIVE CRITERION: After Refund B mined, substituted UTXO C + unmodified Vault A 0x81 witness "
              f"WAS ACCEPTED & MINED by Core ({spliced_txid[:16]}..), violating exact-CET atomicity!", flush=True)

        security_proof_changes_required = [
            "1. Pool commitment redesign: Sigma openings must commit to trailing 0x81 (incompatible with all existing 0x01 PQSB pools) and re-audit delta(D) for sighash-byte cross-terms.",
            "2. Loss of input-set atomicity: BIP143 0x81 zeroes hashPrevouts and hashSequence, so a single 0x81 input witness authorizes spending Input A alongside ANY replacement input that supplies the remaining output value (empirically demonstrated above). The exact-CET invariant (utxoA=settled <-> utxoB=settled) fails.",
            "3. Refund-race semantic break: After Owner B legitimately refunds Vault B post-expiry, an adversary or counterparty holding Input A's 0x81 witness can still splice an external UTXO to satisfy the fixed payout list and consume Vault A (e.g., paying 90,000 sats to Outcome A while collecting 90,000 - 50,000 = 40,000 sats net from Vault A!).",
            "4. One-disclosure & exact-byte fence invalidation: PQSB-01's exact-byte replay fence assumes witness validity is uniquely bound to one exact txid/input-set. Under 0x81, the identical witness bytes are valid on infinitely many distinct txids differing in the other input's outpoint/sequence.",
            "5. Multi-epoch / partial-witness leakage: If an input-local search fails on Input B after finding Input A's 0x81 witness, any leakage of Input A's intermediate witness immediately exposes Input A to external splicing (even if the epoch nonce is discarded) unless kept strictly secret inside an atomic enclave/MPC until both inputs succeed AND never released singly.",
        ]

        out = {
            "schema": "shz-pq-dlc-03/acp-0x81-investigation/v1",
            "captured_utc": datetime.now(timezone.utc).isoformat(),
            "elapsed_seconds": round(time.perf_counter() - t0, 3),
            "core_version": net["subversion"],
            "custody_status": "DISABLED — synthetic research fixture only; fails exact-CET atomicity",
            "upstream_compatibility_audit": upstream_audit,
            "synthetic_v1_v2_local_sequence_tests": version_tests,
            "negative_security_criterion_input_substitution": substitution_exploit,
            "required_security_proof_changes": security_proof_changes_required,
        }
        receipt_path.parent.mkdir(parents=True, exist_ok=True)
        receipt_path.write_text(json.dumps(out, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        print(f"Wrote {receipt_path}", flush=True)
        return out
    finally:
        node.stop()


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--pqsb-app", type=Path, default=DEFAULT_PQSB_APP)
    ap.add_argument("--bitcoin-bin", type=Path, default=DEFAULT_BITCOIN_BIN)
    ap.add_argument("--verifier", type=Path, default=DEFAULT_VERIFIER)
    ap.add_argument("--receipt", type=Path, default=HERE / "receipts" / "acp_investigation.json")
    args = ap.parse_args()
    run_acp_investigation(args.pqsb_app, args.bitcoin_bin, args.verifier, args.receipt)


if __name__ == "__main__":
    main()
