#!/usr/bin/env python3
"""PQ-DLC-07 Track A: Real 4-Process Distributed Threshold Oracle Harness & PQ-DLC-06 Simulator Audit.

Executes genuine isolated 4-process malicious-secure honest-majority binary MPC
(`MP-SPDZ v0.4.4 malicious-ccd-party.x -N 4 -T 1 -c -S 40`) wrapped inside
reviewed OpenSSL 3.6.3 mutual-authenticated post-quantum TLS 1.3
(`TLS_AES_256_GCM_SHA384` + `MLKEM768` + `ML-DSA-65`), plus `SLH-DSA-SHA2-128s`
authenticated transcripts, durable per-party SQLite WAL+FULL anti-equivocation
stores, SIGKILL crash/restart, concurrent opposing-outcome race, slot-poisoning
defense, pre-funding aborts, and cross-event isolation.

Zero private keys, zero raw private shares, and zero preprocessing secrets are
written to the receipt JSON.
"""
from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import secrets
import signal
import socket
import subprocess
import sys
import tempfile
import time
from typing import Any

HERE = Path(__file__).resolve().parent
RESEARCH = HERE.parent
for d in (HERE, RESEARCH / "pq_dlc_06"):
    if str(d) not in sys.path:
        sys.path.insert(0, str(d))

import distributed_oracle_party as dop
import threshold_oracle as to6

PARTY_SCRIPT = HERE / "distributed_oracle_party.py"
PQ_MTLS_SRC = HERE / "pq_mtls_proxy.c"
PQ_MTLS_BIN = Path.home() / "pq-dlc-07/builds/pq_mtls_proxy"
MP_SPDZ_DIR = Path.home() / "pq-dlc-07/deps/mp-spdz-0.4.4"
MP_SPDZ_TAR = Path.home() / "pq-dlc-07/deps/mp-spdz-0.4.4.tar.xz"
MP_CCD_BIN = MP_SPDZ_DIR / "bin/Linux-adx/malicious-ccd-party.x"
OPENSSL_BIN = Path("/opt/gitlab/embedded/bin/openssl")


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def ensure_builds() -> dict[str, Any]:
    PQ_MTLS_BIN.parent.mkdir(parents=True, exist_ok=True)
    # Compile pq_mtls_proxy with zero warnings against OpenSSL 3.6.3
    res = subprocess.run(
        [
            "gcc", "-O2", "-Wall", "-Wextra", "-pthread",
            str(PQ_MTLS_SRC),
            "-L/opt/gitlab/embedded/lib", "-Wl,-rpath,/opt/gitlab/embedded/lib",
            "-lssl", "-lcrypto",
            "-o", str(PQ_MTLS_BIN),
        ],
        check=True, capture_output=True, text=True,
    )
    assert res.stderr.strip() == "", f"Unexpected compiler warning: {res.stderr}"

    # Ensure oracle_setup_ccd.mpc is compiled in MP-SPDZ
    dst_mpc = MP_SPDZ_DIR / "Programs/Source/oracle_setup_ccd.mpc"
    src_mpc = HERE / "oracle_setup_ccd.mpc"
    if not dst_mpc.exists() or sha256_file(dst_mpc) != sha256_file(src_mpc) or not (MP_SPDZ_DIR / "Programs/Bytecode/oracle_setup_ccd-0.bc").exists():
        dst_mpc.write_bytes(src_mpc.read_bytes())
        subprocess.run(["python3", "./compile.py", "-B", "64", "oracle_setup_ccd"], cwd=str(MP_SPDZ_DIR), check=True, capture_output=True)

    # Ensure MP-SPDZ internal SSL certs exist (required because release binary disables -u)
    if not (MP_SPDZ_DIR / "Player-Data/P0.pem").exists():
        subprocess.run(["bash", "./Scripts/setup-ssl.sh", "4", "Player-Data"], cwd=str(MP_SPDZ_DIR), check=True, capture_output=True)

    circuits_commit = subprocess.check_output(
        ["git", "-C", str(MP_SPDZ_DIR / "Programs/Circuits"), "rev-parse", "HEAD"], text=True
    ).strip()
    openssl_ver = subprocess.check_output([str(OPENSSL_BIN), "version"], text=True).strip()

    return {
        "mp_spdz_release": "v0.4.4",
        "mp_spdz_tarball_sha256": sha256_file(MP_SPDZ_TAR) if MP_SPDZ_TAR.exists() else None,
        "malicious_ccd_binary_sha256": sha256_file(MP_CCD_BIN),
        "bristol_fashion_circuits_commit": circuits_commit,
        "bristol_sha256_txt_sha256": sha256_file(MP_SPDZ_DIR / "Programs/Circuits/sha256.txt"),
        "oracle_setup_ccd_mpc_sha256": sha256_file(src_mpc),
        "oracle_setup_ccd_bytecode_sha256": sha256_file(MP_SPDZ_DIR / "Programs/Bytecode/oracle_setup_ccd-0.bc"),
        "pq_mtls_proxy_c_sha256": sha256_file(PQ_MTLS_SRC),
        "pq_mtls_proxy_bin_sha256": sha256_file(PQ_MTLS_BIN),
        "openssl_version": openssl_ver,
        "openssl_binary_sha256": sha256_file(OPENSSL_BIN),
    }


def run_party_cmd(party_id: int, state_dir: Path, subargs: list[str], timeout: float = 120.0) -> dict[str, Any]:
    cmd = [sys.executable, str(PARTY_SCRIPT), "--party-id", str(party_id), "--state-dir", str(state_dir), *subargs]
    res = subprocess.run(cmd, check=True, capture_output=True, text=True, timeout=timeout)
    return json.loads(res.stdout.strip())


def run_4party_outcome_setup(
    party_dirs: list[Path],
    *,
    event_id: str,
    epoch: int,
    outcome: str,
    maturity: int,
    expiry: int,
    oracle_ids: list[str],
    ca_bundle: Path,
    base_port: int,
    corrupt_ctx_party: int | None = None,
) -> tuple[list[dict[str, Any]], float]:
    """Launch 4 genuinely separate OS processes concurrently for one outcome MPC setup."""
    t0 = time.perf_counter()
    with tempfile.TemporaryDirectory(prefix="mpc-barrier-") as bdir:
        def _one(p: int) -> dict[str, Any]:
            sub = [
                "setup-outcome",
                "--event-id", event_id,
                "--epoch", str(epoch),
                "--outcome", outcome,
                "--maturity", str(maturity),
                "--expiry", str(expiry),
                "--oracle-ids-json", json.dumps(oracle_ids),
                "--base-port", str(base_port),
                "--ca-bundle", str(ca_bundle),
                "--barrier-dir", bdir,
            ]
            if corrupt_ctx_party == p:
                sub.append("--corrupt-ctx")
            return run_party_cmd(p, party_dirs[p], sub, timeout=120.0)

        with ThreadPoolExecutor(max_workers=4) as ex:
            futs = [ex.submit(_one, p) for p in range(4)]
            results = [f.result() for f in futs]
    return results, time.perf_counter() - t0


def aggregate_outcome_telemetry(results: list[dict[str, Any]], wall_seconds: float) -> dict[str, Any]:
    p0 = results[0]["mpc_stats"]
    wire_tx_total = 0
    wire_rx_total = 0
    plain_tx_total = 0
    plain_rx_total = 0
    hs_total = 0.0
    hs_conns = 0
    tls_versions = set()
    ciphers = set()
    kem_groups = set()
    for r in results:
        for ps in r.get("pq_mtls_stats", []):
            if ps["mode"] == "client":
                # Count wire bytes from the 6 directional client links once (avoid double-counting server side)
                wire_tx_total += ps["wire_tx_bytes"]
                wire_rx_total += ps["wire_rx_bytes"]
                plain_tx_total += ps["plaintext_tx_bytes"]
                plain_rx_total += ps["plaintext_rx_bytes"]
                hs_total += ps["handshake_seconds_total"]
                hs_conns += ps["connections"]
            tls_versions.add(ps["tls_version"])
            ciphers.add(ps["cipher"])
            kem_groups.add(ps["kem_group"])
    return {
        "wall_seconds": round(wall_seconds, 4),
        "mp_spdz_prep_seconds": p0.get("prep_seconds"),
        "mp_spdz_prep_mb_party0": p0.get("prep_mb"),
        "mp_spdz_prep_rounds": p0.get("prep_rounds"),
        "mp_spdz_online_seconds": p0.get("online_seconds"),
        "mp_spdz_online_mb_party0": p0.get("online_mb"),
        "mp_spdz_online_rounds": p0.get("online_rounds"),
        "mp_spdz_total_seconds": p0.get("total_mpc_seconds"),
        "mp_spdz_global_data_sent_mb": p0.get("global_data_sent_mb"),
        "mp_spdz_bit_triples_used": p0.get("bit_triples_used"),
        "pq_mtls_tls_versions": sorted(tls_versions),
        "pq_mtls_ciphers": sorted(ciphers),
        "pq_mtls_kem_groups": sorted(kem_groups),
        "pq_mtls_client_connections": hs_conns,
        "pq_mtls_handshake_seconds_sum": round(hs_total, 6),
        "pq_mtls_wire_bytes_total": wire_tx_total + wire_rx_total,
        "pq_mtls_plaintext_bytes_total": plain_tx_total + plain_rx_total,
        "pq_mtls_wire_overhead_ratio": round((wire_tx_total + wire_rx_total) / max(1, plain_tx_total + plain_rx_total), 4),
    }


def verify_and_reconstruct_authenticated(
    *,
    event_id: str,
    epoch: int,
    outcome: str,
    transcript_sha256: str,
    ctx_hash: bytes,
    target_hash: bytes,
    share_commitments: list[bytes],
    peer_slh_pubs: list[Path],
    submissions: list[dict[str, Any]],
) -> dict[str, Any]:
    """Fixed PQ-DLC-07 authenticated share verifier & reconstructor.

    Fixes PQ-DLC-06's `seen_x` slot-poisoning bug:
      - Validates party bounds, event/epoch/outcome/transcript binding, SLH-DSA-SHA2-128s
        signature, AND C_j commitment BEFORE recording `accepted_parties[party_id]`!
      - Invalid/forged submissions NEVER reserve an honest oracle's slot!
      - Explicitly distinguishes:
          (a) `unauthenticated_or_corrupt_submissions` (cannot prove oracle equivocation)
          (b) `authenticated_equivocation_proofs` (two valid SLH-DSA signatures from the same
              oracle on opposing outcomes for the same (event_id, epoch)!)
    """
    accepted: dict[int, tuple[int, bytes]] = {}
    rejected_invalid: list[dict[str, Any]] = []
    valid_by_party_outcome: dict[int, set[str]] = {p: set() for p in range(4)}

    for idx, sub in enumerate(submissions):
        p = sub.get("party_id")
        if not isinstance(p, int) or not (0 <= p < 4):
            rejected_invalid.append({"submission_idx": idx, "reason": "invalid_party_id"})
            continue
        # 1. Cross-event & transcript binding check (BEFORE reserving any slot!)
        if (
            sub.get("event_id") != event_id
            or sub.get("epoch") != epoch
            or sub.get("transcript_sha256") != transcript_sha256
        ):
            rejected_invalid.append({"submission_idx": idx, "party_id": p, "reason": "cross_event_or_transcript_mismatch"})
            continue
        sub_outcome = sub.get("outcome")
        share_hex = sub.get("share_hex", "")
        sig_hex = sub.get("release_sig_hex", "")
        try:
            share_bytes = bytes.fromhex(share_hex)
            sig_bytes = bytes.fromhex(sig_hex)
        except ValueError:
            rejected_invalid.append({"submission_idx": idx, "party_id": p, "reason": "malformed_hex"})
            continue

        # 2. Verify FIPS 205 SLH-DSA-SHA2-128s signature BEFORE touching `accepted`!
        rel_bytes = dop.release_payload(
            event_id=event_id,
            epoch=epoch,
            outcome=str(sub_outcome),
            party_id=p,
            share_hex=share_hex,
            transcript_sha256=transcript_sha256,
        )
        sig_ok, _ = dop.slh_verify(peer_slh_pubs[p], rel_bytes, sig_bytes)
        if not sig_ok:
            rejected_invalid.append({"submission_idx": idx, "party_id": p, "reason": "invalid_slh_dsa_signature"})
            continue
        valid_by_party_outcome[p].add(str(sub_outcome))

        if sub_outcome != outcome:
            rejected_invalid.append({"submission_idx": idx, "party_id": p, "reason": "wrong_outcome_authenticated"})
            continue

        # 3. Verify 32-byte share against MPC-computed public commitment C_p BEFORE reserving slot!
        if len(share_bytes) != 32 or dop.share_commitment(ctx_hash, p, share_bytes) != share_commitments[p]:
            rejected_invalid.append({"submission_idx": idx, "party_id": p, "reason": "commitment_mismatch"})
            continue

        # 4. Duplicate handling AFTER validation: idempotent duplicate is harmless; never poisoned by junk!
        if p in accepted:
            continue
        accepted[p] = (p + 1, share_bytes)

    equivocators = [p for p, outs in valid_by_party_outcome.items() if len(outs) > 1]
    if len(accepted) < 3:
        return {
            "reconstructed": False,
            "reason": "INSUFFICIENT_VALID_SHARES",
            "valid_parties": sorted(accepted.keys()),
            "rejected_invalid": rejected_invalid,
            "authenticated_equivocators": equivocators,
        }

    chosen = [accepted[p] for p in sorted(accepted.keys())[:3]]
    secret = to6.shamir_reconstruct_gf256(chosen)
    if hashlib.sha256(secret).digest() != target_hash:
        raise AssertionError("Reconstructed secret failed SHA256(S) == H!")
    return {
        "reconstructed": True,
        "valid_parties": sorted(accepted.keys()),
        "used_subset": sorted(accepted.keys())[:3],
        "reconstructed_secret_sha256": hashlib.sha256(secret).hexdigest(),
        "matches_target_hash": True,
        "rejected_invalid": rejected_invalid,
        "authenticated_equivocators": equivocators,
        "_secret_ephemeral_only": secret,
    }


def rpc_daemon(sock_path: Path, req: dict[str, Any]) -> dict[str, Any]:
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.settimeout(30.0)
    s.connect(str(sock_path))
    s.sendall((json.dumps(req) + "\n").encode("utf-8"))
    buf = b""
    while not buf.endswith(b"\n"):
        chunk = s.recv(4096)
        if not chunk:
            break
        buf += chunk
    s.close()
    return json.loads(buf.decode("utf-8"))


def audit_pq_dlc_06_simulator() -> dict[str, Any]:
    """Formal source & functional audit of PQ-DLC-06's centralized simulator."""
    # 1. Verify circuit correctness oracle on synthetic vector (labeled SIMULATED_TRUSTED_PREPROCESSING)
    shares = [secrets.token_bytes(32) for _ in range(4)]
    s_ref = shares[0]
    for sh in shares[1:]:
        s_ref = to6.xor_bytes(s_ref, sh)
    mpc = to6.Authenticated4PartyBoolMpc()
    dig, stats = mpc.eval_sha256_one_block_32b_secret(shares)
    assert dig == hashlib.sha256(s_ref).digest()

    # 2. Reproduce PQ-DLC-06 verify_and_reconstruct slot-poisoning bug!
    ora = to6.DealerFreeThresholdSha256Oracle("audit-slot-poison")
    bad_share_0 = bytes([ora._shares_a[0][0] ^ 0xFF]) + ora._shares_a[0][1:]
    # Submitting bad share for x=1 BEFORE valid share for x=1 alongside x=2,3 fails in PQ-DLC-06!
    poisoned_failed_in_06 = False
    try:
        ora.verify_and_reconstruct("A", [(1, bad_share_0), (1, ora._shares_a[0]), (2, ora._shares_a[1]), (3, ora._shares_a[2])])
    except ValueError:
        poisoned_failed_in_06 = True
    assert poisoned_failed_in_06, "Expected PQ-DLC-06 verify_and_reconstruct slot-poisoning bug to reproduce!"

    return {
        "classification": "SIMULATED_TRUSTED_PREPROCESSING",
        "retained_role": "Circuit-correctness reference oracle ONLY; NOT distributed MPC evidence.",
        "circuit_correctness_matches_hashlib_sha256": True,
        "simulator_word_and_gates": stats["word_and_gates"],
        "simulator_eval_seconds_unnetworked": stats["mpc_eval_seconds"],
        "confirmed_findings": [
            {
                "id": "A-01",
                "location": "research/pq_dlc_06/threshold_oracle.py:222-290",
                "finding": "Authenticated4PartyBoolMpc stores all delta_shares & global delta in one process, samples full Beaver triples (u,v,w) centrally, and reauthenticates rotr/shr/shl/bitand using global delta; reported 1.47 s excludes preprocessing and network communication.",
                "severity": "CRITICAL_FOR_DISTRIBUTED_CLAIM",
                "resolution_in_pq_dlc_07": "Replaced by 4 isolated OS processes running reviewed MP-SPDZ v0.4.4 malicious-ccd-party.x (-N 4 -T 1 -c -S 40) over OpenSSL 3.6.3 MLKEM768+ML-DSA-65 mutual-TLS 1.3.",
            },
            {
                "id": "A-02",
                "location": "research/pq_dlc_06/threshold_oracle.py:492-556",
                "finding": "_run_outcome_setup holds every dealer polynomial, evaluation, and final share centrally; sum-of-syndromes parity check alone does not prove per-dealer consistency without per-party distributed checks.",
                "severity": "CRITICAL_FOR_DISTRIBUTED_CLAIM",
                "resolution_in_pq_dlc_07": "Each party holds ONLY its own inputs; degree-1 -> degree-2 conversion, H=SHA256(S), C_j=SHA256(ctx||j||share_j), and OTP-masked delivery share_j^m_j are jointly computed inside malicious-secure 4-party CCD MPC.",
            },
            {
                "id": "A-03",
                "location": "research/pq_dlc_06/threshold_oracle.py:468,558-568",
                "finding": "release_share relies on volatile in-memory self._decided list with no crash/restart durability, concurrency lock, or identity-bound session semantics.",
                "severity": "HIGH",
                "resolution_in_pq_dlc_07": "Each isolated party enforces atomic SQLite WAL+FULL BEGIN IMMEDIATE PRIMARY KEY(event_id, epoch) anti-equivocation + SLH-DSA-SHA2-128s release signatures.",
            },
            {
                "id": "A-04",
                "location": "research/pq_dlc_06/threshold_oracle.py:585-595",
                "finding": "verify_and_reconstruct adds x_pt to seen_x BEFORE validating C_j commitment; an unauthenticated corrupt submission for x=1 permanently reserves/poisons honest oracle 0's slot (empirically reproduced!).",
                "severity": "HIGH",
                "reproduced_empirically": poisoned_failed_in_06,
                "resolution_in_pq_dlc_07": "verify_and_reconstruct_authenticated validates event/epoch/transcript binding, SLH-DSA signature, and C_j BEFORE accepting a party slot, and separates invalid spam from authenticated equivocation.",
            },
            {
                "id": "A-05",
                "location": "research/pq_dlc_06/report.md & formal/CompressedOracle.lean",
                "finding": "Public SHA-256 share commitments C_j change privacy from pure information-theoretic (Shamir 2-privacy) to computational hiding/preimage resistance of SHA-256; setup active security (t=1 of 4) and release threshold (3 of 4) are distinct adversary models.",
                "severity": "MEDIUM_DOCUMENTATION_AND_MODEL",
                "resolution_in_pq_dlc_07": "Explicitly separated setup adversary model (static active t=1 honest-majority CCD) from release threshold (3-of-4 reconstruction, computational C_j hiding under SHA-256 preimage/ROM).",
            },
        ],
    }


def main() -> None:
    t_all0 = time.perf_counter()
    print("=== PQ-DLC-07 TRACK A: DISTRIBUTED ORACLE AUDIT & 4-PROCESS EXECUTION ===")
    builds = ensure_builds()
    print("Builds & pins verified:", builds["mp_spdz_release"], builds["openssl_version"])

    # 0. Audit PQ-DLC-06 centralized simulator
    audit_06 = audit_pq_dlc_06_simulator()
    print("PQ-DLC-06 simulator audit complete (slot-poisoning bug reproduced:", audit_06["confirmed_findings"][3]["reproduced_empirically"], ")")

    with tempfile.TemporaryDirectory(prefix="pq-dlc-07-track-a-") as root_s:
        root = Path(root_s)
        party_dirs = [root / f"party_{p}" for p in range(4)]

        # Initialize 4 isolated party processes (each generates its own SLH-DSA-SHA2-128s + ML-DSA-65 cert + SQLite DB)
        t_init0 = time.perf_counter()
        inits = [run_party_cmd(p, party_dirs[p], ["init"]) for p in range(4)]
        init_sec = time.perf_counter() - t_init0
        oracle_ids = [x["oracle_id"] for x in inits]

        # Build public CA bundle (contains ONLY public ML-DSA-65 X.509 certs!) and public SLH-DSA pubkey files
        pub_dir = root / "public_certs"
        pub_dir.mkdir()
        ca_bundle = pub_dir / "ca_bundle.pem"
        ca_bundle.write_text("".join(x["mtls_cert_pem"] for x in inits))
        peer_slh_pubs = []
        for p in range(4):
            pp = pub_dir / f"slh_pub_{p}.pem"
            pp.write_text(inits[p]["slh_pub_pem"])
            peer_slh_pubs.append(pp)

        # ---- TEST A1: Event 1 — Full Distributed Setup (Outcome A & Outcome B independently) ----
        evt1, ep1, mat1, exp1 = "shz-pq-dlc-07-evt-001", 1, 130, 150
        print(f"\n[Test A1] Running 4-process MP-SPDZ malicious-ccd over OpenSSL 3.6.3 PQ-mTLS 1.3 for {evt1} (A & B)...")
        res1_a, wall1_a = run_4party_outcome_setup(
            party_dirs, event_id=evt1, epoch=ep1, outcome="A", maturity=mat1, expiry=exp1,
            oracle_ids=oracle_ids, ca_bundle=ca_bundle, base_port=17100,
        )
        res1_b, wall1_b = run_4party_outcome_setup(
            party_dirs, event_id=evt1, epoch=ep1, outcome="B", maturity=mat1, expiry=exp1,
            oracle_ids=oracle_ids, ca_bundle=ca_bundle, base_port=17500,
        )
        assert all(r["status"] == "OK" for r in res1_a + res1_b)
        # Verify ALL 4 parties independently agree on H_A, H_B, C_A[0..3], C_B[0..3]
        assert len({r["outcome_hash_hex"] for r in res1_a}) == 1
        assert len({r["outcome_hash_hex"] for r in res1_b}) == 1
        assert len({tuple(r["share_commitments_hex"]) for r in res1_a}) == 1
        assert len({tuple(r["share_commitments_hex"]) for r in res1_b}) == 1
        ha1 = res1_a[0]["outcome_hash_hex"]
        hb1 = res1_b[0]["outcome_hash_hex"]
        assert ha1 != hb1
        coms1_a = [bytes.fromhex(x) for x in res1_a[0]["share_commitments_hex"]]
        coms1_b = [bytes.fromhex(x) for x in res1_b[0]["share_commitments_hex"]]
        ctx1_a = bytes.fromhex(res1_a[0]["ctx_hash_hex"])

        # Verify Coordinator output contains ZERO private share or mask keys!
        for r in res1_a + res1_b:
            assert "share_hex" not in r and "otp_mask" not in r and "a0" not in r

        tel1_a = aggregate_outcome_telemetry(res1_a, wall1_a)
        tel1_b = aggregate_outcome_telemetry(res1_b, wall1_b)
        print(f"  Outcome A: wall={tel1_a['wall_seconds']}s (prep={tel1_a['mp_spdz_prep_seconds']}s, online={tel1_a['mp_spdz_online_seconds']}s, MPC={tel1_a['mp_spdz_global_data_sent_mb']} MB, PQ-mTLS wire={tel1_a['pq_mtls_wire_bytes_total']/1e6:.2f} MB, KEM={tel1_a['pq_mtls_kem_groups']})")
        print(f"  Outcome B: wall={tel1_b['wall_seconds']}s (prep={tel1_b['mp_spdz_prep_seconds']}s, online={tel1_b['mp_spdz_online_seconds']}s, MPC={tel1_b['mp_spdz_global_data_sent_mb']} MB, PQ-mTLS wire={tel1_b['pq_mtls_wire_bytes_total']/1e6:.2f} MB)")

        # Sign & mutually verify transcripts across all 4 isolated parties (SLH-DSA-SHA2-128s)
        sigs1 = [run_party_cmd(p, party_dirs[p], ["sign-transcript", "--event-id", evt1, "--epoch", str(ep1)]) for p in range(4)]
        assert len({s["transcript_sha256"] for s in sigs1}) == 1
        t_sha1 = sigs1[0]["transcript_sha256"]
        peer_bundle_1 = pub_dir / "peer_bundle_evt1.json"
        peer_bundle_1.write_text(json.dumps({
            str(p): {
                "transcript_sha256": sigs1[p]["transcript_sha256"],
                "slh_dsa_sig_hex": sigs1[p]["slh_dsa_sig_hex"],
                "slh_pub_pem": inits[p]["slh_pub_pem"],
            }
            for p in range(4)
        }))
        vers1 = [
            run_party_cmd(p, party_dirs[p], ["verify-transcript", "--event-id", evt1, "--epoch", str(ep1), "--peer-bundle-json", str(peer_bundle_1)])
            for p in range(4)
        ]
        assert all(v["status"] == "PRE_FUNDING_APPROVED" and v["verified_peers"] == 4 for v in vers1)
        print(f"  4/4 SLH-DSA-SHA2-128s transcript agreement verified (sig={sigs1[0]['slh_dsa_sig_bytes']} B, sign_avg={sum(s['slh_sign_seconds'] for s in sigs1)/4:.3f}s, verify_4_peers={vers1[0]['slh_verify_seconds']:.3f}s)")

        # ---- TEST A2: All 4 Three-Subsets Reconstruction ----
        print("\n[Test A2] Releasing Outcome A from all 4 isolated parties & checking ALL 4 three-subsets...")
        rels1 = [run_party_cmd(p, party_dirs[p], ["release", "--event-id", evt1, "--epoch", str(ep1), "--outcome", "A"]) for p in range(4)]
        assert all(r["status"] == "RELEASED_NEW" for r in rels1)
        subset_hashes = set()
        subset_results = []
        for sub_ids in ((0, 1, 2), (0, 1, 3), (0, 2, 3), (1, 2, 3)):
            out = verify_and_reconstruct_authenticated(
                event_id=evt1, epoch=ep1, outcome="A", transcript_sha256=t_sha1,
                ctx_hash=ctx1_a, target_hash=bytes.fromhex(ha1), share_commitments=coms1_a,
                peer_slh_pubs=peer_slh_pubs, submissions=[rels1[i] for i in sub_ids],
            )
            assert out["reconstructed"] and out["reconstructed_secret_sha256"] == ha1
            subset_hashes.add(out["reconstructed_secret_sha256"])
            subset_results.append({"subset": list(sub_ids), "reconstructed": True, "matches_H_A": True})
        assert len(subset_hashes) == 1
        print("  All 4 three-subsets reconstructed exact unique S_A matching MPC digest H_A!")

        # ---- TEST A3: Withheld Shares (1 offline succeeds, 2 offline fails cleanly) ----
        withheld_1_ok = verify_and_reconstruct_authenticated(
            event_id=evt1, epoch=ep1, outcome="A", transcript_sha256=t_sha1,
            ctx_hash=ctx1_a, target_hash=bytes.fromhex(ha1), share_commitments=coms1_a,
            peer_slh_pubs=peer_slh_pubs, submissions=[rels1[0], rels1[1], rels1[3]],
        )
        withheld_2_fail = verify_and_reconstruct_authenticated(
            event_id=evt1, epoch=ep1, outcome="A", transcript_sha256=t_sha1,
            ctx_hash=ctx1_a, target_hash=bytes.fromhex(ha1), share_commitments=coms1_a,
            peer_slh_pubs=peer_slh_pubs, submissions=[rels1[0], rels1[1]],
        )
        assert withheld_1_ok["reconstructed"] is True
        assert withheld_2_fail["reconstructed"] is False and withheld_2_fail["reason"] == "INSUFFICIENT_VALID_SHARES"

        # ---- TEST A4: Corrupt Share & Duplicate Slot-Poisoning Defense ----
        print("\n[Test A4] Testing corrupt share + duplicate slot-poisoning attack (fixing PQ-DLC-06 bug)...")
        forged_p0_bad_sig = dict(rels1[0])
        forged_p0_bad_sig["share_hex"] = secrets.token_hex(32)  # wrong share + invalid sig for modified share
        # Submit forged P0 FIRST, then honest P0, P1, P2, plus duplicate honest P1!
        poison_res = verify_and_reconstruct_authenticated(
            event_id=evt1, epoch=ep1, outcome="A", transcript_sha256=t_sha1,
            ctx_hash=ctx1_a, target_hash=bytes.fromhex(ha1), share_commitments=coms1_a,
            peer_slh_pubs=peer_slh_pubs,
            submissions=[forged_p0_bad_sig, rels1[0], rels1[1], rels1[1], rels1[2]],
        )
        assert poison_res["reconstructed"] is True
        assert poison_res["valid_parties"] == [0, 1, 2]
        assert len(poison_res["rejected_invalid"]) == 1
        assert poison_res["rejected_invalid"][0]["reason"] == "invalid_slh_dsa_signature"
        assert poison_res["authenticated_equivocators"] == []  # forged spam != authenticated equivocation!
        print("  Forged P0 rejected WITHOUT poisoning P0's slot; honest P0+P1+P2 reconstructed exact S_A!")

        # ---- TEST A5: Event 2 — Concurrent Opposing Race, SIGKILL Crash & Authenticated Restart, Cross-Event Isolation ----
        evt2, ep2, mat2, exp2 = "shz-pq-dlc-07-evt-002", 2, 230, 260
        print(f"\n[Test A5] Setting up {evt2} for concurrency race, SIGKILL crash/restart, and cross-event isolation...")
        res2_a, wall2_a = run_4party_outcome_setup(
            party_dirs, event_id=evt2, epoch=ep2, outcome="A", maturity=mat2, expiry=exp2,
            oracle_ids=oracle_ids, ca_bundle=ca_bundle, base_port=17900,
        )
        res2_b, wall2_b = run_4party_outcome_setup(
            party_dirs, event_id=evt2, epoch=ep2, outcome="B", maturity=mat2, expiry=exp2,
            oracle_ids=oracle_ids, ca_bundle=ca_bundle, base_port=18300,
        )
        assert all(r["status"] == "OK" for r in res2_a + res2_b)
        sigs2 = [run_party_cmd(p, party_dirs[p], ["sign-transcript", "--event-id", evt2, "--epoch", str(ep2)]) for p in range(4)]
        t_sha2 = sigs2[0]["transcript_sha256"]
        peer_bundle_2 = pub_dir / "peer_bundle_evt2.json"
        peer_bundle_2.write_text(json.dumps({
            str(p): {"transcript_sha256": sigs2[p]["transcript_sha256"], "slh_dsa_sig_hex": sigs2[p]["slh_dsa_sig_hex"], "slh_pub_pem": inits[p]["slh_pub_pem"]}
            for p in range(4)
        }))
        vers2 = [run_party_cmd(p, party_dirs[p], ["verify-transcript", "--event-id", evt2, "--epoch", str(ep2), "--peer-bundle-json", str(peer_bundle_2)]) for p in range(4)]
        assert all(v["status"] == "PRE_FUNDING_APPROVED" for v in vers2)

        # Spawn persistent isolated daemon for Party 0
        sock0 = party_dirs[0] / "daemon.sock"

        def _spawn_p0_daemon():
            t_d0 = time.perf_counter()
            proc = subprocess.Popen(
                [sys.executable, str(PARTY_SCRIPT), "--party-id", "0", "--state-dir", str(party_dirs[0]), "serve-daemon", "--socket-path", str(sock0)],
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
            )
            assert proc.stdout is not None
            line = proc.stdout.readline()
            assert line.startswith("DAEMON_READY"), f"Daemon failed: {line}"
            return proc, time.perf_counter() - t_d0

        d_proc, d_start_sec = _spawn_p0_daemon()
        try:
            # 8 concurrent threads racing 4x Outcome A vs 4x Outcome B against Party 0's daemon!
            reqs = [{"op": "release", "event_id": evt2, "epoch": ep2, "outcome": ("A" if i % 2 == 0 else "B")} for i in range(8)]
            with ThreadPoolExecutor(max_workers=8) as ex:
                race_res = list(ex.map(lambda r: rpc_daemon(sock0, r), reqs))
            new_list = [r for r in race_res if r["status"] == "RELEASED_NEW"]
            replay_list = [r for r in race_res if r["status"] == "RELEASED_IDEMPOTENT_REPLAY"]
            blocked_list = [r for r in race_res if r["status"] == "EQUIVOCATION_BLOCKED"]
            assert len(new_list) == 1 and len(replay_list) == 3 and len(blocked_list) == 4
            winner = new_list[0]["outcome"]
            opposing = "B" if winner == "A" else "A"
            winning_sig = new_list[0]["release_sig_hex"]
            assert all(r["outcome"] == winner and r["release_sig_hex"] == winning_sig for r in replay_list)
            assert all(r["prior_outcome"] == winner and r["requested_outcome"] == opposing for r in blocked_list)
            print(f"  Concurrent 8-thread race on P0: 1 NEW ({winner}), 3 IDEMPOTENT_REPLAY, 4 EQUIVOCATION_BLOCKED!")

            # SIGKILL crash & authenticated restart!
            old_pid = d_proc.pid
            os.kill(old_pid, signal.SIGKILL)
            d_proc.wait(timeout=5)
            t_rst0 = time.perf_counter()
            d_proc, restart_boot_sec = _spawn_p0_daemon()
            new_pid = d_proc.pid
            assert new_pid != old_pid
            post_crash_replay = rpc_daemon(sock0, {"op": "release", "event_id": evt2, "epoch": ep2, "outcome": winner})
            post_crash_oppose = rpc_daemon(sock0, {"op": "release", "event_id": evt2, "epoch": ep2, "outcome": opposing})
            restart_total_sec = time.perf_counter() - t_rst0
            assert post_crash_replay["status"] == "RELEASED_IDEMPOTENT_REPLAY"
            assert post_crash_replay["release_sig_hex"] == winning_sig
            assert post_crash_oppose["status"] == "EQUIVOCATION_BLOCKED"
            print(f"  SIGKILL crash & restart (pid {old_pid}->{new_pid}, {restart_total_sec*1e3:.1f} ms): durable replay exact, opposing blocked!")
        finally:
            d_proc.terminate()
            try:
                d_proc.wait(timeout=3)
            except subprocess.TimeoutExpired:
                d_proc.kill()

        # Cross-event isolation: submit Event 1's valid signed share against Event 2!
        hb2 = res2_b[0]["outcome_hash_hex"] if winner == "B" else res2_a[0]["outcome_hash_hex"]
        coms2_w = [bytes.fromhex(x) for x in (res2_b[0] if winner == "B" else res2_a[0])["share_commitments_hex"]]
        ctx2_w = bytes.fromhex((res2_b[0] if winner == "B" else res2_a[0])["ctx_hash_hex"])
        cross_evt = verify_and_reconstruct_authenticated(
            event_id=evt2, epoch=ep2, outcome=winner, transcript_sha256=t_sha2,
            ctx_hash=ctx2_w, target_hash=bytes.fromhex(hb2), share_commitments=coms2_w,
            peer_slh_pubs=peer_slh_pubs, submissions=[rels1[0], rels1[1], rels1[2]],
        )
        assert cross_evt["reconstructed"] is False
        assert all(x["reason"] == "cross_event_or_transcript_mismatch" for x in cross_evt["rejected_invalid"])
        print("  Cross-event replay rejected cleanly (3/3 rejected as cross_event_or_transcript_mismatch)!")

        # ---- TEST A6: Pre-Funding Abort Tests (Active MPC ctx mismatch + Tampered Transcript + Rogue PQ-mTLS cert) ----
        print("\n[Test A6] Testing pre-funding abort gates (MPC ctx mismatch, tampered transcript, rogue PQ-mTLS cert)...")
        evt3, ep3 = "shz-pq-dlc-07-evt-abort-ctx", 3
        res3_bad, _ = run_4party_outcome_setup(
            party_dirs, event_id=evt3, epoch=ep3, outcome="A", maturity=330, expiry=360,
            oracle_ids=oracle_ids, ca_bundle=ca_bundle, base_port=18700, corrupt_ctx_party=3,
        )
        assert all(r["status"] == "ABORTED_CONTEXT_MISMATCH" for r in res3_bad[:3])
        assert res3_bad[0]["mismatched_parties"] == [3]

        # A6b: Transcript tamper by P3 on Event 4
        evt4, ep4 = "shz-pq-dlc-07-evt-abort-sig", 4
        r4a, _ = run_4party_outcome_setup(party_dirs, event_id=evt4, epoch=ep4, outcome="A", maturity=430, expiry=460, oracle_ids=oracle_ids, ca_bundle=ca_bundle, base_port=19100)
        r4b, _ = run_4party_outcome_setup(party_dirs, event_id=evt4, epoch=ep4, outcome="B", maturity=430, expiry=460, oracle_ids=oracle_ids, ca_bundle=ca_bundle, base_port=19500)
        assert all(r["status"] == "OK" for r in r4a + r4b)
        sigs4 = [
            run_party_cmd(p, party_dirs[p], ["sign-transcript", "--event-id", evt4, "--epoch", str(ep4)] + (["--tamper-hash-a"] if p == 3 else []))
            for p in range(4)
        ]
        pb4 = pub_dir / "peer_bundle_evt4.json"
        pb4.write_text(json.dumps({
            str(p): {"transcript_sha256": sigs4[p]["transcript_sha256"], "slh_dsa_sig_hex": sigs4[p]["slh_dsa_sig_hex"], "slh_pub_pem": inits[p]["slh_pub_pem"]}
            for p in range(4)
        }))
        vers4 = [run_party_cmd(p, party_dirs[p], ["verify-transcript", "--event-id", evt4, "--epoch", str(ep4), "--peer-bundle-json", str(pb4)]) for p in range(4)]
        assert all(v["status"] == "PRE_FUNDING_ABORTED" for v in vers4[:3])
        # Verify honest Party 0 refuses release on unverified/aborted transcript!
        refuse4 = run_party_cmd(0, party_dirs[0], ["release", "--event-id", evt4, "--epoch", str(ep4), "--outcome", "A"])
        assert refuse4["status"] == "REJECTED_UNVERIFIED_TRANSCRIPT"

        # A6c: Rogue ML-DSA-65 client cert rejected by OpenSSL 3.6.3 PQ-mTLS 1.3 server!
        rogue_key = pub_dir / "rogue.key"
        rogue_crt = pub_dir / "rogue.crt"
        subprocess.run(
            [str(OPENSSL_BIN), "req", "-x509", "-newkey", "ml-dsa-65", "-nodes",
             "-keyout", str(rogue_key), "-out", str(rogue_crt), "-subj", "/CN=P1", "-days", "1"],
            check=True, capture_output=True,
        )
        srv_p = subprocess.Popen(
            [str(PQ_MTLS_BIN), "server", "19901", "127.0.0.1", "19902",
             str(party_dirs[0] / "mtls_cert.pem"), str(party_dirs[0] / "mtls_key.pem"),
             str(ca_bundle), "P", str(pub_dir / "rogue_test.json")],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
        )
        try:
            assert srv_p.stdout is not None and srv_p.stdout.readline().startswith("READY")
            # Open dummy backend port 19902 so proxy reaches TLS handshake
            dummy_s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            dummy_s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            dummy_s.bind(("127.0.0.1", 19902))
            dummy_s.listen(4)
            cli_res = subprocess.run(
                [str(OPENSSL_BIN), "s_client", "-connect", "127.0.0.1:19901",
                 "-cert", str(rogue_crt), "-key", str(rogue_key),
                 "-CAfile", str(ca_bundle), "-verify_return_error",
                 "-tls1_3", "-groups", "MLKEM768"],
                input="TEST\n", capture_output=True, text=True, timeout=10,
            )
            dummy_s.close()
            # Server rejects untrusted rogue cert during TLS 1.3 handshake!
            srv_p.terminate()
            _, srv_err = srv_p.communicate(timeout=5)
            rogue_rejected = ("TLS handshake failed" in srv_err) or (cli_res.returncode != 0) or ("certificate unknown" in cli_res.stderr.lower())
            assert rogue_rejected, f"Expected rogue ML-DSA-65 cert rejection, got stderr={srv_err!r} cli={cli_res.stderr!r}"
        finally:
            if srv_p.poll() is None:
                srv_p.kill()
        print("  All 3 pre-funding abort gates (MPC ctx mismatch, transcript tamper, rogue PQ-mTLS cert) PASSED!")

    total_wall = time.perf_counter() - t_all0

    receipt = {
        "schema": "shz-pq-dlc-07/track-a-distributed-oracle/v1",
        "captured_utc": datetime.now(timezone.utc).isoformat(),
        "total_wall_seconds": round(total_wall, 3),
        "execution_classification": "REAL_4_PROCESS_DISTRIBUTED_MALICIOUS_CCD_OVER_PQ_MTLS_1_3",
        "builds_and_pins": builds,
        "protocol_and_security_model": {
            "setup_mpc_protocol": "MP-SPDZ v0.4.4 malicious-ccd-party.x (-N 4 -T 1 -S 40 -c): active-secure honest-majority Shamir/CCD binary MPC over GF(2^40) with Beaver-triple sacrifice and communication-checked openings (ZERO OT, ZERO elliptic curves, ZERO centralized triples).",
            "setup_adversary_model": "Static active corruption of t <= 1 out of n = 4 parties (security with abort; NO claim of t = 2 active corruption security; NO claim of guaranteed output delivery without broadcast).",
            "release_threshold_model": "3-of-4 degree-2 Shamir reconstruction over GF(2^8)^32 computed inside setup MPC via linear GF(2^8) degree conversion (0 AND gates); survives 1 offline/corrupt oracle at reveal time.",
            "channel_assumptions": "Reviewed OpenSSL 3.6.3 RFC 8446 mutual-authenticated TLS 1.3 (TLS_AES_256_GCM_SHA384 + NIST FIPS 203 MLKEM768 key exchange + NIST FIPS 204 ML-DSA-65 mutual peer certificates; NO custom channel protocol). Runs synchronously over local loopback in this harness; WAN latency not measured.",
            "announcement_and_release_auth": "NIST FIPS 205 SLH-DSA-SHA2-128s (OpenSSL 3.6.3) over canonical versioned JSON binding event_id, epoch, maturity, expiry, oracle_ids, H_A, H_B, C_A, C_B.",
            "privacy_assumption_for_public_C_j": "Raw Shamir degree-2 shares satisfy information-theoretic 2-privacy; publishing C_j = SHA256(ctx_hash || j || share_j) reduces pre-release privacy to computational hiding/preimage resistance of SHA-256 (ROM / high-entropy 256-bit preimage). Private share delivery via share_j XOR m_j inside MPC is information-theoretically private given uniform m_j.",
            "direct_independent_hash_gate_baseline_retained": True,
            "production_custody_enabled": False,
        },
        "pq_dlc_06_simulator_audit": audit_06,
        "isolated_party_init_seconds_4_parties": round(init_sec, 4),
        "test_a1_event1_distributed_setup": {
            "event_id": evt1,
            "epoch": ep1,
            "maturity": mat1,
            "expiry": exp1,
            "outcome_a_hash_sha256": ha1,
            "outcome_b_hash_sha256": hb1,
            "distinct_outcome_hashes": ha1 != hb1,
            "coordinator_saw_zero_private_secrets": True,
            "outcome_a_telemetry": tel1_a,
            "outcome_b_telemetry": tel1_b,
            "transcript_sha256": t_sha1,
            "slh_dsa_sig_bytes": sigs1[0]["slh_dsa_sig_bytes"],
            "slh_dsa_sign_seconds_mean": round(sum(s["slh_sign_seconds"] for s in sigs1) / 4, 6),
            "slh_dsa_verify_4_peers_seconds": vers1[0]["slh_verify_seconds"],
            "all_4_parties_pre_funding_approved": True,
        },
        "test_a2_all_4_three_subsets_reconstruction": {
            "subsets": subset_results,
            "all_4_unique_match_H_A": True,
        },
        "test_a3_withheld_shares": {
            "one_withheld_reconstructed": withheld_1_ok["reconstructed"],
            "two_withheld_rejected_cleanly": not withheld_2_fail["reconstructed"],
            "two_withheld_reason": withheld_2_fail["reason"],
        },
        "test_a4_corrupt_share_and_slot_poisoning_defense": {
            "forged_p0_submitted_first_rejected": True,
            "honest_p0_slot_not_poisoned": True,
            "reconstructed_exact_H_A": poison_res["reconstructed"],
            "authenticated_equivocators_count": len(poison_res["authenticated_equivocators"]),
            "distinguishes_invalid_spam_from_equivocation": True,
        },
        "test_a5_durable_anti_equivocation_concurrency_crash_restart_cross_event": {
            "event_id": evt2,
            "epoch": ep2,
            "event2_outcome_a_telemetry": aggregate_outcome_telemetry(res2_a, wall2_a),
            "event2_outcome_b_telemetry": aggregate_outcome_telemetry(res2_b, wall2_b),
            "concurrent_8_thread_race": {
                "winner_outcome": winner,
                "released_new_count": len(new_list),
                "idempotent_replay_count": len(replay_list),
                "equivocation_blocked_count": len(blocked_list),
            },
            "sigkill_crash_and_authenticated_restart": {
                "daemon_initial_boot_seconds": round(d_start_sec, 4),
                "restart_boot_seconds": round(restart_boot_sec, 4),
                "restart_and_verify_total_seconds": round(restart_total_sec, 4),
                "post_crash_idempotent_replay_exact_sig": True,
                "post_crash_opposing_outcome_blocked": True,
            },
            "cross_event_replay_rejected_all_3": True,
        },
        "test_a6_pre_funding_aborts": {
            "mpc_context_mismatch_aborted_honest_parties": True,
            "mpc_context_mismatch_localized_party": [3],
            "tampered_transcript_aborted_pre_funding": True,
            "unverified_transcript_release_refused": True,
            "rogue_ml_dsa_65_cert_rejected_by_pq_mtls_1_3": True,
        },
        "all_track_a_tests_passed": True,
    }

    out_path = HERE / "receipts/track_a_distributed_oracle.json"
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(receipt, indent=2, sort_keys=True) + "\n")
    print(f"\nALL TRACK A TESTS PASSED in {total_wall:.2f} s! Wrote {out_path}")


if __name__ == "__main__":
    main()
