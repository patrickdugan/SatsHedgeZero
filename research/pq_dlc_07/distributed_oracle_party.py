#!/usr/bin/env python3
"""PQ-DLC-07: Isolated Per-Party Distributed Threshold Oracle Process.

Each of the 4 oracle parties (p in {0, 1, 2, 3}) executes as a separate OS process
operating strictly within its own isolated `--state-dir` (`party_p/`):
  - Holds ONLY its own private SLH-DSA-SHA2-128s signing key (OpenSSL 3.6.3 FIPS 205),
    its own private ML-DSA-65 mutual-TLS 1.3 keypair (OpenSSL 3.6.3 FIPS 204),
    its own durable SQLite WAL+FULL anti-equivocation database (`state.sqlite`),
    and its own ephemeral private MPC inputs (`a0, a1, a2, mask`, wiped immediately after setup).
  - Never accesses any other party's state directory.
  - Communicates with peer parties during setup exclusively via MP-SPDZ v0.4.4
    `malicious-ccd-party.x -N 4 -T 1 -c -S 40` wrapped inside genuine OpenSSL 3.6.3
    mutual-authenticated TLS 1.3 (`TLS_AES_256_GCM_SHA384` + `MLKEM768` + `ML-DSA-65`).
  - Returns ONLY public commitments, signed transcripts, and telemetry to the coordinator.
"""
from __future__ import annotations

import argparse
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import signal
import socket
import sqlite3
import struct
import subprocess
import sys
import tempfile
import threading
import time
from typing import Any

OPENSSL_BIN = Path("/opt/gitlab/embedded/bin/openssl")
MP_SPDZ_DIR = Path.home() / "pq-dlc-07/deps/mp-spdz-0.4.4"
PQ_MTLS_PROXY = Path.home() / "pq-dlc-07/builds/pq_mtls_proxy"

TRANSCRIPT_VERSION = "shz-pq-dlc-07/oracle-transcript/v1"
RELEASE_VERSION = "shz-pq-dlc-07/oracle-release/v1"
SHARE_COMMIT_DOMAIN = b"SHZ/PQ-DLC-07/share-commit/v1\0"


def canonical_json(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode("utf-8")


def outcome_context_hash(
    *,
    event_id: str,
    outcome: str,
    maturity: int,
    expiry: int,
    epoch: int,
    oracle_ids: list[str],
    version: str = TRANSCRIPT_VERSION,
) -> bytes:
    """Full 256-bit domain-separated context hash binding event, outcome, times, epoch, oracles, version."""
    oracle_ids_hash = hashlib.sha256(canonical_json(oracle_ids)).digest()
    payload = (
        SHARE_COMMIT_DOMAIN
        + version.encode("utf-8") + b"\0"
        + event_id.encode("utf-8") + b"\0"
        + outcome.encode("utf-8") + b"\0"
        + struct.pack(">QQQ", maturity, expiry, epoch)
        + oracle_ids_hash
    )
    return hashlib.sha256(payload).digest()


def share_commitment(ctx_hash: bytes, party_id: int, share: bytes) -> bytes:
    assert len(ctx_hash) == 32 and 0 <= party_id < 4 and len(share) == 32
    return hashlib.sha256(ctx_hash + bytes([party_id]) + share).digest()


def transcript_payload(
    *,
    event_id: str,
    epoch: int,
    maturity: int,
    expiry: int,
    oracle_ids: list[str],
    hash_a: str,
    hash_b: str,
    coms_a: list[str],
    coms_b: list[str],
    version: str = TRANSCRIPT_VERSION,
) -> bytes:
    return canonical_json({
        "version": version,
        "event_id": event_id,
        "epoch": epoch,
        "maturity": maturity,
        "expiry": expiry,
        "oracle_ids": oracle_ids,
        "hash_a": hash_a,
        "hash_b": hash_b,
        "share_commitments_a": coms_a,
        "share_commitments_b": coms_b,
    })


def release_payload(
    *,
    event_id: str,
    epoch: int,
    outcome: str,
    party_id: int,
    share_hex: str,
    transcript_sha256: str,
    version: str = RELEASE_VERSION,
) -> bytes:
    return canonical_json({
        "version": version,
        "event_id": event_id,
        "epoch": epoch,
        "outcome": outcome,
        "party_id": party_id,
        "x_point": party_id + 1,
        "share_hex": share_hex,
        "transcript_sha256": transcript_sha256,
    })


def slh_sign(key_pem: Path, message: bytes) -> tuple[bytes, float]:
    t0 = time.perf_counter()
    with tempfile.TemporaryDirectory(prefix="slh-sign-") as td:
        msg_p = Path(td) / "msg.bin"
        sig_p = Path(td) / "sig.bin"
        msg_p.write_bytes(message)
        subprocess.run(
            [str(OPENSSL_BIN), "pkeyutl", "-sign", "-inkey", str(key_pem),
             "-rawin", "-in", str(msg_p), "-out", str(sig_p)],
            check=True, capture_output=True,
        )
        sig = sig_p.read_bytes()
    return sig, time.perf_counter() - t0


def slh_verify(pub_pem: Path, message: bytes, sig: bytes) -> tuple[bool, float]:
    t0 = time.perf_counter()
    with tempfile.TemporaryDirectory(prefix="slh-ver-") as td:
        msg_p = Path(td) / "msg.bin"
        sig_p = Path(td) / "sig.bin"
        msg_p.write_bytes(message)
        sig_p.write_bytes(sig)
        res = subprocess.run(
            [str(OPENSSL_BIN), "pkeyutl", "-verify", "-pubin", "-inkey", str(pub_pem),
             "-rawin", "-in", str(msg_p), "-sigfile", str(sig_p)],
            capture_output=True,
        )
    return res.returncode == 0, time.perf_counter() - t0


def open_db(state_dir: Path) -> sqlite3.Connection:
    db_path = state_dir / "state.sqlite"
    conn = sqlite3.connect(str(db_path), timeout=30.0, isolation_level=None)
    conn.execute("PRAGMA journal_mode=WAL;")
    conn.execute("PRAGMA synchronous=FULL;")
    conn.execute("PRAGMA foreign_keys=ON;")
    conn.execute("""
        CREATE TABLE IF NOT EXISTS outcome_shares (
            event_id TEXT NOT NULL,
            epoch INTEGER NOT NULL,
            outcome TEXT NOT NULL,
            maturity INTEGER NOT NULL,
            expiry INTEGER NOT NULL,
            ctx_hash_hex TEXT NOT NULL,
            outcome_hash_hex TEXT NOT NULL,
            share_hex TEXT NOT NULL,
            coms_json TEXT NOT NULL,
            oracle_ids_json TEXT NOT NULL,
            PRIMARY KEY (event_id, epoch, outcome)
        )
    """)
    conn.execute("""
        CREATE TABLE IF NOT EXISTS transcripts (
            event_id TEXT NOT NULL,
            epoch INTEGER NOT NULL,
            maturity INTEGER NOT NULL,
            expiry INTEGER NOT NULL,
            transcript_sha256 TEXT NOT NULL,
            transcript_json TEXT NOT NULL,
            peer_sigs_verified INTEGER NOT NULL DEFAULT 0,
            PRIMARY KEY (event_id, epoch)
        )
    """)
    conn.execute("""
        CREATE TABLE IF NOT EXISTS decisions (
            event_id TEXT NOT NULL,
            epoch INTEGER NOT NULL,
            decided_outcome TEXT NOT NULL,
            transcript_sha256 TEXT NOT NULL,
            release_sig_hex TEXT NOT NULL,
            decided_utc TEXT NOT NULL,
            PRIMARY KEY (event_id, epoch)
        )
    """)
    return conn


def bytes_to_u32_words(b: bytes) -> list[int]:
    assert len(b) == 32
    return [struct.unpack(">I", b[4 * i : 4 * (i + 1)])[0] for i in range(8)]


def words_to_bytes(words: list[int]) -> bytes:
    assert len(words) == 8
    return b"".join(struct.pack(">I", w & 0xFFFFFFFF) for w in words)


def parse_mpc_stdout(stdout: str) -> dict[str, bytes]:
    buckets: dict[str, list[int | None]] = {}
    for line in stdout.splitlines():
        m = re.match(r"^([A-Z0-9]+)_(\d+)=(-?\d+)$", line.strip())
        if not m:
            continue
        label, idx_s, val_s = m.group(1), int(m.group(2)), int(m.group(3))
        if label not in buckets:
            buckets[label] = [None] * 8
        buckets[label][idx_s] = val_s & 0xFFFFFFFF
    out: dict[str, bytes] = {}
    for label, arr in buckets.items():
        if any(v is None for v in arr):
            raise RuntimeError(f"Incomplete MPC output bucket {label}")
        out[label] = words_to_bytes([int(v) for v in arr])
    return out


def parse_mpc_stderr(stderr: str) -> dict[str, Any]:
    stats: dict[str, Any] = {}
    m_on = re.search(
        r"Spent ([0-9.eE+-]+) seconds \(([0-9.eE+-]+) MB, (\d+) rounds, ([0-9.eE+-]+) CPU seconds, ([0-9.eE+-]+) communication seconds\) on the online phase "
        r"and ([0-9.eE+-]+) seconds \(([0-9.eE+-]+) MB, (\d+) rounds, ([0-9.eE+-]+) CPU seconds, ([0-9.eE+-]+) communication seconds\) on the preprocessing/offline phase",
        stderr,
    )
    if m_on:
        stats["online_seconds"] = float(m_on.group(1))
        stats["online_mb"] = float(m_on.group(2))
        stats["online_rounds"] = int(m_on.group(3))
        stats["online_cpu_seconds"] = float(m_on.group(4))
        stats["online_comm_seconds"] = float(m_on.group(5))
        stats["prep_seconds"] = float(m_on.group(6))
        stats["prep_mb"] = float(m_on.group(7))
        stats["prep_rounds"] = int(m_on.group(8))
        stats["prep_cpu_seconds"] = float(m_on.group(9))
        stats["prep_comm_seconds"] = float(m_on.group(10))
    m_t = re.search(r"Time = ([0-9.eE+-]+) seconds", stderr)
    if m_t:
        stats["total_mpc_seconds"] = float(m_t.group(1))
    m_d = re.search(r"Data sent = ([0-9.eE+-]+) MB in ~(\d+) rounds", stderr)
    if m_d:
        stats["party_data_sent_mb"] = float(m_d.group(1))
        stats["party_rounds_total"] = int(m_d.group(2))
    m_g = re.search(r"Global data sent = ([0-9.eE+-]+) MB", stderr)
    if m_g:
        stats["global_data_sent_mb"] = float(m_g.group(1))
    m_tr = re.search(r"(\d+)\s+Triples", stderr)
    if m_tr:
        stats["bit_triples_used"] = int(m_tr.group(1))
    return stats


def cmd_init(args) -> dict[str, Any]:
    sdir = Path(args.state_dir)
    sdir.mkdir(parents=True, exist_ok=True)
    p = args.party_id

    # 1. Generate FIPS 205 SLH-DSA-SHA2-128s signing identity keypair
    slh_key = sdir / "slh_dsa_key.pem"
    slh_pub = sdir / "slh_dsa_pub.pem"
    subprocess.run(
        [str(OPENSSL_BIN), "genpkey", "-algorithm", "SLH-DSA-SHA2-128s", "-out", str(slh_key)],
        check=True, capture_output=True,
    )
    subprocess.run(
        [str(OPENSSL_BIN), "pkey", "-in", str(slh_key), "-pubout", "-out", str(slh_pub)],
        check=True, capture_output=True,
    )

    # 2. Generate FIPS 204 ML-DSA-65 mutual-TLS 1.3 X.509 certificate (CN=P{p})
    mtls_key = sdir / "mtls_key.pem"
    mtls_cert = sdir / "mtls_cert.pem"
    subprocess.run(
        [str(OPENSSL_BIN), "req", "-x509", "-newkey", "ml-dsa-65", "-nodes",
         "-keyout", str(mtls_key), "-out", str(mtls_cert),
         "-subj", f"/CN=P{p}", "-days", "30"],
        check=True, capture_output=True,
    )

    # 3. Initialize isolated SQLite WAL+FULL database
    conn = open_db(sdir)
    conn.close()

    oracle_id = f"P{p}:{hashlib.sha256(slh_pub.read_bytes()).hexdigest()[:16]}"
    (sdir / "oracle_id.txt").write_text(oracle_id)
    return {
        "party_id": p,
        "oracle_id": oracle_id,
        "slh_pub_pem": slh_pub.read_text(),
        "mtls_cert_pem": mtls_cert.read_text(),
        "slh_pub_sha256": hashlib.sha256(slh_pub.read_bytes()).hexdigest(),
        "mtls_cert_sha256": hashlib.sha256(mtls_cert.read_bytes()).hexdigest(),
    }


def _start_proxy(cmd: list[str]) -> subprocess.Popen:
    proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    assert proc.stdout is not None
    line = proc.stdout.readline()
    if not line.startswith("READY"):
        err = proc.stderr.read() if proc.stderr else ""
        proc.kill()
        raise RuntimeError(f"pq_mtls_proxy failed to start: {line!r} {err!r}")
    return proc


def cmd_setup_outcome(args) -> dict[str, Any]:
    sdir = Path(args.state_dir)
    p = args.party_id
    oracle_ids = json.loads(args.oracle_ids_json)
    base_port = args.base_port
    ca_bundle = Path(args.ca_bundle)

    ctx_hash = outcome_context_hash(
        event_id=args.event_id,
        outcome=args.outcome,
        maturity=args.maturity,
        expiry=args.expiry,
        epoch=args.epoch,
        oracle_ids=oracle_ids,
    )
    # Optional negative test: party injects corrupted context hash
    mpc_ctx = ctx_hash
    if args.corrupt_ctx:
        b = bytearray(ctx_hash)
        b[0] ^= 0xFF
        mpc_ctx = bytes(b)

    # Party generates its OWN private polynomial coeffs (a0, a1, a2) and private OTP mask locally!
    a0 = secrets.token_bytes(32)
    a1 = secrets.token_bytes(32)
    a2 = secrets.token_bytes(32)
    otp_mask = secrets.token_bytes(32)

    work = sdir / f"mpc_{args.event_id}_{args.epoch}_{args.outcome}"
    work.mkdir(parents=True, exist_ok=True)
    input_prefix = work / "Input"
    input_file = work / f"Input-P{p}-0"
    all_words = (
        bytes_to_u32_words(mpc_ctx)
        + bytes_to_u32_words(a0)
        + bytes_to_u32_words(a1)
        + bytes_to_u32_words(a2)
        + bytes_to_u32_words(otp_mask)
    )
    input_file.write_text(" ".join(str(w) for w in all_words) + "\n")

    # Port layout (100% isolated per-party PQ-mTLS 1.3 tunnels!):
    #   MP-SPDZ local listen port for party p:    base + p
    #   PQ-mTLS inbound server port for party p:  base + 100 + p  -> forwards to 127.0.0.1:(base + p)
    #   PQ-mTLS outbound client port p -> j<p:    base + 200 + 10*p + j -> connects over MLKEM768+ML-DSA-65 mTLS to 127.0.0.1:(base + 100 + j)
    mtls_cert = sdir / "mtls_cert.pem"
    mtls_key = sdir / "mtls_key.pem"
    proxies: list[subprocess.Popen] = []
    stat_files: list[Path] = []

    try:
        # Inbound PQ-mTLS server for party p (accepts connections from j > p)
        if p < 3:
            srv_stat = work / f"pq_mtls_server_P{p}.json"
            stat_files.append(srv_stat)
            proxies.append(_start_proxy([
                str(PQ_MTLS_PROXY), "server", str(base_port + 100 + p),
                "127.0.0.1", str(base_port + p),
                str(mtls_cert), str(mtls_key), str(ca_bundle),
                "P", str(srv_stat),
            ]))

        # Outbound PQ-mTLS clients for party p -> peer j (j < p), pinning exact peer CN=P{j}
        for j in range(p):
            cli_stat = work / f"pq_mtls_client_P{p}_to_P{j}.json"
            stat_files.append(cli_stat)
            proxies.append(_start_proxy([
                str(PQ_MTLS_PROXY), "client", str(base_port + 200 + 10 * p + j),
                "127.0.0.1", str(base_port + 100 + j),
                str(mtls_cert), str(mtls_key), str(ca_bundle),
                f"P{j}", str(cli_stat),
            ]))

        # Write party p's private hosts.txt routing every peer j < p through party p's PQ-mTLS proxy!
        hosts_lines = []
        for j in range(4):
            if j == p:
                hosts_lines.append(f"127.0.0.1:{base_port + p}")
            elif j < p:
                hosts_lines.append(f"127.0.0.1:{base_port + 200 + 10 * p + j}")
            else:
                hosts_lines.append(f"127.0.0.1:{base_port + 100 + j}")
        hosts_file = work / f"hosts_P{p}.txt"
        hosts_file.write_text("\n".join(hosts_lines) + "\n")

        # Wait briefly on barrier file so all 4 parties' PQ-mTLS servers are listening before MP-SPDZ connects
        if args.barrier_dir:
            bdir = Path(args.barrier_dir)
            (bdir / f"ready_P{p}").write_text("1")
            deadline = time.monotonic() + 20.0
            while time.monotonic() < deadline:
                if all((bdir / f"ready_P{k}").exists() for k in range(4)):
                    break
                time.sleep(0.02)

        t_mpc0 = time.perf_counter()
        mp_cmd = [
            str(MP_SPDZ_DIR / "bin/Linux-adx/malicious-ccd-party.x"),
            "-N", "4", "-T", "1", "-S", "40", "-c", "-v",
            "-ip", str(hosts_file),
            "-IF", str(input_prefix),
            "-OF", ".",
            "-p", str(p),
            "oracle_setup_ccd",
        ]
        res = subprocess.run(
            mp_cmd,
            cwd=str(MP_SPDZ_DIR),
            capture_output=True,
            text=True,
            timeout=120,
        )
        mpc_wall = time.perf_counter() - t_mpc0
        if res.returncode != 0:
            raise RuntimeError(f"MP-SPDZ P{p} exited {res.returncode}: {res.stderr[-800:]}")

        parsed = parse_mpc_stdout(res.stdout)
        mpc_stats = parse_mpc_stderr(res.stderr)
        mpc_stats["wall_seconds"] = round(mpc_wall, 6)

        # Verify ALL 4 parties committed to the EXACT SAME public context hash!
        ctxs = [parsed[f"CTX{k}"] for k in range(4)]
        if any(c != ctx_hash for c in ctxs):
            mismatched = [k for k, c in enumerate(ctxs) if c != ctx_hash]
            return {
                "party_id": p,
                "status": "ABORTED_CONTEXT_MISMATCH",
                "mismatched_parties": mismatched,
                "mpc_stats": mpc_stats,
            }

        H = parsed["H"]
        coms = [parsed[f"COM{j}"] for j in range(4)]
        masked_mine = parsed[f"MASKED{p}"]

        # Locally unmask ONLY party p's own degree-2 release share using private otp_mask!
        my_share = bytes(a ^ b for a, b in zip(masked_mine, otp_mask))
        # Independently verify local share matches MPC-computed public commitment C_p!
        if share_commitment(ctx_hash, p, my_share) != coms[p]:
            raise RuntimeError(f"Party {p} unmasked share failed C_{p} consistency verification!")

        # Persist ONLY party p's private share in party p's isolated SQLite DB
        conn = open_db(sdir)
        conn.execute("BEGIN IMMEDIATE")
        conn.execute(
            """INSERT OR REPLACE INTO outcome_shares
               (event_id, epoch, outcome, maturity, expiry, ctx_hash_hex, outcome_hash_hex, share_hex, coms_json, oracle_ids_json)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            (
                args.event_id, args.epoch, args.outcome, args.maturity, args.expiry,
                ctx_hash.hex(), H.hex(), my_share.hex(),
                json.dumps([c.hex() for c in coms]),
                json.dumps(oracle_ids),
            ),
        )
        conn.execute("COMMIT")
        conn.close()
    finally:
        # Wipe ephemeral private MPC input file & secrets immediately!
        if input_file.exists():
            input_file.write_bytes(b"\x00" * input_file.stat().st_size)
            input_file.unlink()
        # Gracefully stop proxies so stats flush cleanly
        for pr in proxies:
            pr.terminate()
        for pr in proxies:
            try:
                pr.wait(timeout=3)
            except subprocess.TimeoutExpired:
                pr.kill()

    proxy_stats = []
    for sf in stat_files:
        if sf.exists():
            proxy_stats.append(json.loads(sf.read_text()))

    # Return ONLY PUBLIC outputs + telemetry to coordinator (ZERO private share / mask / input bytes!)
    return {
        "party_id": p,
        "status": "OK",
        "event_id": args.event_id,
        "epoch": args.epoch,
        "outcome": args.outcome,
        "ctx_hash_hex": ctx_hash.hex(),
        "outcome_hash_hex": H.hex(),
        "share_commitments_hex": [c.hex() for c in coms],
        "mpc_stats": mpc_stats,
        "pq_mtls_stats": proxy_stats,
    }


def cmd_sign_transcript(args) -> dict[str, Any]:
    sdir = Path(args.state_dir)
    p = args.party_id
    conn = open_db(sdir)
    row_a = conn.execute(
        "SELECT maturity, expiry, outcome_hash_hex, coms_json, oracle_ids_json FROM outcome_shares WHERE event_id=? AND epoch=? AND outcome='A'",
        (args.event_id, args.epoch),
    ).fetchone()
    row_b = conn.execute(
        "SELECT maturity, expiry, outcome_hash_hex, coms_json, oracle_ids_json FROM outcome_shares WHERE event_id=? AND epoch=? AND outcome='B'",
        (args.event_id, args.epoch),
    ).fetchone()
    if not row_a or not row_b:
        conn.close()
        raise RuntimeError(f"Party {p} missing setup shares for event {args.event_id}")
    mat, exp, ha, ca_j, oids_j = row_a
    mat_b, exp_b, hb, cb_j, oids_b = row_b
    assert (mat, exp, oids_j) == (mat_b, exp_b, oids_b) and ha != hb

    if args.tamper_hash_a:
        ha = hashlib.sha256(b"tampered-" + bytes.fromhex(ha)).hexdigest()

    payload = transcript_payload(
        event_id=args.event_id,
        epoch=args.epoch,
        maturity=mat,
        expiry=exp,
        oracle_ids=json.loads(oids_j),
        hash_a=ha,
        hash_b=hb,
        coms_a=json.loads(ca_j),
        coms_b=json.loads(cb_j),
    )
    t_sha = hashlib.sha256(payload).hexdigest()
    sig, sign_sec = slh_sign(sdir / "slh_dsa_key.pem", payload)

    conn.execute("BEGIN IMMEDIATE")
    conn.execute(
        """INSERT OR REPLACE INTO transcripts
           (event_id, epoch, maturity, expiry, transcript_sha256, transcript_json, peer_sigs_verified)
           VALUES (?, ?, ?, ?, ?, ?, 0)""",
        (args.event_id, args.epoch, mat, exp, t_sha, payload.decode("utf-8")),
    )
    conn.execute("COMMIT")
    conn.close()

    return {
        "party_id": p,
        "transcript_sha256": t_sha,
        "transcript_json": payload.decode("utf-8"),
        "slh_dsa_sig_hex": sig.hex(),
        "slh_dsa_sig_bytes": len(sig),
        "slh_sign_seconds": round(sign_sec, 6),
    }


def cmd_verify_transcript(args) -> dict[str, Any]:
    sdir = Path(args.state_dir)
    p = args.party_id
    peer_bundle = json.loads(Path(args.peer_bundle_json).read_text())
    conn = open_db(sdir)
    row = conn.execute(
        "SELECT transcript_sha256, transcript_json FROM transcripts WHERE event_id=? AND epoch=?",
        (args.event_id, args.epoch),
    ).fetchone()
    if not row:
        conn.close()
        raise RuntimeError(f"Party {p} has no local transcript for {args.event_id}")
    local_sha, local_json = row
    local_bytes = local_json.encode("utf-8")

    verified = 0
    total_ver_sec = 0.0
    failures = []
    with tempfile.TemporaryDirectory(prefix="peer-pubs-") as td:
        for k in range(4):
            entry = peer_bundle[str(k)]
            if entry["transcript_sha256"] != local_sha:
                failures.append({"peer": k, "reason": "transcript_sha256_mismatch"})
                continue
            pub_p = Path(td) / f"pub_{k}.pem"
            pub_p.write_text(entry["slh_pub_pem"])
            ok, vsec = slh_verify(pub_p, local_bytes, bytes.fromhex(entry["slh_dsa_sig_hex"]))
            total_ver_sec += vsec
            if not ok:
                failures.append({"peer": k, "reason": "invalid_slh_dsa_signature"})
            else:
                verified += 1

    if verified == 4 and not failures:
        conn.execute("BEGIN IMMEDIATE")
        conn.execute(
            "UPDATE transcripts SET peer_sigs_verified=1 WHERE event_id=? AND epoch=?",
            (args.event_id, args.epoch),
        )
        conn.execute("COMMIT")
        conn.close()
        return {
            "party_id": p,
            "status": "PRE_FUNDING_APPROVED",
            "verified_peers": 4,
            "slh_verify_seconds": round(total_ver_sec, 6),
            "transcript_sha256": local_sha,
        }
    conn.close()
    return {
        "party_id": p,
        "status": "PRE_FUNDING_ABORTED",
        "verified_peers": verified,
        "failures": failures,
        "slh_verify_seconds": round(total_ver_sec, 6),
    }


def _atomic_release(sdir: Path, p: int, event_id: str, epoch: int, outcome: str) -> dict[str, Any]:
    if outcome not in ("A", "B"):
        raise ValueError(f"Invalid outcome {outcome!r}")
    t0 = time.perf_counter()
    conn = open_db(sdir)
    try:
        conn.execute("BEGIN IMMEDIATE")
        trow = conn.execute(
            "SELECT transcript_sha256, peer_sigs_verified FROM transcripts WHERE event_id=? AND epoch=?",
            (event_id, epoch),
        ).fetchone()
        if not trow or trow[1] != 1:
            conn.execute("ROLLBACK")
            return {"party_id": p, "status": "REJECTED_UNVERIFIED_TRANSCRIPT"}
        t_sha = trow[0]

        srow = conn.execute(
            "SELECT share_hex FROM outcome_shares WHERE event_id=? AND epoch=? AND outcome=?",
            (event_id, epoch, outcome),
        ).fetchone()
        if not srow:
            conn.execute("ROLLBACK")
            return {"party_id": p, "status": "REJECTED_UNKNOWN_EVENT"}
        share_hex = srow[0]

        drow = conn.execute(
            "SELECT decided_outcome, release_sig_hex FROM decisions WHERE event_id=? AND epoch=?",
            (event_id, epoch),
        ).fetchone()
        if drow is not None:
            prior_outcome, prior_sig = drow
            conn.execute("ROLLBACK")
            if prior_outcome != outcome:
                return {
                    "party_id": p,
                    "status": "EQUIVOCATION_BLOCKED",
                    "prior_outcome": prior_outcome,
                    "requested_outcome": outcome,
                    "elapsed_seconds": round(time.perf_counter() - t0, 6),
                }
            # Idempotent replay of exact signed release message!
            return {
                "party_id": p,
                "status": "RELEASED_IDEMPOTENT_REPLAY",
                "event_id": event_id,
                "epoch": epoch,
                "outcome": outcome,
                "x_point": p + 1,
                "share_hex": share_hex,
                "transcript_sha256": t_sha,
                "release_sig_hex": prior_sig,
                "elapsed_seconds": round(time.perf_counter() - t0, 6),
            }

        # Fresh durable decision: sign with SLH-DSA-SHA2-128s and commit atomically!
        rel_bytes = release_payload(
            event_id=event_id,
            epoch=epoch,
            outcome=outcome,
            party_id=p,
            share_hex=share_hex,
            transcript_sha256=t_sha,
        )
        sig, sign_sec = slh_sign(sdir / "slh_dsa_key.pem", rel_bytes)
        conn.execute(
            """INSERT INTO decisions (event_id, epoch, decided_outcome, transcript_sha256, release_sig_hex, decided_utc)
               VALUES (?, ?, ?, ?, ?, ?)""",
            (event_id, epoch, outcome, t_sha, sig.hex(), datetime.now(timezone.utc).isoformat()),
        )
        conn.execute("COMMIT")
        return {
            "party_id": p,
            "status": "RELEASED_NEW",
            "event_id": event_id,
            "epoch": epoch,
            "outcome": outcome,
            "x_point": p + 1,
            "share_hex": share_hex,
            "transcript_sha256": t_sha,
            "release_sig_hex": sig.hex(),
            "slh_sign_seconds": round(sign_sec, 6),
            "elapsed_seconds": round(time.perf_counter() - t0, 6),
        }
    finally:
        conn.close()


def cmd_release(args) -> dict[str, Any]:
    return _atomic_release(Path(args.state_dir), args.party_id, args.event_id, args.epoch, args.outcome)


def cmd_serve_daemon(args) -> None:
    """Persistent isolated Unix-domain socket daemon for live concurrency + SIGKILL crash/restart testing."""
    sdir = Path(args.state_dir)
    sock_path = Path(args.socket_path)
    if sock_path.exists():
        sock_path.unlink()
    srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    srv.bind(str(sock_path))
    srv.listen(32)
    stop_flag = False

    def _sig(_s, _f):
        nonlocal stop_flag
        stop_flag = True

    signal.signal(signal.SIGTERM, _sig)
    signal.signal(signal.SIGINT, _sig)
    print(f"DAEMON_READY party={args.party_id} pid={os.getpid()}", flush=True)

    def _handle(conn_sock: socket.socket):
        try:
            data = b""
            while not data.endswith(b"\n"):
                chunk = conn_sock.recv(4096)
                if not chunk:
                    break
                data += chunk
            if not data:
                return
            req = json.loads(data.decode("utf-8"))
            if req.get("op") == "release":
                resp = _atomic_release(sdir, args.party_id, req["event_id"], int(req["epoch"]), req["outcome"])
            elif req.get("op") == "ping":
                resp = {"party_id": args.party_id, "pid": os.getpid(), "status": "ALIVE"}
            else:
                resp = {"status": "UNKNOWN_OP"}
            conn_sock.sendall((json.dumps(resp) + "\n").encode("utf-8"))
        finally:
            conn_sock.close()

    srv.settimeout(0.2)
    while not stop_flag:
        try:
            c, _ = srv.accept()
            threading.Thread(target=_handle, args=(c,), daemon=True).start()
        except socket.timeout:
            continue
    srv.close()
    if sock_path.exists():
        sock_path.unlink()


def main() -> None:
    ap = argparse.ArgumentParser(description="PQ-DLC-07 Isolated Oracle Party Process")
    ap.add_argument("--party-id", type=int, required=True, choices=[0, 1, 2, 3])
    ap.add_argument("--state-dir", required=True)
    sub = ap.add_subparsers(dest="cmd", required=True)

    sub.add_parser("init")

    p_su = sub.add_parser("setup-outcome")
    p_su.add_argument("--event-id", required=True)
    p_su.add_argument("--epoch", type=int, required=True)
    p_su.add_argument("--outcome", required=True, choices=["A", "B"])
    p_su.add_argument("--maturity", type=int, required=True)
    p_su.add_argument("--expiry", type=int, required=True)
    p_su.add_argument("--oracle-ids-json", required=True)
    p_su.add_argument("--base-port", type=int, required=True)
    p_su.add_argument("--ca-bundle", required=True)
    p_su.add_argument("--barrier-dir", default="")
    p_su.add_argument("--corrupt-ctx", action="store_true")

    p_st = sub.add_parser("sign-transcript")
    p_st.add_argument("--event-id", required=True)
    p_st.add_argument("--epoch", type=int, required=True)
    p_st.add_argument("--tamper-hash-a", action="store_true")

    p_vt = sub.add_parser("verify-transcript")
    p_vt.add_argument("--event-id", required=True)
    p_vt.add_argument("--epoch", type=int, required=True)
    p_vt.add_argument("--peer-bundle-json", required=True)

    p_rl = sub.add_parser("release")
    p_rl.add_argument("--event-id", required=True)
    p_rl.add_argument("--epoch", type=int, required=True)
    p_rl.add_argument("--outcome", required=True, choices=["A", "B"])

    p_dm = sub.add_parser("serve-daemon")
    p_dm.add_argument("--socket-path", required=True)

    args = ap.parse_args()
    if args.cmd == "serve-daemon":
        cmd_serve_daemon(args)
        return

    dispatch = {
        "init": cmd_init,
        "setup-outcome": cmd_setup_outcome,
        "sign-transcript": cmd_sign_transcript,
        "verify-transcript": cmd_verify_transcript,
        "release": cmd_release,
    }
    res = dispatch[args.cmd](args)
    print(json.dumps(res, sort_keys=True))


if __name__ == "__main__":
    main()
