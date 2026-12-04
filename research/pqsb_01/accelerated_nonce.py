"""CPU/CUDA transport for explicit random 256-bit nonce samples.

The job contains one fixed transaction and its hash prefix states. Nonce buffers
come from secrets.token_bytes. Full entropy generation, process launches and
transfer costs are retained separately from kernel timing.
"""
from __future__ import annotations

import hashlib
from pathlib import Path
import secrets
import struct
import subprocess
import tempfile
import time

from nonce_reference import append_nonce, set_nonce


def padded(data: bytes, total_length: int | None = None) -> bytes:
    size = len(data) if total_length is None else total_length
    return data + b"\x80" + bytes((55 - len(data)) % 64) + struct.pack(">Q", size * 8)


def job_bytes(lock, tx, amount: int) -> bytes:
    from qsb2 import predicate as pr, solver
    if not 1 <= lock.h <= 10 or not 1 <= lock.n <= 127:
        raise ValueError("kernel supports 1..10 positions and 1..127 commitments")
    if tx.outputs[-1] != (0, b"\x6a\x20" + bytes(32)):
        raise ValueError("last output must be a zero placeholder nonce")
    order = sorted(range(lock.h), key=lambda i: lock.D[i])
    targets = sorted((s % pr.N, j * 2 + neg)
                     for j, value in enumerate(lock.s) for s, neg in ((value, 0), (-value, 1)))
    out = bytearray(b"PQSB256\0" + struct.pack("<II", lock.h, len(targets)))
    out += struct.pack("<" + "I" * lock.h, *order)
    for value, index in targets:
        out += value.to_bytes(32, "little") + struct.pack("<I", index)
    for d in lock.D:
        low, high = pr.bounds(d)
        out += high.to_bytes(32, "little") + (low - 1).to_bytes(32, "little")
    outputs = tx.outputs_bytes()
    encoded = padded(outputs)
    if len(encoded) > 256:
        raise ValueError("kernel supports at most 247 serialized output bytes")
    out += struct.pack("<II", len(encoded) // 64, len(outputs) - 32) + encoded
    for at in lock.codes:
        pre = tx.bip143_preimage(0, lock.script[at:], amount)
        change = len(pre) - 40
        cut = change // 64 * 64
        tail = padded(pre[cut:], len(pre))
        if len(tail) > 128:
            raise ValueError("unsupported BIP143 suffix length")
        out += struct.pack("<8III", *solver.sha256_midstate(pre[:cut]), len(tail) // 64, change - cut)
        out += tail
    return bytes(out)


def invoke(binary: Path, job: bytes, nonces: bytes, probes=0, threads=2, timeout=120):
    if not nonces or len(nonces) % 32:
        raise ValueError("nonce sample buffer must consist of whole 32-byte samples")
    count = len(nonces) // 32
    with tempfile.TemporaryDirectory(prefix="pqsb-nonce-job-") as temp:
        root = Path(temp)
        jp, np = root / "job.bin", root / "nonces.bin"
        # The temporary directory is private; job bytes contain ephemeral keys.
        jp.write_bytes(job)
        np.write_bytes(nonces)
        result = subprocess.run([str(binary.resolve()), str(jp), str(np), str(count), str(probes), str(threads)],
                                check=True, capture_output=True, text=True, timeout=timeout)
    hits, digests, done = [], [], None
    for line in result.stdout.splitlines():
        parts = line.split()
        if not parts:
            continue
        fields = dict(x.split("=", 1) for x in parts[1:])
        if parts[0] == "HIT":
            hits.append(int(fields["index"]))
        elif parts[0] == "DIGEST":
            digests.append((int(fields["index"]), int(fields["context"]), int(fields["value"], 16)))
        elif parts[0] == "DONE":
            if done is not None:
                raise RuntimeError("multiple solver completion records")
            done = {k: (v if k == "backend" else int(v) if k in ("searched", "hits") else float(v))
                    for k, v in fields.items()}
        else:
            raise RuntimeError(f"unknown solver record {parts[0]}")
    if done is None or done["searched"] != count or done["hits"] != len(hits):
        raise RuntimeError("solver count mismatch")
    if len(set(hits)) != len(hits) or any(i < 0 or i >= count for i in hits):
        raise RuntimeError("solver returned invalid candidate indexes")
    return sorted(hits), digests, done


def make_search(binary: Path, batch: int = 65536, threads: int = 2):
    if not 1 <= batch <= 1 << 24:
        raise ValueError("batch outside 1..2^24")

    def search(lock, tx, amount, max_trials=2_000_000, timeout_seconds=120):
        from qsb2 import predicate as pr
        idx = append_nonce(tx)
        job = job_bytes(lock, tx, amount)
        trials = candidates = probes_checked = 0
        kernel_seconds = random_seconds = transport_seconds = 0.0
        started = time.perf_counter()
        solution, backend = None, None
        while trials < max_trials and time.perf_counter() - started < timeout_seconds:
            count = min(batch, max_trials - trials)
            t0 = time.perf_counter()
            samples = secrets.token_bytes(32 * count)
            random_seconds += time.perf_counter() - t0
            probes = min(16, count) if trials == 0 else 0
            hits, digests, done = invoke(binary, job, samples, probes, threads,
                                        max(1, timeout_seconds - (time.perf_counter() - started)))
            backend = done["backend"]
            kernel_seconds += done["kernel_seconds"]
            transport_seconds += done["transfer_and_kernel_seconds"]
            # Compare complete double-SHA256 outputs, reduced modulo q as in the kernel.
            expected_coordinates = {(i, j) for i in range(probes) for j in range(lock.h + 1)}
            actual_coordinates = [(i, j) for i, j, _ in digests]
            if (len(digests) != len(expected_coordinates)
                    or set(actual_coordinates) != expected_coordinates):
                raise AssertionError("probe coordinates are missing, duplicated, or out of range")
            for sample_index in range(probes):
                set_nonce(tx, idx, samples[32 * sample_index:32 * (sample_index + 1)])
                expected = lock.digests(tx, amount)
                for a, context, value in digests:
                    if a == sample_index:
                        if value != expected[context] % pr.N:
                            raise AssertionError("kernel digest differs from full BIP143 digest")
                        probes_checked += 1
            candidates += len(hits)
            prior = trials
            trials += count
            for hit in hits:
                set_nonce(tx, idx, samples[32 * hit:32 * (hit + 1)])
                selected = lock.try_tx(tx, amount)
                if selected and lock.items_ok(tx, amount, selected):
                    solution = selected
                    hit_rank = prior + hit + 1
                    break
            if solution is not None:
                break
        elapsed = time.perf_counter() - started
        return solution, {
            "nonce_mode": "op_return_os_random_256", "nonce_bits": 256,
            "random_source": "secrets.token_bytes(32 * batch), independent samples",
            "rng_assumption": "operating-system CSPRNG supplies independent pseudorandom bytes",
            "locktime_varied": False, "sequence_varied": False, "backend": backend,
            "trials": trials, "first_success_trial": hit_rank if solution else None,
            "searched_entire_final_batch": True, "gate_candidates": candidates,
            "kernel_digest_comparisons": probes_checked, "kernel_digest_parity": True,
            "kernel_seconds": kernel_seconds, "transfer_and_kernel_seconds": transport_seconds,
            "random_generation_seconds": random_seconds, "search_seconds": elapsed,
            "trials_per_second": trials / elapsed, "found": solution is not None,
            "max_trials": max_trials, "timeout_seconds": timeout_seconds, "batch": batch,
            "sampling_bytes": trials * 32,
        }
    return search

