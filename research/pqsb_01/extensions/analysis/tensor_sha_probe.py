#!/usr/bin/env python3
"""Exact uint32 SHA256d across independent lanes, for NumPy or JAX/TPU probes.

This is a component experiment. It hashes 32-byte public messages, compares
every lane with hashlib, and separates device placement, compilation and warm
execution. It does not implement BIP143, pin selection, a signer, or an RNG.
"""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import platform
import statistics
import time

IV = (0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A, 0x510E527F, 0x9B05688C, 0x1F83D9AB, 0x5BE0CD19)
K = (
    0x428A2F98, 0x71374491, 0xB5C0FBCF, 0xE9B5DBA5, 0x3956C25B, 0x59F111F1, 0x923F82A4, 0xAB1C5ED5,
    0xD807AA98, 0x12835B01, 0x243185BE, 0x550C7DC3, 0x72BE5D74, 0x80DEB1FE, 0x9BDC06A7, 0xC19BF174,
    0xE49B69C1, 0xEFBE4786, 0x0FC19DC6, 0x240CA1CC, 0x2DE92C6F, 0x4A7484AA, 0x5CB0A9DC, 0x76F988DA,
    0x983E5152, 0xA831C66D, 0xB00327C8, 0xBF597FC7, 0xC6E00BF3, 0xD5A79147, 0x06CA6351, 0x14292967,
    0x27B70A85, 0x2E1B2138, 0x4D2C6DFC, 0x53380D13, 0x650A7354, 0x766A0ABB, 0x81C2C92E, 0x92722C85,
    0xA2BFE8A1, 0xA81A664B, 0xC24B8B70, 0xC76C51A3, 0xD192E819, 0xD6990624, 0xF40E3585, 0x106AA070,
    0x19A4C116, 0x1E376C08, 0x2748774C, 0x34B0BCB5, 0x391C0CB3, 0x4ED8AA4A, 0x5B9CCA4F, 0x682E6FF3,
    0x748F82EE, 0x78A5636F, 0x84C87814, 0x8CC70208, 0x90BEFFFA, 0xA4506CEB, 0xBEF9A3F7, 0xC67178F2)


def sha256d32(xp, words):
    """words has shape (8, batch), dtype uint32, containing big-endian words."""
    def rotr(x, shift):
        return (x >> xp.uint32(shift)) | (x << xp.uint32(32 - shift))

    def one_hash(message_words):
        zero = xp.zeros_like(message_words[0])
        schedule = [message_words[i] for i in range(8)] + [zero + xp.uint32(0x80000000)]
        schedule += [zero] * 6 + [zero + xp.uint32(256)]
        state = [zero + xp.uint32(v) for v in IV]
        a, b, c, d, e, f, g, h = state
        for r in range(64):
            if r >= 16:
                w15, w2 = schedule[(r - 15) % 16], schedule[(r - 2) % 16]
                s0 = rotr(w15, 7) ^ rotr(w15, 18) ^ (w15 >> xp.uint32(3))
                s1 = rotr(w2, 17) ^ rotr(w2, 19) ^ (w2 >> xp.uint32(10))
                schedule[r % 16] = schedule[r % 16] + s0 + schedule[(r - 7) % 16] + s1
            big1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25)
            choice = (e & f) ^ ((~e) & g)
            t1 = h + big1 + choice + xp.uint32(K[r]) + schedule[r % 16]
            big0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22)
            majority = (a & b) ^ (a & c) ^ (b & c)
            t2 = big0 + majority
            h, g, f, e, d, c, b, a = g, f, e, d + t1, c, b, a, t1 + t2
        return xp.stack([old + new for old, new in zip(state, (a, b, c, d, e, f, g, h))])

    return one_hash(one_hash(words))


def run(backend: str, batch: int, repeats: int, require_platform: str | None = None):
    import numpy as np
    messages = [hashlib.sha256(b"pqsb-tensor-public-v1" + i.to_bytes(8, "little")).digest()
                for i in range(batch)]
    if batch >= 2:
        messages[0], messages[1] = bytes(32), b"\xff" * 32
    words = np.frombuffer(b"".join(messages), dtype=">u4").astype(np.uint32).reshape(batch, 8).T.copy()
    versions = {"numpy": np.__version__}
    device = "cpu"
    placement_seconds = 0.0
    if backend == "numpy":
        if require_platform and require_platform != "cpu":
            raise ValueError("NumPy backend only executes on CPU")
        function = lambda x: sha256d32(np, x)
        data = words
        finish = lambda x: x
    else:
        import jax
        import jax.numpy as jnp
        devices = jax.devices()
        chosen = devices[0]
        if require_platform and chosen.platform != require_platform:
            raise ValueError(f"required {require_platform}, selected {chosen.platform}")
        device = str(chosen)
        versions.update(jax=jax.__version__)
        function = jax.jit(lambda x: sha256d32(jnp, x), device=chosen)
        start = time.perf_counter()
        data = jax.device_put(words, chosen)
        data.block_until_ready()
        placement_seconds = time.perf_counter() - start
        finish = lambda x: x.block_until_ready()
    start = time.perf_counter()
    output = finish(function(data))
    first_seconds = time.perf_counter() - start
    durations = []
    for _ in range(repeats):
        start = time.perf_counter()
        output = finish(function(data))
        durations.append(time.perf_counter() - start)
    start = time.perf_counter()
    host = np.asarray(output).astype(">u4").T.copy().tobytes()
    readback_seconds = time.perf_counter() - start
    expected = b"".join(hashlib.sha256(hashlib.sha256(m).digest()).digest() for m in messages)
    if host != expected:
        raise AssertionError("tensor uint32 SHA256d differs from hashlib")
    return {"backend": backend, "device": device, "versions": versions, "batch": batch,
            "repeats": repeats, "input_bytes": batch * 32, "placement_seconds": placement_seconds,
            "first_call_seconds_including_jax_compile": first_seconds,
            "warm_seconds": durations, "median_sha256d32_per_second": batch / statistics.median(durations),
            "readback_seconds": readback_seconds, "parity_lanes": batch, "parity_passed": True,
            "digest_stream_sha256": hashlib.sha256(host).hexdigest(),
            "scope": "32-byte-message SHA256d component only; outputs are public parity vectors",
            "rng": "public deterministic test vectors; never use these as wallet signing randomness"}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--backend", choices=("numpy", "jax"), default="numpy")
    parser.add_argument("--batch", type=int, default=2048)
    parser.add_argument("--repeats", type=int, default=3)
    parser.add_argument("--require-platform", choices=("cpu", "gpu", "tpu"))
    parser.add_argument("--receipt", type=Path, required=True)
    args = parser.parse_args()
    if not 1 <= args.batch <= 1 << 20 or not 1 <= args.repeats <= 100:
        parser.error("batch must be 1..2^20 and repeats 1..100")
    result = run(args.backend, args.batch, args.repeats, args.require_platform)
    result["schema"] = "pqsb01-tensor-sha-component-v1"
    result["host_platform"] = platform.platform()
    args.receipt.parent.mkdir(parents=True, exist_ok=True)
    args.receipt.write_text(json.dumps(result, indent=2, sort_keys=True) + "\n")
    print(json.dumps({"passed": result["parity_passed"], "device": result["device"],
                      "lanes": result["parity_lanes"], "receipt": str(args.receipt)}))


if __name__ == "__main__":
    main()
