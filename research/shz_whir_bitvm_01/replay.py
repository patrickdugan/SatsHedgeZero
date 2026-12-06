#!/usr/bin/env python3
"""Replay fixed PQ-05 proof through the actual native verifier, then test malformed inputs.
Native verification only; no BitVM enforcement or numeric quantum-security claim.
"""
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1] / "pq_proof_runtime"
PIN = {
    "export": "0b3c85262d31d85518615fabcca6319b788eed0732701b3b0e8735a461bc2357",
    "proof": "26d239ffb4e2768b0cb4b87613e5e8fb4c7ae6abd484272f4c910151e99f521f",
    "key": "08c621db47753d63eed123a22169335c07156b196c2efdc35c3a8862642e7121",
    "public": "6e7047a3f6d7ae2366a1054ca0bb1cbd3ad76d6f9cf337b07b776180a01291df",
}


def digest(data):
    return hashlib.sha256(data).hexdigest()


def main():
    export = ROOT / "fixtures/rows-1/leaf-0.nova-export.json"
    retained = ROOT / "results/nova-v2/rows-1"
    proof = (retained / "proof.bin").read_bytes()
    assert digest(proof) == PIN["proof"]
    assert digest(export.read_bytes()) == PIN["export"]
    assert digest((retained / "public-inputs.bin").read_bytes()) == PIN["public"]
    runner = ROOT / "spartan_smoke"
    env = dict(os.environ, RAYON_NUM_THREADS="4", CARGO_BUILD_JOBS="4")
    subprocess.run(["cargo", "build", "--locked", "--release", "--bin", "nova_row"],
                   cwd=runner, env=env, check=True, timeout=1200)
    exe = runner / "target/release/nova_row"
    with tempfile.TemporaryDirectory() as td:
        work = Path(td)
        def run(name, data, proof_pin, key_pin=PIN["key"]):
            dest = work / name
            dest.mkdir()
            (dest / "proof.bin").write_bytes(data)
            result = subprocess.run([str(exe), str(export), PIN["export"], str(dest),
                                     "verify", proof_pin, key_pin],
                                    env=env, capture_output=True, text=True, timeout=180)
            return result, dest
        good, dest = run("good", proof, PIN["proof"])
        if good.returncode != 0:
            raise RuntimeError(good.stderr)
        receipt = json.loads((dest / "verification.json").read_text())
        assert receipt["proof_verified"] is True
        assert receipt["verifier_key_sha256"] == PIN["key"]
        assert receipt["proof_sha256"] == PIN["proof"]
        assert receipt["export_sha256"] == PIN["export"]
        assert receipt["external_native_validation_required"] is True
        outcomes = {}
        flipped = bytearray(proof)
        flipped[len(flipped)//2] ^= 1
        for name, data, pin, key in [
            ("wrong_transport_pin", bytes(flipped), PIN["proof"], PIN["key"]),
            ("trailing_byte", proof+b"\x00", digest(proof+b"\x00"), PIN["key"]),
            ("truncated", proof[:-1], digest(proof[:-1]), PIN["key"]),
            ("wrong_key", proof, PIN["proof"], "00"*32),
        ]:
            result, dest = run(name, data, pin, key)
            # A signal or panic is a robustness failure, not semantic rejection.
            if result.returncode != 1 or (dest / "verification.json").exists():
                raise RuntimeError(f"{name}: unexpected exit {result.returncode}: {result.stderr}")
            outcomes[name] = result.stderr[-600:]
        print(json.dumps({"native_receipt": receipt, "negative_controls": outcomes,
                          "bitvm_verified": False, "quantum_security_bits": None}, indent=2))


if __name__ == "__main__":
    main()
