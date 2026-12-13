#!/usr/bin/env python3
"""SHZ-ESPRESSO-01 single-command isolated integration demonstration for SatsHedgeZero.

Executes and cross-checks:
1. Rust `shz-espresso-vault` + `shz-cli` unit & parity tests.
2. `shz espresso-vault-demo` WITHOUT receipt (proving zero hardcoded acceptance).
3. `shz espresso-vault-demo --verifier-receipt <canonical_native_flock_receipt.json>`
   (proving real hosted native Flock receipt consumption, exact satoshi conservation,
   restart + reorg recovery, and strict separation of off-chain proof acceptance
   from blocked Bitcoin custody authorization).
4. Negative tampered-receipt CLI control (mutated payout +1 sat MUST exit non-zero).
5. SatsHedgeZero Workbench UI (Tab 5: Espresso Vaults) & HTTP API test suite.
6. Public reproduction bundle SHA-256 verification (`bundle.json` / `SHA256SUMS`).

Security boundary:
- Isolated regtest & offline synthetic fixtures ONLY.
- Signet remains strictly read-only (`broadcast_allowed: false`).
- `security_qualification = "UNVERIFIED"` and `release_qualified = false`.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import platform
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
INTEGRATION_DIR = Path(__file__).resolve().parent
RECEIPTS_DIR = INTEGRATION_DIR / "receipts"
BUNDLE_PATH = INTEGRATION_DIR / "bundle.json"
SHA256SUMS_PATH = INTEGRATION_DIR / "SHA256SUMS"


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def _cargo_prefix(toolchain: str | None) -> list[str]:
    cargo = shutil.which("cargo")
    if not cargo:
        win_cargo = Path.home() / ".cargo" / "bin" / "cargo.exe"
        if win_cargo.exists():
            cargo = str(win_cargo)
        else:
            raise FileNotFoundError("cargo not found on PATH")
    if toolchain:
        return [cargo, f"+{toolchain}"]
    if platform.system() == "Windows":
        # Prefer MSVC toolchain on Windows when installed (avoids missing MinGW dlltool)
        try:
            res = subprocess.run(
                ["rustup", "toolchain", "list"],
                capture_output=True,
                text=True,
                check=False,
            )
            if "stable-x86_64-pc-windows-msvc" in res.stdout:
                return [cargo, "+stable-x86_64-pc-windows-msvc"]
        except FileNotFoundError:
            pass
    return [cargo]


def _node_bin() -> str:
    node = shutil.which("node")
    if node:
        return node
    win_node = Path.home() / "AppData" / "Local" / "Programs" / "nodejs" / "node.exe"
    if win_node.exists():
        return str(win_node)
    raise FileNotFoundError("node not found on PATH")


def _shz_binary_path() -> Path:
    exe = "shz.exe" if platform.system() == "Windows" else "shz"
    return REPO_ROOT / "target" / "debug" / exe


def verify_bundle() -> dict:
    if not BUNDLE_PATH.exists() or not SHA256SUMS_PATH.exists():
        return {"present": False, "verified": False}
    bundle = json.loads(BUNDLE_PATH.read_text(encoding="utf-8"))
    if bundle.get("security_qualification") != "UNVERIFIED" or bundle.get("release_qualified") is not False:
        raise AssertionError("Bundle overclaim detected")
    checked = 0
    for entry in bundle.get("files", []):
        rel = entry["path"]
        p = INTEGRATION_DIR / rel
        if not p.exists():
            raise FileNotFoundError(f"Missing bundle member: {rel}")
        actual = _sha256_file(p)
        if actual != entry["sha256"]:
            raise AssertionError(f"SHA256 mismatch for {rel}: {actual} != {entry['sha256']}")
        checked += 1
    for line in SHA256SUMS_PATH.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line:
            continue
        digest, rel = line.split("  ", 1)
        actual = _sha256_file(INTEGRATION_DIR / rel)
        if actual != digest:
            raise AssertionError(f"SHA256SUMS mismatch for {rel}")
    return {"present": True, "verified": True, "files_checked": checked}


def rebuild_bundle(espressovm_commit: str, pqsb_commit: str, zk_rusto_commit: str, hosted_run_url: str) -> None:
    members = sorted(
        p for p in RECEIPTS_DIR.iterdir() if p.is_file()
    )
    entries = []
    sha_lines = []
    for p in members:
        rel = p.relative_to(INTEGRATION_DIR).as_posix()
        digest = _sha256_file(p)
        entries.append({"path": rel, "bytes": p.stat().st_size, "sha256": digest})
        sha_lines.append(f"{digest}  {rel}")
    bundle = {
        "schema": "shz-espresso-01-satshedgezero-bundle/v1",
        "vault_interface_version": "espresso-vaults/v1",
        "security_qualification": "UNVERIFIED",
        "release_qualified": False,
        "signet_readonly": True,
        "signet_broadcast_allowed": False,
        "pinned_commits": {
            "espressovm": espressovm_commit,
            "pqsb": pqsb_commit,
            "zk_rusto_no_bitcoino": zk_rusto_commit,
        },
        "hosted_native_flock_run_url": hosted_run_url,
        "files": entries,
    }
    BUNDLE_PATH.write_text(json.dumps(bundle, indent=2, sort_keys=True) + "\n", encoding="utf-8", newline="\n")
    SHA256SUMS_PATH.write_text("\n".join(sha_lines) + "\n", encoding="utf-8", newline="\n")


def run_demo(toolchain: str | None = None, skip_bundle: bool = False) -> dict:
    cargo_cmd = _cargo_prefix(toolchain)
    node = _node_bin()

    # 1. Rust tests (`shz-espresso-vault` + `shz-cli`)
    subprocess.run(
        [*cargo_cmd, "test", "--manifest-path", str(REPO_ROOT / "Cargo.toml"), "-p", "shz-espresso-vault", "-p", "shz-cli"],
        check=True,
    )
    subprocess.run(
        [*cargo_cmd, "build", "--manifest-path", str(REPO_ROOT / "Cargo.toml"), "-p", "shz-cli"],
        check=True,
    )
    shz_bin = _shz_binary_path()
    assert shz_bin.exists(), f"missing compiled shz binary at {shz_bin}"

    # 2. Honest pending run (no verifier receipt -> proof_status MUST be null, NO hardcoded pass!)
    pending_out = subprocess.check_output([str(shz_bin), "espresso-vault-demo"], text=True)
    pending = json.loads(pending_out)
    assert pending["proof_receipt_supplied"] is False
    assert pending["vault"]["proof_status"] is None
    assert pending["vault"]["status"] == "EPOCH_SETTLED"
    assert pending["vault"]["custody_authorized"] is False
    assert pending["security_qualification"] == "UNVERIFIED"
    assert pending["release_qualified"] is False

    # 3. Real hosted native Flock + Signet STARK + Signet Causal Dispute + PQGC-06 receipts + tampered CLI controls
    flock_receipt_path = RECEIPTS_DIR / "canonical_native_flock_receipt.json"
    signet_stark_path = RECEIPTS_DIR / "pq_signet01_stark_receipt.json"
    signet_dispute_path = RECEIPTS_DIR / "signet_causal_dispute_receipt.json"
    gsv_gym_path = RECEIPTS_DIR / "gsv_authority_gym_receipt.json"
    flock_boundary_path = RECEIPTS_DIR / "flock_boundary_receipt.json"
    verified_demo = None
    tampered_cli_rejected = False
    tampered_signet_dispute_rejected = False
    if flock_receipt_path.exists():
        cli_args = [str(shz_bin), "espresso-vault-demo", "--verifier-receipt", str(flock_receipt_path)]
        if signet_stark_path.exists():
            cli_args += ["--signet-stark-receipt", str(signet_stark_path)]
        if signet_dispute_path.exists():
            cli_args += ["--signet-dispute-receipt", str(signet_dispute_path)]
        if gsv_gym_path.exists():
            cli_args += ["--gsv-gym-receipt", str(gsv_gym_path)]
        if flock_boundary_path.exists():
            cli_args += ["--flock-boundary-receipt", str(flock_boundary_path)]
        verified_out = subprocess.check_output(cli_args, text=True)
        verified_demo = json.loads(verified_out)
        v = verified_demo["vault"]
        assert verified_demo["proof_receipt_supplied"] is True
        assert v["proof_status"]["proof_accepted"] is True
        assert v["proof_status"]["offchain_verification_only"] is True
        assert v["proof_status"]["custody_authorized"] is False
        assert v["custody_authorized"] is False
        assert v["bitvm_onchain_enforcement_complete"] is False
        assert v["authorization_status"] == "BLOCKED_BITVM_ONCHAIN_ENFORCEMENT_UNFUNDED"
        assert v["settled_withdrawal_sats"] == 59_091
        assert v["remaining_rollover_collateral_sats"] == 135_909
        assert v["epoch_split_fee_sats"] == 2_500
        assert v["withdrawal_fee_sats"] == 2_500
        assert v["protocol_fee_sats"] == 0
        assert v["recovery_status"] == "REORG_RECONFIRMED_EXACT_BYTES"
        assert v["security_qualification"] == "UNVERIFIED"
        assert v["release_qualified"] is False
        if signet_stark_path.exists():
            assert verified_demo["signet_stark_audit"]["status"] == "VERIFIED_SIGNET_STARK_HEADER_EVIDENCE"
            assert verified_demo["signet_stark_audit"]["custody_authorized"] is False
        if signet_dispute_path.exists():
            assert verified_demo["signet_causal_dispute_audit"]["status"] == "BITVM_CAUSAL_DISPUTE_EXECUTED_SIGNET_STAGING"
            assert verified_demo["signet_causal_dispute_audit"]["garbler_alone_setup_slash_rejected"] is True
            assert verified_demo["signet_causal_dispute_audit"]["custody_authorized"] is False
        if gsv_gym_path.exists():
            assert verified_demo["pqgc06_gsv_gym_audit"]["status"] == "VERIFIED_REAL_GSV_AUTHORITY_GYM"
        if flock_boundary_path.exists():
            assert verified_demo["pqgc06_flock_boundary_audit"]["status"] == "VERIFIED_AUTHORITATIVE_FLOCK_FM06_BOUNDARY"

        # Negative CLI control 1: mutate payout_amount_sats (+1 sat) and verify CLI rejects non-zero!
        tampered = json.loads(flock_receipt_path.read_text(encoding="utf-8"))
        tampered["payout_amount_sats"] = int(tampered["payout_amount_sats"]) + 1
        with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False, encoding="utf-8") as tf:
            json.dump(tampered, tf)
            tmp_path = Path(tf.name)
        try:
            neg = subprocess.run(
                [str(shz_bin), "espresso-vault-demo", "--verifier-receipt", str(tmp_path)],
                capture_output=True,
                text=True,
                check=False,
            )
            tampered_cli_rejected = neg.returncode != 0
            assert tampered_cli_rejected, "Tampered payout receipt MUST be rejected by shz CLI"
        finally:
            tmp_path.unlink(missing_ok=True)

        # Negative CLI control 2: mutate garbler_alone_setup_slash_rejected -> false MUST exit non-zero!
        if signet_dispute_path.exists():
            bad_disp = json.loads(signet_dispute_path.read_text(encoding="utf-8"))
            bad_disp["branch_b_dishonest_causal_disprove_slash"]["garbler_alone_setup_slash_rejected"] = False
            with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False, encoding="utf-8") as tf2:
                json.dump(bad_disp, tf2)
                tmp_path2 = Path(tf2.name)
            try:
                neg2 = subprocess.run(
                    [
                        str(shz_bin),
                        "espresso-vault-demo",
                        "--verifier-receipt",
                        str(flock_receipt_path),
                        "--signet-dispute-receipt",
                        str(tmp_path2),
                    ],
                    capture_output=True,
                    text=True,
                    check=False,
                )
                tampered_signet_dispute_rejected = neg2.returncode != 0
                assert tampered_signet_dispute_rejected, "Tampered Signet dispute receipt MUST be rejected"
            finally:
                tmp_path2.unlink(missing_ok=True)

    # 4. Node.js Workbench UI Tab 5 + HTTP API test suite
    subprocess.run(
        [node, "--test", "test_server.mjs", "test_workbench.mjs", "test_explorer.mjs"],
        cwd=str(REPO_ROOT / "ui"),
        check=True,
    )

    # 5. Bundle verification
    bundle_status = {"skipped": True} if skip_bundle else verify_bundle()

    return {
        "schema": "shz-espresso-01-single-command-demo/v1",
        "status": "PASS",
        "rust_pending_without_receipt_verified": True,
        "rust_verified_with_real_flock_receipt": verified_demo is not None,
        "tampered_receipt_cli_rejected": tampered_cli_rejected,
        "tampered_signet_dispute_rejected": tampered_signet_dispute_rejected,
        "signet_stark_audited": bool(verified_demo and "signet_stark_audit" in verified_demo),
        "signet_causal_dispute_audited": bool(verified_demo and "signet_causal_dispute_audit" in verified_demo),
        "pqgc06_gsv_gym_audited": bool(verified_demo and "pqgc06_gsv_gym_audit" in verified_demo),
        "pqgc06_flock_boundary_audited": bool(verified_demo and "pqgc06_flock_boundary_audit" in verified_demo),
        "ui_workbench_and_api_tests_passed": True,
        "canonical_policy_digest": pending["canonical_policy_digest"],
        "canonical_terminal_metadata_root": pending["canonical_terminal_metadata_root"],
        "payout_commitment_sha256": pending["vault"]["payout_commitment_sha256"],
        "conventional_taproot_compat_spk_hex": pending["conventional_taproot_compat_spk_hex"],
        "bundle": bundle_status,
        "security_qualification": "UNVERIFIED",
        "release_qualified": False,
        "signet_readonly": True,
        "signet_broadcast_allowed": False,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="SHZ-ESPRESSO-01 single-command isolated demonstration")
    parser.add_argument("--toolchain", default=None, help="Optional rustup toolchain override")
    parser.add_argument("--skip-bundle", action="store_true", help="Skip bundle SHA-256 verification")
    parser.add_argument("--verify-bundle-only", action="store_true", help="Only verify bundle.json & SHA256SUMS")
    args = parser.parse_args(argv)

    if args.verify_bundle_only:
        res = verify_bundle()
        print(json.dumps(res, indent=2, sort_keys=True))
        return 0 if res.get("verified") else 1

    res = run_demo(toolchain=args.toolchain, skip_bundle=args.skip_bundle)
    print(json.dumps(res, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
