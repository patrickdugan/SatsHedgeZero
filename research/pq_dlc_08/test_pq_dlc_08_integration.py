#!/usr/bin/env python3
"""PQ-DLC-08 Integration, Receipt Integrity, Lean Proof, and Scrubbing Tests.

Runs alongside the 41 inherited PQ-DLC-08 CPU unit tests via:
  python3 -W ignore::ResourceWarning -m unittest discover -s research/pq_dlc_08 -p 'test_*.py' -v
"""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
import unittest

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[1]
RECEIPTS = HERE / "receipts"

# Exact SHA-256 hashes from PQ-DLC-08 CPU integration bundle SHA256SUMS (commit 9811f940...)
PINNED_HANDOFF_HASHES = {
    "prepared_custody.py": "8ba79a5eca5bf2d8a416f366af1af634b91822c17b814e226d55d25bd6ae457f",
    "core_bridge.py": "d46dee9bc650c8c5c0c64b0d2d9f29e6758333a2009eafa9f1bd36ccd004c7dd",
    "preparation_model.py": "91442ba1162934ae96fdb0f4e9c5057dda3d71e69521c3252168863b8344856a",
}
PINNED_CUSTODY_PY_SHA256 = "c0891d0f658ea3ea1fbeeee1982994d41bf32a4eceea2d5130413d8cac0a4692"

FORBIDDEN_PATTERNS = [
    "/home/tester",
    "C:\\Users\\",
    "C:/Users/",
    "hf_",
    "ghp_",
]


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


class TestPqDlc08Integration(unittest.TestCase):
    def test_inherited_handoff_and_custody_unmodified(self) -> None:
        for rel, expected in PINNED_HANDOFF_HASHES.items():
            p = HERE / rel
            self.assertTrue(p.exists(), f"Missing {p}")
            self.assertEqual(sha256_file(p), expected, f"Unexpected edit to {rel}")
        custody = REPO / "research" / "pqsb_01" / "custody.py"
        self.assertEqual(
            sha256_file(custody),
            PINNED_CUSTODY_PY_SHA256,
            "research/pqsb_01/custody.py must remain untouched",
        )

    def test_lean_proof_check_clean(self) -> None:
        p = RECEIPTS / "lean_proof_check.txt"
        self.assertTrue(p.exists(), f"Missing {p}")
        text = p.read_text()
        self.assertIn("4.19.0", text)
        self.assertNotIn("sorryAx", text)
        expected_theorems = [
            "PqDlc08.prepare_both_does_not_claim_or_expose",
            "PqDlc08.claim_precedes_witness_assembly",
            "PqDlc08.frozen_template_binds_plan",
            "PqDlc08.owner_shared_fence_excludes_other_branch",
            "PqDlc08.crash_before_claim_preserves_refund_liveness",
            "PqDlc08.crash_after_claim_before_cache_burns_closed",
            "PqDlc08.crash_after_cache_before_seal_resumes_identical_replay",
            "PqDlc08.policy_rejection_preserves_exact_cached_retry",
        ]
        for thm in expected_theorems:
            self.assertIn(thm, text, f"Missing Lean theorem check: {thm}")

    def test_track_a_live_regtest_receipt(self) -> None:
        p = RECEIPTS / "track_a_live_regtest.json"
        self.assertTrue(p.exists(), f"Missing {p}")
        data = json.loads(p.read_text())
        self.assertEqual(data["schema"], "shz-pq-dlc-08/track-a-live-regtest/v1")
        self.assertTrue(data["all_track_a_live_regtest_passed"])
        self.assertTrue(data["smoke_parameters_only_not_production_security"])
        bc = data["bitcoin_core"]
        self.assertIn("31.1", bc["subversion"])
        self.assertFalse(bc["networkactive"])
        self.assertEqual(bc["connections"], 0)
        self.assertFalse(data["custody_invariants"]["production_custody_enabled"])

        res = data["results"]
        # A1: beneficiary direct & direct+maturity
        self.assertEqual(len(res["a1_beneficiary_settlement"]), 2)
        for name, row in res["a1_beneficiary_settlement"].items():
            self.assertEqual(row["assemble_calls_total"], 1, name)
            self.assertFalse(row["prep"]["witness_built_during_prep"], name)
            self.assertFalse(row["prep"]["oracle_secret_used_during_prep"], name)
            self.assertGreater(row["post_attest_total_seconds"], 0.0, name)
            self.assertTrue(row["reorg_exact_byte_replay_ok"], name)
            self.assertEqual(len(row["mined"]["txid"]), 64, name)

        # A2: immediate owner recovery & shared fence exclusion
        self.assertEqual(len(res["a2_immediate_owner_recovery"]), 2)
        for name, row in res["a2_immediate_owner_recovery"].items():
            self.assertTrue(row["both_owner_candidates_prepared_unclaimed"], name)
            self.assertTrue(row["fee_policy_reject_retry_zero_resign_ok"], name)
            self.assertTrue(row["refund_blocked_on_same_owner_fence"], name)
            self.assertTrue(row["mined_before_expiry"], name)
            self.assertEqual(row["assemble_calls_total"], 1, name)

        # A3: outage timeout refund
        a3 = res["a3_timeout_refund_oracle_outage"]
        self.assertTrue(a3["pre_expiry_refund_rejected_unclaimed"])
        self.assertTrue(a3["post_expiry_new_gated_claim_blocked"])
        self.assertEqual(a3["assemble_calls_total"], 1)
        self.assertEqual(len(a3["mined"]["txid"]), 64)

        # A4: all 3 live SIGKILL crash/restart scenarios
        a4 = res["a4_live_sigkill_crash_restart"]
        self.assertFalse(a4["crash_1_sigkill_before_claim"]["fence_claimed_after_crash"])
        self.assertEqual(len(a4["crash_1_sigkill_before_claim"]["post_restart_refund_mined_txid"]), 64)
        self.assertTrue(a4["crash_2_sigkill_after_claim_before_cache"]["fence_claimed_after_crash"])
        self.assertIsNone(a4["crash_2_sigkill_after_claim_before_cache"]["artifact_sha256_after_crash"])
        self.assertTrue(a4["crash_2_sigkill_after_claim_before_cache"]["post_restart_refund_burned_closed"])
        self.assertTrue(a4["crash_2_sigkill_after_claim_before_cache"]["post_restart_release_blocked"])
        c3 = a4["crash_3_sigkill_after_cache_before_seal"]
        self.assertTrue(c3["fence_claimed_after_crash"])
        self.assertEqual(c3["post_restart_assemble_calls"], 0)
        self.assertEqual(len(c3["mined"]["txid"]), 64)

        # A5: concurrent fence race
        a5 = res["a5_concurrent_fence_race"]
        self.assertEqual(a5["ok_count"], 1)
        self.assertEqual(a5["blocked_count"], 1)
        self.assertEqual(a5["assemble_calls"], 1)

    def test_track_b_gpu_prepared_receipt(self) -> None:
        p = RECEIPTS / "track_b_gpu_prepared.json"
        self.assertTrue(p.exists(), f"Missing {p}")
        data = json.loads(p.read_text())
        self.assertEqual(data["schema"], "shz-pq-dlc-08/track-b-gpu-prepared/v1")
        # Hardware and budget caps
        self.assertLessEqual(data["total_gpu_wall_seconds"], 7200.0)
        self.assertEqual(data["vram_cap_mib"], 12288.0)
        self.assertFalse(data["custody_invariants"]["multiple_disclosures_from_any_pool"])
        self.assertFalse(data["custody_invariants"]["production_custody_enabled"])
        self.assertEqual(data["custody_invariants"]["sighash"], "SIGHASH_ALL")

        # All 4 Target-80 configs present with 5 jobs each
        self.assertEqual(len(data["jobs_by_config"]), 4)
        self.assertEqual(len(data["stage_b2_target80_summaries"]), 4)
        total_mined = 0
        for cfg_name, jobs in data["jobs_by_config"].items():
            self.assertEqual(len(jobs), 5, cfg_name)
            for job in jobs:
                self.assertFalse(job["oracle_secret_used_during_prep"])
                self.assertFalse(job["witness_assembled_during_prep"])
                self.assertTrue(job["probe_parity_verified"])
                self.assertTrue(job["gpu_telemetry"]["within_12gib_vram_cap"])
                self.assertLessEqual(job["gpu_telemetry"]["max_vram_mib"], 12288.0)
                if job["candidate_ready"]:
                    self.assertFalse(job["right_censored"])
                    pa = job["post_attestation"]
                    self.assertTrue(pa["core_mined"])
                    self.assertEqual(pa["assemble_calls"], 1)
                    self.assertTrue(pa["second_witness_blocked"])
                    self.assertGreater(pa["total_post_attest_seconds"], 0.0)
                    self.assertEqual(len(pa["mined"]["txid"]), 64)
                    total_mined += 1
                else:
                    self.assertTrue(job["right_censored"])
                    self.assertNotIn("post_attestation", job)
        self.assertEqual(total_mined, data["custody_invariants"]["pools_disclosed_once"])
        self.assertGreaterEqual(total_mined, 12)

        # Bounded Target-88 probes
        self.assertEqual(len(data["stage_b1_bounded_target88_probes"]), 4)
        for pr in data["stage_b1_bounded_target88_probes"]:
            self.assertEqual(pr["target_classical_bits"], 88)
            self.assertGreater(pr["measured_rtx5080_seeded_host_rate_per_s"], 400e6)

    def test_track_c_wan_and_audit_receipt(self) -> None:
        p = RECEIPTS / "track_c_wan_and_audit.json"
        self.assertTrue(p.exists(), f"Missing {p}")
        data = json.loads(p.read_text())
        self.assertEqual(data["schema_version"], "shz-pq-dlc-08/track-c-wan-and-audit/v1")
        self.assertTrue(data["sqlite_patch_disposable_verification"]["zero_resource_warnings_verified"])
        self.assertTrue(data["sqlite_patch_disposable_verification"]["repo_custody_py_untouched"])
        ok_runs = [r for r in data["wan_latency_runs"] if r["ok"]]
        self.assertGreaterEqual(len(ok_runs), 7)
        for r in ok_runs:
            self.assertEqual(r["pq_mtls_tls_versions"], ["TLSv1.3"])
            self.assertEqual(r["pq_mtls_kem_groups"], ["MLKEM768"])
            self.assertEqual(r["pq_mtls_ciphers"], ["TLS_AES_256_GCM_SHA384"])
        s64 = next(r for r in data["security_parameter_runs"] if r["security_param"] == 64)
        s80 = next(r for r in data["security_parameter_runs"] if r["security_param"] == 80)
        self.assertTrue(s64["ok"])
        self.assertFalse(s80["ok"])
        self.assertIn("no suitable field for minimum degree 80", s80["errors"][0])

    def test_receipts_and_docs_scrubbed(self) -> None:
        targets = list(RECEIPTS.glob("*.json")) + list(RECEIPTS.glob("*.txt"))
        for name in ("receipt.json", "report.md", "README.md"):
            fp = HERE / name
            if fp.exists():
                targets.append(fp)
        for fp in targets:
            text = fp.read_text(errors="replace")
            for pat in FORBIDDEN_PATTERNS:
                self.assertNotIn(pat, text, f"Forbidden local path/secret pattern {pat!r} found in {fp.name}")


if __name__ == "__main__":
    unittest.main()
