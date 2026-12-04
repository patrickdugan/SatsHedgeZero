#!/usr/bin/env python3
"""Isolated worker used by run_pqb.py; imports PQB only from its git archive."""
from __future__ import annotations
import argparse
import hashlib
import json
from pathlib import Path
import sys
import time
import unittest

SMOKE_TESTS = [
    "test_guards",
    "test_reproduction.TestPublishedArtefacts.test_every_config_rebuilds_to_its_published_sha256",
    "test_reproduction.TestPublishedArtefacts.test_geometry_matches_bitcoin_cores_own_measurements",
    "test_reproduction.TestPublishedArtefacts.test_the_shipped_script_is_inside_the_consensus_caps",
    "test_reproduction.TestSeeding", "test_versions.TestRegistry", "test_bip85.TestSeedBinding",
    "test_rules.TestRulesPassOnGoodScripts",
    "test_rules.TestNegativeControls.test_R1_fires_on_the_live_mainnet_defect",
    "test_rules.TestNegativeControls.test_R1_admits_only_a_script_final_OP_CHECKMULTISIG",
    "test_rules.TestNegativeControls.test_R3_fires_when_FindAndDelete_matches_nothing",
    "test_rules.TestNegativeControls.test_R2_fires_when_the_selection_index_is_unclamped",
    "test_rules.TestNegativeControls.test_R4_fires_on_a_wrong_hashtype",
    "test_rules.TestNegativeControls.test_R7_fires_on_an_arithmetic_progression_menu",
    "test_rules.TestNegativeControls.test_K0_fires_on_the_public_research_seed",
    "test_rules.TestNegativeControls.test_C0_fires_when_a_script_is_over_a_cap",
    "test_single_filter_core", "test_rules.TestFinalCheckMultisigInCore",
]
FULL_TESTS = ["test_guards", "test_reproduction", "test_spend_size", "test_rules",
              "test_single_filter_core", "test_versions", "test_bip85"]


def write_checkpoint(path: Path, report: dict) -> None:
    temporary = path.with_suffix(".tmp")
    temporary.write_text(json.dumps(report, indent=2) + "\n")
    temporary.replace(path)


def install_offline_guard(report, checkpoint):
    """Deny Python socket use in this worker, including DNS resolution."""
    report["network_guard"] = {"kind": "Python audit hook", "worker_socket_access_blocked": True,
        "shell_os_system_blocked": True, "native_child_process_network_sandboxed": False,
        "scope": "Python worker; selected tracked Core helper executables run as local subprocesses"}

    def audit(event, values):
        if event in ("socket.connect", "socket.connect_ex", "socket.getaddrinfo", "socket.sendto", "os.system"):
            report["network_attempts_blocked"].append(event)
            checkpoint()
            raise RuntimeError(f"offline PQB suite forbids {event}")

    sys.addaudithook(audit)


def build_probe(checkpoint, report):
    import coincurve
    from pqb.configs import get
    from pqb.errors import PublicSeed, VaultError
    from pqb.lock import Lock
    from pqb.oracle import active
    from pqb.spend import Spend

    if coincurve.__version__ != "21.0.0":
        raise RuntimeError(f"coincurve pin mismatch: {coincurve.__version__}")
    report["dependency"] = {"name": "coincurve", "version": coincurve.__version__}
    construction = report["construction"] = {"complete": False, "known_public_fixture_seed": True}
    checkpoint()
    cfg = get("PQB")
    frozen = Lock.reproduce(cfg)
    assert frozen.sha256 == cfg.frozen_sha256
    construction["frozen"] = {"script_sha256": frozen.sha256, "script_bytes": len(frozen.script),
        "opcodes": frozen.opcodes, "peak_stack_model": frozen.peak_stack,
        "puzzles_elided": frozen.puzzles_elided, "matches_upstream_published_sha256": True}
    checkpoint()
    seed_tag = b"SHZ/PQ03/PQB/synthetic-fixture/v1"
    seed = hashlib.sha256(seed_tag).digest()
    real = Lock.new("PQB", seed=seed)
    restored = Lock.new("PQB", seed=seed)
    other = Lock.new("PQB", seed=hashlib.sha256(seed_tag + b"/other").digest())
    assert real.sha256 == restored.sha256 and real.sha256 != other.sha256
    assert not real.puzzles_elided
    assert len(real.script) == len(frozen.script) == cfg.script["bytes"]
    assert real.opcodes == frozen.opcodes <= 201
    assert real.peak_stack <= 1000 and len(real.script) <= 10000
    real.assert_cosig_matches()
    construction["real_puzzle_fixture"] = {
        "seed_derivation": f"SHA256({seed_tag.decode()!r}.encode())",
        "script_hex": real.scriptpubkey_hex, "script_sha256": real.sha256,
        "script_bytes": len(real.script), "opcodes": real.opcodes,
        "peak_stack_model": real.peak_stack, "puzzles_elided": real.puzzles_elided,
        "seed_restore_matches": True, "different_seed_changes_script": True,
        "cosignature_key_matches_script": True, "funding_authorized": False}
    checkpoint()
    guards = []
    for network in ("main", "mainnet", "testnet4", "regtest", "unknown"):
        try:
            frozen.assert_fundable(network)
        except PublicSeed:
            guards.append({"case": f"public_seed_refused:{network}", "passed": True})
        else:
            raise AssertionError("public research seed accepted as fundable")
    rehearsal = Lock.new("PQB", seed=seed, _elide=True)
    for network in ("main", "mainnet", "testnet4", "unknown"):
        try:
            rehearsal.assert_fundable(network)
        except VaultError:
            guards.append({"case": f"elided_puzzles_refused:{network}", "passed": True})
        else:
            raise AssertionError("elided script accepted outside regtest")
    rehearsal.assert_fundable("regtest")
    construction["fundability_guards"] = guards
    oracle = active()
    oracle_info = {"level": oracle.level, "can_verify_script": oracle.can_verify_script,
                  "description": oracle.describe, "executables": []}
    for name, path in (("sxlab", oracle.sxlab_path), ("t03lab", oracle.t03lab_path)):
        if path:
            binary = Path(path)
            oracle_info["executables"].append({"name": name,
                "bytes": binary.stat().st_size,
                "sha256": hashlib.sha256(binary.read_bytes()).hexdigest(),
                "source": "tracked binary from pinned git archive"})
    from pqb import _research
    oracle_info["upstream_core_build_pin"] = (Path(_research.RESEARCH_DIR) / "lab/prebuilt/SOURCE").read_text().strip()
    oracle_info["binary_rebuilt_from_core_source"] = False
    oracle_info["stock_core_transaction_mining_performed"] = False
    report["consensus_oracle"] = oracle_info
    checkpoint()
    funding = {"txid": "11" * 32, "vout": 0, "amount": 100_000}
    outputs = [(99_000, bytes.fromhex("0014" + "00" * 20))]
    probe = Spend.assemble(real, funding, outputs)
    bound = Spend.vsize_bound(real, probe, tighten_menu=False)
    assert probe.vsize <= bound
    construction["unground_spend"] = {"transaction_bytes": probe.vsize,
        "vsize_upper_bound_untightened": bound, "scriptsig_bytes": probe.scriptsig_bytes,
        "core_verify_script": probe.core_ok, "core_error": probe.core_error,
        "puzzles_solved": False, "broadcast_authorized": False}
    if oracle.can_verify_script:
        assert probe.core_ok is False, "an unground full puzzle witness unexpectedly verified"
    checkpoint()
    rehearsal_spend = Spend.assemble(rehearsal, funding, outputs)
    if oracle.can_verify_script:
        assert rehearsal_spend.core_ok is True, rehearsal_spend.core_error
    construction["elided_rehearsal_spend"] = {"transaction_bytes": rehearsal_spend.vsize,
        "core_verify_script": rehearsal_spend.core_ok, "core_error": rehearsal_spend.core_error,
        "find_and_delete_python": rehearsal_spend.nfound,
        "find_and_delete_core": rehearsal_spend.core_nfound(),
        "puzzles_elided": True, "full_pqb_spend_verified": False}
    if oracle.can_verify_script:
        assert rehearsal_spend.core_nfound() == rehearsal_spend.nfound
    construction["complete"] = True
    checkpoint()


class RecordingResult(unittest.TextTestResult):
    def __init__(self, *args, report, checkpoint, **kwargs):
        super().__init__(*args, **kwargs)
        self.report, self.checkpoint = report, checkpoint
        self.started = self.outcome = None
        self.report["unittest"] = {"complete": False, "tests_run": 0, "tests_completed": 0,
                                  "tests_passed": 0, "tests_skipped": 0, "cases": []}

    def startTest(self, test):
        super().startTest(test)
        self.started, self.outcome = time.monotonic(), "running"
        self.report["unittest"].update(current_test=test.id(), tests_run=self.testsRun)
        self.checkpoint()

    def addSuccess(self, test):
        if self.outcome == "running":
            self.outcome = "passed"
        super().addSuccess(test)

    def addFailure(self, test, err):
        self.outcome = "failed"
        super().addFailure(test, err)

    def addError(self, test, err):
        self.outcome = "error"
        super().addError(test, err)

    def addSkip(self, test, reason):
        self.outcome = "skipped"
        super().addSkip(test, reason)

    def addExpectedFailure(self, test, err):
        self.outcome = "expected-failure"
        super().addExpectedFailure(test, err)

    def addUnexpectedSuccess(self, test):
        self.outcome = "unexpected-success"
        super().addUnexpectedSuccess(test)

    def addSubTest(self, test, subtest, err):
        if err is not None:
            self.outcome = "failed-subtest"
        super().addSubTest(test, subtest, err)

    def stopTest(self, test):
        super().stopTest(test)
        record = {"id": test.id(), "outcome": self.outcome,
                  "elapsed_seconds": time.monotonic() - self.started}
        skipped = [reason for item, reason in self.skipped if item is test]
        if skipped:
            record["reason"] = skipped[-1]
        counts = self.report["unittest"]
        counts["cases"].append(record)
        counts.update(tests_completed=len(counts["cases"]), tests_skipped=len(self.skipped),
                      tests_passed=sum(c["outcome"] == "passed" for c in counts["cases"]), current_test=None)
        self.checkpoint()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--snapshot", type=Path, required=True)
    parser.add_argument("--partial", type=Path, required=True)
    parser.add_argument("--python-deps", type=Path, required=True)
    parser.add_argument("--mode", choices=("smoke", "full"), required=True)
    args = parser.parse_args()
    snapshot = args.snapshot.resolve()
    paths = [str(snapshot / "pqb/src"), str(snapshot / "pqb/tests")]
    if args.python_deps:
        paths.append(str(args.python_deps.resolve()))
    sys.path[:0] = paths
    sys.dont_write_bytecode = True
    report = {"phase": "construction", "mode": args.mode, "network_attempts_blocked": [],
              "python_isolated": bool(sys.flags.isolated), "site_import_disabled": bool(sys.flags.no_site),
              "bytecode_write_disabled": True}

    def checkpoint():
        write_checkpoint(args.partial, report)

    install_offline_guard(report, checkpoint)
    checkpoint()
    print("Building pinned PQB construction fixtures and checking seed guards.", flush=True)
    build_probe(checkpoint, report)
    names = SMOKE_TESTS if args.mode == "smoke" else FULL_TESTS
    report.update(phase="unittest", test_selection=names,
        excluded_expensive_checks=(["24-row regression", "random/worst-case spend size search",
            "short co-signature scan", "GPU puzzle grinding"] if args.mode == "smoke" else ["GPU puzzle grinding"]),
        slow_test_switch_enabled=False)
    checkpoint()
    suite = unittest.defaultTestLoader.loadTestsFromNames(names)
    result = unittest.TextTestRunner(verbosity=2,
        resultclass=lambda *a, **kw: RecordingResult(*a, report=report, checkpoint=checkpoint, **kw)).run(suite)
    report["unittest"].update(complete=True, tests_run=result.testsRun, tests_skipped=len(result.skipped),
        failures=len(result.failures), errors=len(result.errors), successful=result.wasSuccessful())
    report["phase"] = "complete"
    checkpoint()
    return 0 if result.wasSuccessful() else 1


if __name__ == "__main__":
    raise SystemExit(main())
