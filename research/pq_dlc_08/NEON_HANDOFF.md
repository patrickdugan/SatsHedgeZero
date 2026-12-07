# PQ-DLC-08 CPU integration handoff

Base: patrickdugan/SatsHedgeZero, commit `9d8bcefaa16ee1b429e33e273f79c60a22c0ad59` (research/pq-dlc-08-prepared-settlement). This is a local overlay, not a new pushed Git commit. The inherited `research/pqsb_01/custody.py` is included byte-for-byte for offline reproduction; its Git blob is `e8436b6c67eb6bf4074a2fe7992bf7cf527c44f7`. Do not overwrite unrelated working-tree changes. Use an isolated worktree, verify source hashes, and compare any pre-existing files before extracting the research overlay.

## What ran

- 41/41 tests on Python 3.13.5: 10 existing abstract lifecycle tests, 22 real SQLite-store tests using synthetic witness fixtures, 6 RPC/bridge doubles, 3 actual SIGKILL/restart tests.
- 50 independent synthetic orchestration timings, median total 18.152 ms, p90 28.565 ms. No actual PQSB witness, independent Bitcoin consensus, or local Core mempool call was measured.
- Inherited `_transaction` generated 1,150 ResourceWarnings in the 50-run benchmark. An optional two-line-style explicit-close patch in `research/pq_dlc_08/patches/` passed the same 41 tests with zero warnings; a second 50-run benchmark gave median 16.950 ms and p90 18.936 ms with zero ResourceWarnings. The original source has been restored; review and apply the patch separately.
- No CUDA, Core, Lean or network clone in this environment. Zero cloud spend. No mainnet activity, real keys, or production custody enabled.

## Reproduction

From the extracted directory:

```sh
sha256sum -c SHA256SUMS
python -W ignore::ResourceWarning -m unittest discover -s research/pq_dlc_08 -p 'test_*.py' -v
python research/pq_dlc_08/benchmark_cpu.py
```

For the optional SQLite patch, use a disposable copy, `git apply --check research/pq_dlc_08/patches/sqlite-explicit-close.patch`, then `git apply research/pq_dlc_08/patches/sqlite-explicit-close.patch`. Run with `-W always::ResourceWarning` and preserve separate receipts. This patch does not alter the inherited independent fence's design or claim semantics.

## Neon: GPU and live-regtest work

1. Pin the base and upstream dependencies from the existing PQ-DLC-08/07 manifests. Inspect the worktree and existing GPU occupancy. Use the local RTX 5080; zero cloud spend. Preserve the tested source and receipts, with any adaptations on a separate branch.
2. Run the CPU suite first. Wire `core_bridge.bind_finalizer` to the actual pinned local Core instance, qsb2 parser, split_collateral and compressed-oracle vault and pool. Do not use test doubles for this gate. Check `vault.verify_bip143_parity` and actual upstream predicate/arrangement/witness validation for each supported branch. Validate the selected nonce, exact unsigned bytes, script, amount, event/transcript, destination and fee. If a pinned API differs, record the failure before adapting. Ensure `networkactive=false`, no peers, and regtest; no raw witnesses to remote RPC. Use synthetic funded outputs only.
3. Search for candidate nonce(s) before oracle release using the existing seeded CUDA search; no full witness assembly or fence claim during readiness. Check both private owner immediate-recovery and refund candidates under the same owner pool and fence; separate beneficiary pool. Verify digest context parity. Keep prepared material private. Do not export nonce-bearing transaction templates before the intended release.
4. Smoke-test one beneficiary settlement, one immediate recovery, and one timeout refund on distinct fresh synthetic funded outputs. Confirm claim-before-assembly and independent consensus before sealing. Local `testmempoolaccept` must gate release; fee-policy rejection should permit identical cached replay without a second signer invocation. Verify final oracle/maturity/expiry conditions and record actual chain heights. No new claim after expiry for gated spends. Test reorg/changed UTXO snapshot and the three real process-kill checkpoints; after claimed assembly starts, never construct a second witness. Model owner alternative branches with the same one-use fence; do not create extra spendable witnesses for a single pool.
5. For performance, run bounded CPU/GPU prepared search at target 80 first. Record candidate-ready fraction, predicate checks and elapsed times separately from claim, assembly, independent consensus, seal, local policy, release and mining. Compare to the archived PQ-DLC-07 direct measurements only after matching configuration and accounting for fee/locktime/template differences. Report p50/p90/p99 only with enough samples; preserve raw timing and censoring. Target 88 may require long work: perform only a bounded, labeled probe unless explicitly authorized to extend. No GPU performance claim from the CPU timings in this package. No mainnet broadcast or production custody.
6. Save CPU and live receipts, GPU model/device/software/configuration, measured rates, failure and crash evidence, commit hashes, and a short report. Preserve negative results and classify model estimates separately from actual measurements. Push a draft PR only if requested by the operator.

## Important limitations

The policy and bridge are research orchestration, not a cryptographic security proof. The live upstream interfaces and consensus verification are unexecuted here; RPC tests are doubles. SQLite durability tests do not establish that storage survives all power-loss, rollback or hardware faults. The independent fence still needs a separately protected rollback domain. Post-claim failure is conservatively fail-closed: if no sealed/cache-recoverable artifact exists, the same pool cannot sign again. Real consensus and policy checks receive witness bytes locally, inside the explicitly trusted boundary, before release; do not treat a remote verifier as equivalent.
