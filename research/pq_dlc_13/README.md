# PQ-DLC-13: Batch-aware BIP143 digest preparation

Status: **CPU_REFERENCE_PASS / CUDA_BUILD_AND_REGTEST_PENDING**. Parent 0440dd88ba849c0d37b36070ad15154e7790cde2. Root, research and new-folder AGENTS.md returned 404. No inherited files changed. Synthetic regtest research only; production remains disabled.

## What changed

The previous PQSB256 worker serializes the whole output vector and supports at most four padded SHA256 blocks (247 message bytes). With a P2WSH payout and a final zero-value 32-byte OP_RETURN nonce, the output vector is 43*(payouts+1) bytes, excluding its CompactSize count. Five payouts exceed the old limit.

The new wire format PQSB13 (8-byte magic PQSB13 followed by two NUL bytes) carries an output SHA256 midstate, one or two padded tail blocks, and the nonce offset relative to those blocks. Precompute all complete blocks preceding the nonce. The length field retains the length of the entire original output message. Apply the nonce to the tail, compress from the midstate, and finish double SHA256. The existing digest contexts, sorted target filter, scalar reduction, seed derivation, and candidate checking remain conceptually unchanged. This is a new wire format and worker handshake (batch-seeded-v1); do not feed a new job to an old worker. The original CUDA source is preserved; build_worker.py makes copies only after exact Git blob checks. All eight replacement boundaries were checked against the actual pinned remote source. No compiled worker has been executed.

The independent Python BIP143 reference checks the complete serialized preimage and output vector against supplied transaction methods before encoding a job. Tests use synthetic method fixtures, so actual upstream qsb2 parity is an outstanding execution gate. The first local run found an off-by-one error: the output count belongs outside hashOutputs. Corrected raw output offset from 46 to 47, then reran all tests successfully. Probe client checks complete unique coordinates and exact modulo-q digest values, counts, and the new handshake; its parser is tested with canned receipts. A worker hit is only a candidate. It must be independently checked for full predicate, pin arrangement cutoff and policy, then prepared privately behind the existing custody interface. Never generate a witness before claim.

## CPU replay

From repository root:

```sh
PYTHONPATH=research/pq_dlc_12:research/pq_dlc_13 python3 -m unittest discover -s research/pq_dlc_13 -p 'test_*.py' -v
python3 research/pq_dlc_13/build_worker.py /tmp/pq-dlc-13-build
```

Nine tests passed locally (Python 3.13.5, 1.304s), including 160 padding cases, 512 hashOutputs comparisons, 1,024 full context double-hash comparisons, 355 output-byte perturbations, wire layout checks and 10 malformed worker receipts. The full pinned source generator was checked for replacement boundaries in the connector runtime; local generator test uses snippets. See receipt for SHA256 and Git blob hashes. Job binaries contain private synthetic pool scalars; never commit, log, upload or share them. Keep jobs in owner-only ephemeral storage.

## RTX 5080 / Core 31.1 handoff

1. Verify the parent and Espresso source pin, rerun the prior PQ-DLC-12 serializer and SQLite custody suites plus the new tests. Build separate host and CUDA workers from generated source using the exact prior PQ-DLC-07 compiler flags and pinned upstream solver include directory (sm_120; do not modify original files). Record compiler, binary hashes and source pins. Host or GPU compilation is pending here.
2. Construct real pinned qsb2 transactions from BatchPolicy with 1, 3, 8 and 32 payouts and zero nonce; compare complete preimages at every actual CODESEPARATOR, and validate scalar/target packing. Use batch_job_bytes on ScriptJobLock and run_probe to obtain bounded, complete digest parity between CPU and GPU and full reference. For one payout, compare against the original worker with identical fixture, nonce seed and indexes. Require matched positive smoke and negative full-parameter hit sets, not merely digest parity; independently enumerate candidate predicates on bounded samples. Treat every missing/duplicate probe, count mismatch or unexpected hit as failure.
3. Integrate a separate persistent host client with batch-seeded-v1 handshake and the same complete probe and hit validation. Use fresh OS-CSPRNG seeds, unique batch IDs and actual ordered payout bytes; keep private jobs in ephemeral storage. The new bounded probe client is not a sustained benchmark runner. Record 1/3/8 payout fixed-work rate, setup, IPC, kernel event time, VRAM and energy; compare the existing one-payout worker on paired workloads. No 28x assumption. Full target-80 search is subject to right censoring, <=12 GiB VRAM and <=120 min GPU wall. Stop on parity or custody failures.
4. On isolated stock Core 31.1 regtest, synthetic funds only, networkactive=false and peers=0, use one fresh pool per arm and verify the full candidate, script, policy, actual serialized weight and independent consensus before release. Exercise branch/amount/order/nonce mutations, competing plans, crash/restart and exact reorg replay. The prior mempool-present reorg issue remains open. Report raw sanitized receipts, no secret material. No production promotion.

The block-count result is algorithmic, not measured throughput: the per-candidate first SHA256 pass of hashOutputs needs at most two compression blocks regardless of payout count in the declared 1..32 range, plus one block for its second SHA256. The whole signing kernel has additional work; no speedup or successful live spend is claimed.
