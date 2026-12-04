# SHZ-ARC-01 post-quantum clearing research mode

The standalone `shz-proof-runtime` reuses the existing Lightninger clearing circuit and settlement statement codec. Nova remains the reference backend. WARP and Arc are separately compiled, explicitly enabled research backends. Their terminal verifiers open full folded witnesses. Compact, private or production settlement remains incomplete.

The preparation branch and commit `52be775d316ecebba92a8bd69bb22bc225d31ce4` were unavailable from GitHub and no attachment was present in the workspace. `SEAMS.md` and `IMPLEMENTATION_PROMPT.md` are reconstructions from main `c9f6e934c8194ad34aa30d41d6b9a2a271b5dd49` and the primary sources. The reported 20 prep tests and 32 source hashes could not be independently checked. The WARP research mode pins upstream main `655e7d5f61d70122d0323dede8477c74a2a725bf` as the audited base and PR #27 head `c18741a5b5273fdd6559685e5b9ceb65a76bd611` as the implementation, including `6de1fb6e37e27db25af026baeaaebf6f7da47605`. The standalone lockfile pins `ark-codes` `62cd597d5ea9ecf202b4c5b9d24575cfaf895eb5` and `effsc` `9e55dc3a020fe9e94a7617628587685eb39b32ce`, and records all crate checksums.

## Reproduce on CPU

From `research/shz_arc_01` on Linux with Rust 1.96.1 and Python 3.12:

```sh
export CARGO_NET_GIT_FETCH_WITH_CLI=true
export RAYON_NUM_THREADS=4
export CUDA_VISIBLE_DEVICES=''
cargo +1.96.1 test --release --locked --all-features --manifest-path runtime/Cargo.toml -- --test-threads=1
cargo +1.96.1 build --release --locked --all-features --manifest-path runtime/Cargo.toml
python -m pip install psutil==7.2.2
python benchmark.py runtime/target/release/shz-proof-runtime /tmp/shz-arc01 --backends nova warp arc --counts 2 16 64 256 1024 4096
export SHZ_WARP_TEST_ARTIFACT=/tmp/shz-arc01/warp-drill-2
cargo +1.96.1 test --release --locked --all-features --manifest-path runtime/Cargo.toml \
  warp::tests::rejects_malformed_and_substituted_artifacts -- --ignored --exact
runtime/target/release/shz-proof-runtime export drill 0 /tmp/clearing.r1cs
runtime/target/release/shz-proof-runtime export-nullifier 2 /tmp/mnr05-nullifier-terminal.r1cs
runtime/target/release/shz-proof-runtime nova-witness drill 2
```

`benchmark.py` activates the research backends in its child processes and runs each prover and verifier separately. Its per-run JSON captures actual timings, observed process peak RSS and hashes. It records unsupported configurations explicitly. Batch count 2 uses the first two committed clearing transitions of the venue liquidation drill, matching the archived baseline. Larger counts default to a continuous venue workload with common prefixes and balanced opening and closing windows. The original seeded random walk remains available with `--larger-workload walk`. Its high-leverage random path depleted fixture capacity at the longest test, so the scaling suite uses bounded exposures. The scaling suite uses fixture trades and prices. Separate qualification imports adjacent recorded batches from the DLC batcher journal and a Testnet4 epoch journal.

For a shorter WARP merge test:

```sh
export SHZ_PQ_EXPERIMENT=1 SHZ_PQ_SHARD_WORKERS=2
runtime/target/release/shz-proof-runtime prove warp drill 4 /tmp/shz-tree
runtime/target/release/shz-proof-runtime verify warp drill 4 /tmp/shz-tree
```

The tree command supports powers of two from 4 to 64 with one or two independent leaf workers. Completed nodes are written atomically under the adjacent `.partial` directory. After interruption, repeat the same command and destination. The prover verifies saved nodes against the regenerated context and expected child artifacts before using them. Remove a superseded run only after deciding its evidence is expendable. The verifier derives expected endpoints from the workload and validates every persisted node, including the terminal opening. The terminal verifier does not depend on external prover checkpoints.

The public-claim verifier accepts pre-agreed public boundaries and an exact settlement statement without replaying the venue or obtaining the private clearing rows. To reproduce the public input, generate it independently of the proof archive:

```sh
runtime/target/release/shz-proof-runtime warp-public-fixture drill 2 /tmp/expected-clearing.json
runtime/target/release/shz-proof-runtime warp-verify-public /tmp/expected-clearing.json /tmp/shz-arc01/warp-drill-2
```

For a completed tree, `warp-terminal-archive EXPECTED_JSON SOURCE TARGET` creates a transport archive with each child reduction and only the root accumulator opening. `warp-verify-public` rechecks each authenticated reduction and runs the terminal decider on the root. The archive still reveals the root witness and grows with the verification tree. Keep the full archive to resume interrupted proving. Importing `journal:PATH` uses the existing venue-journal parser when adjacent batches are available. Its statement remains a research envelope for this runtime.

Arc is available with both experiment features. Its direct two-batch path casts two fresh R1CS instances and verifies the resulting two-oracle accumulation with full openings. `prove arc`, `arc-public-fixture` and `arc-verify-public` accept the same two-batch inputs as WARP. Larger Arc trees and a private or succinct terminal decider remain open.

The first two batches of the live venue capture are sequences 306 and 307. They fit the A6/R4 relation. From `research/shz_arc_01`, verify them from the checked-in journal with:

```sh
journal=journal:../lightninger_dlc_batcher/artifacts/venue_batches.json
runtime/target/release/shz-proof-runtime prove warp "$journal" 2 /tmp/shz-venue-306-307
runtime/target/release/shz-proof-runtime warp-public-fixture "$journal" 2 /tmp/expected-306-307.json
runtime/target/release/shz-proof-runtime warp-verify-public /tmp/expected-306-307.json /tmp/shz-venue-306-307
```

## Readouts

- [Seams and protocol status](SEAMS.md)
- [Implementation scope and gates](IMPLEMENTATION_PROMPT.md)
- [Security and terminal-decider ledger](SECURITY.md)
- [Scaling, BitVM and collateral model](SCALING.md)
- [Measured CPU results](RESULTS.md)
- [Freshly verified upstream source hashes](source_hashes.json)
- [Colab A100/H100 qualification notebook](colab_scaling.ipynb)

On a local NVIDIA device, run `python cuda_smoke.py` from `research/shz_arc_01` to check driver access and an exact 16 MiB memory-copy round trip. The current prover benchmarks run on CPU.

The small Nova proof and statement in `receipts/` can be verified without repeating the proof. Copy `nova-drill-2.proof.bin` and `nova-drill-2.statement.bin` into one directory as `proof.bin` and `statement.bin`. Run `shz-proof-runtime nova-key DIRECTORY/verifier.bin`, then `shz-proof-runtime verify nova drill 2 DIRECTORY`. The verifier key is regenerated from the clearing relation, checked against the archived key hash, and excluded from Git because of its size.

`nova-witness` reports the serialized Nova 0.76 retained witness components after the ordinary recursive check. The command emits sizes and timing. It serializes the intermediate state only in process memory.
