# PQ-05 execution and proof measurements

`shz-proof-runtime` accepts application-pinned settlement batches, creates a bounded schedule, and checkpoints native replay. Each leaf preserves the existing 32-row limit and exact 276-byte `LNMJNL01` journal. The aggregate workloads contain 64, 256, 1,024, or 4,096 rows spread across those leaves.

## Native settlement and restart

From the repository root:

```bash
cargo test --locked -p shz-proof-runtime
python3 -m unittest discover -s research/pq_proof_runtime/tests -v
cargo run --locked --release -p shz-proof-runtime --example benchmark -- \
  /tmp/shz-pq-native 64,256,1024,4096
```

The report measures fixture creation separately from native verification and checkpoint writes. It also replays a completed checkpoint and compares the result with the uninterrupted run. Checkpoint loading revalidates the witness for every completed job. Job order, deployment, backend, exact journal bytes, and initial nullifier root are committed by the manifest; the caller retains the manifest digest through a trusted application boundary.

The output includes `leaf-0.lnmbat01`, its exact journal, and the Nova row-transcript export. These are public synthetic fixtures. Receipt hashes record execution history. Their proof flags remain false.

## Actual Nova v2 relation under Spartan-WHIR

The standalone Rust crate implements the existing `sha256-transcript-accounting/v2` relation for an initial batch of 1..32 rows. Its public inputs contain the exact journal bytes, journal hash, initial and final chain digests, and each row-transcript hash. It hashes all 600 bytes per row and enforces 51-bit individual/row sums and 56-bit cumulative sums. Native verification still supplies signatures, nullifier membership, and the wider settlement checks.

The retained cases at [results/nova-v2](results/nova-v2/) prove one, two, and four rows. Each proof was verified after serialization, then replayed in a separate invocation using a regenerated matrix key. [The technical report](../../docs/SHZ_PQ_05_PROOFS.md) gives the measured sizes, timings, resource limits, and both eight-row attempts that ended with signal 9 during setup.

Build and run the circuit tests:

```bash
cargo test --locked --release \
  --manifest-path research/pq_proof_runtime/spartan_smoke/Cargo.toml -- \
  --test-threads=1
cargo build --locked --release \
  --manifest-path research/pq_proof_runtime/spartan_smoke/Cargo.toml --bin nova_row
```

Run a new measurement against the retained one-row native fixture. The export pin below comes from the accepted fixture; callers must retain their own export pin through their trusted application boundary.

```bash
python3 research/pq_proof_runtime/measure_nova.py \
  --binary research/pq_proof_runtime/spartan_smoke/target/release/nova_row \
  --export research/pq_proof_runtime/fixtures/rows-1/leaf-0.nova-export.json \
  --expected-export-sha256 0b3c85262d31d85518615fabcca6319b788eed0732701b3b0e8735a461bc2357 \
  --out /tmp/shz-pq-one-row-attempt
```

Each attempt requires an empty output directory. The wrapper caps the child address space at 3 GiB and its wall time at 600 seconds. It records exit status, CPU and wall time, peak RSS, binary hash, and the configured limit even if proving fails. Success requires a fresh completed-proof receipt plus matching proof, public-input, and key hashes and lengths. Child exit status remains separately visible. The child writes its current phase before setup and proving.

Replay the retained proof without a new proving run:

```bash
mkdir -p /tmp/shz-pq-one-row-replay
cp research/pq_proof_runtime/results/nova-v2/rows-1/proof.bin \
  /tmp/shz-pq-one-row-replay/proof.bin
research/pq_proof_runtime/spartan_smoke/target/release/nova_row \
  research/pq_proof_runtime/fixtures/rows-1/leaf-0.nova-export.json \
  0b3c85262d31d85518615fabcca6319b788eed0732701b3b0e8735a461bc2357 \
  /tmp/shz-pq-one-row-replay verify \
  26d239ffb4e2768b0cb4b87613e5e8fb4c7ae6abd484272f4c910151e99f521f \
  08c621db47753d63eed123a22169335c07156b196c2efdc35c3a8862642e7121
```

The verifier reconstructs its public inputs from the independently pinned native export, regenerates the matrix key from the circuit, checks its retained hash, and then verifies the saved proof. Large verifier keys remain regenerable outputs. The fixtures contain public deterministic signing keys and synthetic contracts.

## Separate arithmetic proof experiment

The isolated crate below uses a full commit pin for `ethereum/spartan-whir` and its Plonky3 dependency. Its separate workspace and lockfile keep its experimental dependencies outside the exchange workspace.

```bash
cargo run --locked --release \
  --manifest-path research/pq_proof_runtime/spartan_smoke/Cargo.toml -- \
  /tmp/shz-pq-spartan 64,256,1024,4096
```

This generates and verifies a genuine Spartan-WHIR proof for each synthetic R1CS size and rejects a changed public input. The report gives proof and verifier-key bytes, artifact hashes, and separate setup/prove/verify timings. The number supplied here counts arithmetic constraints; it has no established conversion to SHZ rows.

Both proof runners use DirectSparse, Poseidon2, the KoalaBear quintic extension, 116 configured classical security bits, and the Johnson-bound setting. They use the no-ZK API. The upstream digest limits configured classical security to 123 bits. Quantum security bits remain unestablished for this application. The actual relation runner constrains journal hashing. Extending it to all native settlement checks would additionally require signature, Merkle, nullifier, and transaction constraints.

`sources.json` records WARP and Arc papers, the checked availability of implementations, Stwo's current repository, and source commits. WARP remains the first accumulation research target. The Arc implementation linked by a third-party repository was inaccessible during this run. This execution supplies no WARP or Arc proof.

## External Nova verification

The adapter verifies an existing compressed Nova bundle using an independently pinned expected file, journal, verifier key, and binary. The verifier executable and expected file belong to the trusted operator configuration. The proof directory cannot choose them.

```bash
python3 research/pq_proof_runtime/nova_verify.py \
  --nova-bin /absolute/path/to/lnm-nova \
  --nova-bin-sha256 <retained-binary-hash> \
  --bundle /absolute/path/to/nova-bundle \
  --expect /absolute/path/to/operator-expected.json \
  --expect-sha256 <retained-expected-file-hash> \
  --journal /absolute/path/to/operator-journal.bin \
  --journal-sha256 <retained-journal-hash> \
  --vk-sha256 <retained-verifier-key-hash> \
  --out /tmp/shz-pq-nova-verification.json
```

The script checks schema, relation, exact journal length and digest, step count, proof digest, and all expected claim fields. It then invokes the pinned verifier and requires both verification and independent-expectation flags. It compares the returned key, proof, and row count with the caller's inputs. A successful process exit alone cannot produce a receipt.

Nova's existing `sha256-transcript-accounting/v2` circuit establishes its stated relation. The native statement verifier continues to enforce the wider application checks. The adapter preserves that boundary.

## Measurement gates

| Gate | Required evidence |
|---|---|
| Complete settlement relation | All native checks represented inside the selected proof relation, plus invalid-witness tests and exact journal equality |
| Nova v2 semantic port | Passed for 1/2/4-row initial batches with the existing external native-validation boundary |
| Recursive aggregation | Verified child proofs inside the parent relation, ordered job coverage, and duplicate/missing-leaf rejection |
| RTX 5080 fit | A recorded run on that device with measured peak VRAM at most 16 GiB |
| Throughput | At least 10 complete settlement leaf batches/s under the same relation, parameters, and batch definition |
| Checkpoint recovery | Interruption and restart preserving the independent manifest pin and verification scope |
| Bitcoin/BitVM settlement | Concrete supported verifier path, dispute transcript, execution costs, and validated Bitcoin transactions |

CPU arithmetic timings do not fill the GPU or settlement cells. `null` denotes an unmeasured field throughout the report format. Proving-key generation, model changes, and verifier changes require a fresh source/configuration pin before comparable measurements can be collected.
