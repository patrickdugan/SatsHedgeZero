# SHZ-PQ-PROVE-02: separate-leaf proof scaling

Nova remains the default. The original eight-row Spartan-WHIR experiment failed twice during key setup at a 3 GiB address-space cap. This follow-up asks whether the existing qualified four-row shape can prove two independently signed leaves end to end. The native fixture exporter threads the nullifier tree and records each leaf's witness, journal, export and digest before the proof job runs.

The runner checks an independently retained raw plan SHA-256 and prover binary hash, equal leaf shapes, unique batch IDs, exact journal bytes, transcript digests, ordered coverage and nullifier-root continuity. It generates each proof with the existing resource wrapper, checks its key against the pinned baseline key for that shape, then invokes the binary in verify mode in a separate directory. Every leaf must independently verify. Failure retains partial receipts and fails the proof collection. Verifier keys are regenerated and omitted from uploaded artifacts. This is a synthetic benchmark; operator-supplied trusted signing plans and key custody remain separate production work.

The prior native runtime verifies the full signed leaf. The cryptographic proofs cover only the existing Nova v2 transcript/accounting relation. The proof collection has linear size and verification cost in leaf count, and does not contain a recursive parent proof. Splitting an already signed batch would change its transaction and authorizations: the experiment instead creates independent signed batches from the beginning.

CI also tries one synthetic eight-row batch with a 6 GiB address-space cap and two Rayon threads. It records actual success or failure and available cgroup counters. The comparison uses equal total row counts, different signed batches and different memory caps, so it is diagnostic, not a controlled equivalence or causal memory comparison. The eight-row shape has no independently retained verifier-key hash yet. A successful monolithic run is an exploratory measurement rather than qualification.

Run from the repository root (Linux):

```bash
cargo build --release --locked -p shz-proof-runtime --example shard_exports
cargo build --release --locked --manifest-path research/pq_proof_runtime/spartan_smoke/Cargo.toml --bin nova_row
target/release/examples/shard_exports /tmp/shz-shard-native 8 4 > /tmp/shz-shard-plan.sha256
BINARY=research/pq_proof_runtime/spartan_smoke/target/release/nova_row
sha256sum "$BINARY" | cut -d ' ' -f1 > /tmp/shz-shard-bin.sha256
python3 research/pq_proof_runtime/shard_suite.py \
  --plan /tmp/shz-shard-native --plan-sha256 "$(cat /tmp/shz-shard-plan.sha256)" \
  --binary "$BINARY" --binary-sha256 "$(cat /tmp/shz-shard-bin.sha256)" \
  --out /tmp/shz-shard-proofs
```

Acceptance requires fresh independent replay for every expected leaf and a complete collection receipt. All proof sizes and timings must come from executed proof runs. WARP/Arc accumulation, zero knowledge, quantified quantum soundness, upstream license qualification, complete in-circuit signature/nullifier verification, production settlement, BitVM dispute verification and the GPU target remain open. No receipt grants acceptance for these gates.
