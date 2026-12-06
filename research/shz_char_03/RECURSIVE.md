# CHAR-03 recursive fast-certificate authorization lab

Pinned base 8dce64f77fc8cd1e697432f7eb46ea6c91c77711: all six PR workflows passed. This change reuses the existing MNR-05 Secq256k1 Nova BIP340 step unchanged. The two-window signed router integration test optionally exports the two cumulative fast proposals, eight real fixture signatures, command windows, fast electorate, and intermediate native proposal candidates. A separate pin contains the digest of the final mock-native checkpoint candidate. The original test still checks canonical replay, fast-vs-native separation, exact promotion and pinned restart.

The proof folds eight votes, four for each fast prefix. For each slot the circuit verifies Schnorr and hashes the exact public key, message and signature into the original MNR authorization accumulator, with index 0..7 and metadata flag zero. The flag supplies no Bitcoin spend authority. The independent consumer reconstructs the exact message with the existing application_vote_message tag, checks the independently supplied native proposal digest, reconstructs native and fast electorates and contexts, verifies cumulative command commitments, journal chain, fast parent and slot, and strict weighted quorum with distinct eligible members per step. It sorts anchors within each certificate. It checks the proof terminal accumulator and step count, regenerates the verifier key and rejects altered transcript and proof. The pin is a trusted input to this pilot and must be provided independently of the proof; fixture generation is synthetic and does not establish actual native finality.

No signature or membership check is removed from the authoritative router. The standalone proof consumer verifies BIP340 in the circuit, while membership, quorum and command encoding remain outside. The relation does not prove that every receipt was included, that matching was executed correctly, that native stake is live, or that the final checkpoint has been accepted. All proof artifacts are research-only. The whole transcript is still available to the independent verifier; proof compression is not data compression. The reused relation presently has a fixed eight-signature driver. Its slot counter is u8; scaling beyond 256 signatures requires a different version or hierarchical aggregation. The proof does not replace custody or authorize any settlement.

## Run
The new CI job exports fixture bytes, folds the eight votes, reconstructs the verifier in a separate invocation and retains all artifacts. Local equivalent:
```sh
mkdir -p /tmp/shz-fast-fold
SHZ_FAST_FOLD_FIXTURE=/tmp/shz-fast-fold/fixture.json cargo test --locked -p shz-dex --features char-regtest --test char_ordering fast_checkpoint_two_windows_native_promotion_and_restart
manifest=research/lightninger_bitvm3_clearing/Cargo.toml
cargo run --locked --release --manifest-path "$manifest" --features char-stage6 --example char_fast_fold -- prove /tmp/shz-fast-fold/fixture.json /tmp/shz-fast-fold/fixture.checkpoint.hex /tmp/shz-fast-fold/proof
cargo run --locked --release --manifest-path "$manifest" --features char-stage6 --example char_fast_fold -- verify /tmp/shz-fast-fold/fixture.json /tmp/shz-fast-fold/fixture.checkpoint.hex /tmp/shz-fast-fold/proof
```

## Next acceptance gates
- Make the fast-sidecar commitment mandatory for a fresh domain before treating a fast receipt as irrevocable. Pin electorate and all policy roots; native voters and replay must reject inconsistent or truncated prefixes. Durable per-slot fences and native ancestry checks remain mandatory.
- Generalize Secq signature steps and prove bounded checkpoint sizes K=8/16/32/64, with actual constraint, proof size, time and peak memory measurements. Need compare against native verification (likely much faster at small quorum sizes); use folding asynchronously outside the fast path.
- Add in-circuit proposal hash, signer membership/weight uniqueness, receipt and command commitments, and matching/clearing transition relation. Bridge public state and exact transcript roots across any distinct proof systems; mere equality of external labels is insufficient.
- Benchmark full native checkpoint replay, prefix incremental verification, archive data cost, sustained backpressure and native failure recovery. Current protocol limits and slow native consensus still apply; do not increase bounds without measuring all resources.
- Permissionless settlement proof and shared-collateral exits remain separate tasks. No live service, real funds or mainnet operations.
