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


## Variable-length driver and measured scaling experiment

The follow-up adds a checked 1..256-slot driver to the existing Secq relation. The legacy eight-slot settlement entry point still requires exactly eight signatures and calls the same underlying code. The circuit, tagged transcript, counter and verification key derivation are unchanged. At index 255, the public output count is 256; index wrapping, gaps, zero slots and more than 256 are rejected before setup. Unit tests exercise accumulator bounds, not a 256-fold proof.

The new scaled fixture emits genuine local BIP340 votes from the signed perpetual post/take workflow with a fresh 32-window policy. It uses the same policy and signer domain for every size. It verifies the fast prefix, shows that the native journal and effects have not changed, promotes the native candidate with mock evidence and checks fills and pinned recovery. The experiment is local and uses no real funds. CI now runs 2, 4 and 8 windows (8, 16, 32 signature folds) separately. Reproduce larger 16/32-window (64/128 signatures) fixtures locally by setting SHZ_FAST_FOLD_WINDOWS. The authoritative gate remains limited to 32 windows and existing command/byte caps; a 256-signature driver does not establish a 64-window router.

Each proof receipt includes direct native BIP340 timings (seven repeated signature-only passes; median and individual samples), Nova setup/fold/compression/verification, raw signature and transcript size and complete fixture size. Independent verification times one proof verification excluding key generation and negative controls. Do not compare signature-only timing with full proof generation as though they were equivalent end-to-end paths. Off-chain verification still reconstructs the public transcript, checks membership/quorum and requires the trusted native candidate pin. Direct signature checking is expected to win at small counts. The model does not supply a recursive proof of matching or reduce availability bytes. Treat proof generation as asynchronous. The new checker explicitly rejects duplicate/underweight/unknown votes, bad parent, wrong pin, and confirms canonical ordering and changed signature accumulator.

Archived historical MNR05 receipt (separate eight-spend-signature workload): 144959 primary constraints, 10787 secondary, proof 11980 bytes; 6.407 s setup, 3.344 s folding, 32.574 s compression, 0.626 s verification including controls. These are prior measurements, not the new fast certificate run. Against signature bytes alone, a 11980-byte fixed-sized proof would first be smaller at 188 signatures (47 four-vote windows), beyond the current 32-window policy. That is conditional on unchanged size, excludes the public transcript and does not justify larger limits. New proof execution and size/cost comparison remain pending until CI supplies receipts.

Reproduce:
```sh
mkdir -p /tmp/shz-fast-fold
SHZ_FAST_FOLD_WINDOWS=8 SHZ_FAST_FOLD_SCALE_FIXTURE=/tmp/shz-fast-fold/fixture.json cargo test --locked -p shz-dex --features char-regtest --test char_ordering fast_checkpoint_scaled_signed_fixture -- --nocapture
manifest=research/lightninger_bitvm3_clearing/Cargo.toml
cargo run --locked --release --manifest-path "$manifest" --features char-stage6 --example char_fast_fold -- prove /tmp/shz-fast-fold/fixture.json /tmp/shz-fast-fold/fixture.checkpoint.hex /tmp/shz-fast-fold/proof
cargo run --locked --release --manifest-path "$manifest" --features char-stage6 --example char_fast_fold -- verify /tmp/shz-fast-fold/fixture.json /tmp/shz-fast-fold/fixture.checkpoint.hex /tmp/shz-fast-fold/proof
```
