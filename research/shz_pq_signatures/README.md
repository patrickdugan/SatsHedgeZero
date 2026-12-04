# Lightninger post-quantum signatures

The [SIG-06 current-consensus custody study](CURRENT_CONSENSUS_CUSTODY.md) verifies archived PQB and QSB inputs, tests strict relay and miner-direct consensus on stock regtest, and measures Fireblocks’ CPU and RTX 5080 kernels.

The [SIG-05 Lightning migration study](PQ_LIGHTNING.md) inventories dependencies, verifies bilateral channel updates and close paths on patched regtest, and measures the pinned SHRINCS reference on channel-update digests.

The [SIG-04 Hash DLC study](HASH_DLC.md) covers hash-conditioned settlement and refunds, exact transaction authorization, cooperative rollover and netting, and CET scale measurements.

The [SIG-03 collateral study](BITCOIN_COLLATERAL.md) documents the versioned reserve descriptors, unsigned migration planner, activation gates and private-regtest qualification.

The [SIG-02 oracle prototype](ORACLE_QUORUM.md) qualifies independent SLH-DSA votes over the public FROST relay packet, offline membership rotation and event attestations. The [NEAR bond escrow](near_bond/README.md) exercises on-chain challenge verification, deposits, slashing and withdrawals with synthetic balances.

The first SIG-01 slice implements application authorization with BIP340, four SLH-DSA SHAKE profiles and an opt-in ML-DSA comparison. The crate takes a receiver-owned policy and a caller-provided entropy source. The application must supply canonical action bytes and commit request consumption together with the resulting state change.

## Perpetual order admission

Build the venue with `cargo build --locked -p shz-venue --features pq-authorization`. Start it with `--pq-order-policy PATH` to enroll or rotate one account using the operator-controlled JSON fields `owner` (the 32-byte account key as hex) and `public_key` (the full hex `SHZK` record for one SLH-DSA key). The router journals enrollment, requires a strictly higher epoch for a change, and restores the active policy on restart. An exact provisioning retry is idempotent.

For an enrolled account, `POST /api/intent-id` returns the existing BIP340 identifier and a `pq` object with the expected epoch and the exact authorization input. Sign the BIP340 identifier as before. For the SLH-DSA signature, use the provisioned key policy and the deployment, principal, action, request identifier and `payload_hex` from the trusted venue's `pq` object. The deployment is the independently selected router configuration hash. The perpetual order payload uses the same canonical economic fields as the BIP340 identifier. Send the original intent and a hex `authorization` envelope to `POST /api/intents`. This covers perpetual posts, takes and cancellations.

Each enrolled perpetual account requires both signatures. Classical-only owner and agent perpetual submissions are refused after enrollment. The journal records the accepted command with its envelope and verifies the envelope again on replay. The existing allocation-lane sequence and journal commit form the one-use check. Invalid SLH-DSA envelopes and consumed sequences are rejected before the envelope is stored. Venue queues are rebuilt from the router's due times and arrival order on restart.

For rollback detection, give the venue `--router-minimum-tip PATH` with the trusted `records` and hex `digest` of a previously acknowledged router tip. Store this pin independently of the journal and backups. The venue refuses a restored prefix that omits the pin. A restore without a sufficiently recent pin still depends on trusted storage.

## Option and spot order admission

Start the feature-enabled venue with `--pq-desk-orders` to extend hybrid order admission to options and spot. Activation is journaled once and applies to new orders for enrolled accounts. Earlier classical orders replay under their original policy. New classical orders and agent-signed orders for enrolled accounts are refused after activation. Unenrolled accounts use the existing order flow.

`POST /api/options/intent-id` and `POST /api/spot/intent-id` return the same signing context as perpetual orders. Both market encoders sign the classical order ID with BIP340. The SLH-DSA envelope binds the canonical option or spot payload, including the legs and per-asset limits or the pair, side, quantity and price. Option and spot payloads have distinct domain prefixes, and cancellation has a distinct action. Send the envelope as hex `authorization` on the corresponding `/intents` request. The browser computes both signing messages locally from the market's canonical order encoder.

The durable router verifies both signatures before recording the order, then re-verifies them on journal replay under the epoch active at submission. Option and spot share the existing per-channel order sequence. Settlement acknowledgements follow the separate settlement policy.

```sh
cargo test --release --locked -p shz-venue --features pq-authorization hybrid_desk_orders
node --test ui/venue/test/pq_signer.test.mjs ui/venue/test/options.test.mjs ui/venue/test/spot.test.mjs
```

## Hybrid settlement authorization

Start the feature-enabled venue with `--pq-settlement` to require hybrid owner signatures for enrolled accounts at settlement. The router journals activation once and enforces it on every subsequent startup. It replays records before activation under the policy in force when they were written. Enroll or rotate the same SLH-DSA key with `--pq-order-policy PATH`. Unenrolled owners continue to use BIP340.

For an enrolled owner, sign each pending item’s existing BIP340 digest with both keys. The hybrid intent uses that exact 32-byte digest as both the request ID and the payload. Its other fields are the router deployment, owner and action. The envelope must use the active key epoch. Use `BatchApproval` for preparing a perpetual batch and `ChannelAcknowledgement` for the perpetual resolution or a staged option or spot channel update. Send the envelope as hex `authorization` on the corresponding item in `POST /api/signatures`. The browser issues these approvals with the same unlocked signer used for orders.

The journal binds each accepted envelope to its allocation lane and verifies it during replay. Partial submissions collected before a durable transition may need to be signed again after a restart. A batch that reaches its deadline can still release collateral without owner signatures through the existing peer and monitor abort path. Oracle-driven ownerless expiry uses the existing expiry rules.

The synthetic localhost test submits perpetual orders, approvals and acknowledgements over HTTP, restarts between prepare and acknowledge, and replays committed and deadline-aborted batches. The spot test covers hybrid acknowledgement, settlement and replay. The durable-router tests also cover key rotation, misplaced or duplicate evidence, and exact retry handling.

```sh
cargo test --release --locked -p shz-venue --features pq-authorization hybrid_settlement
cargo test --release --locked -p shz-venue --features pq-authorization spot_round_commit_abort_and_restart
cargo test --release --locked -p shz-dex --features pq-authorization --test hft06_tiered_durable
```

## Hybrid wallet-link certificates

Once a browser trading key has an enrolled SLH-DSA key, both new wallet links and renewals require a hex `authorization` envelope alongside the BIP340 `session_signature`. This applies to `POST /api/wallet/nostr/link` and `POST /api/wallet/lnurl/confirm`. The challenge or authenticated status supplies the `pq` policy. The browser recomputes the existing wallet-link digest from the network, wallet protocol, wallet and trading keys, challenge nonce and certificate expiry. The `WalletLink` action signs that exact digest as both request ID and payload. Unlock the backup for the active trading account before linking or renewing.

The venue verifies the external wallet proof before recording the hybrid trading-key certificate. Nostr wallets still use their own BIP340 event signature, and LNURL wallets use ECDSA over the challenge. A rejected envelope leaves the challenge available for a valid retry. The router replays both trading-key signatures under the epoch active at issuance, keeps the first wallet identity bound to the trading key, and requires a later expiry for renewals. Existing wallet links remain valid through their recorded expiry. Unenrolled trading keys continue to use the classical wallet-link flow.

```sh
cargo test --release --locked -p shz-venue --features pq-authorization hybrid_wallet_links
node --test ui/venue/test/wallet.test.mjs
```

## Browser order signer

The feature-enabled testing venue shows an SLH-DSA order key panel under the wallet. Creating a SHAKE-128f backup downloads a private seed file and shows the public `SHZK` record for operator enrollment. To trade, unlock the enrolled backup from that panel. The browser's existing BIP340 signer signs the order ID. Its separate `sign-pq.wasm` instance signs an envelope over the locally encoded order fields and pinned deployment and key epoch. The browser refuses a missing or older policy after seeing an enrollment, and it clears the loaded SLH-DSA key when the user locks the signer or switches accounts.

The seed file contains ASCII `SHZB`, version one, the algorithm byte, an eight-byte big-endian epoch, then FIPS 205's `SK.seed`, `SK.prf` and `PK.seed` in that order. The browser draws these from Web Crypto and recomputes the same public key on restore. Import accepts all four supported SHAKE profiles. The backup is plaintext. The page persists only public SLH-DSA policy metadata, and the separate WASM instance keeps the loaded private key for the session. Each signature uses fresh Web Crypto hedging entropy, and the WASM exchange clears the input buffer on success or rejection. The testnet BIP340 wallet retains its existing key-storage behavior.

```sh
CARGO_PROFILE_RELEASE_OPT_LEVEL=3 CARGO_PROFILE_RELEASE_LTO=true \
CARGO_PROFILE_RELEASE_CODEGEN_UNITS=1 CARGO_PROFILE_RELEASE_PANIC=abort \
CARGO_PROFILE_RELEASE_STRIP=true \
  cargo +1.99.0 build --release --locked -p shz-wasm-sign \
    --features pq-authorization --target wasm32-unknown-unknown
cp target/wasm32-unknown-unknown/release/shz_wasm_sign.wasm ui/venue/sign-pq.wasm
node --test ui/venue/test/crypto.test.mjs ui/venue/test/pq_signer.test.mjs

cargo +1.96.1 build --release --locked -p shz-venue --features pq-authorization
node research/shz_pq_signatures/browser-benchmark.mjs \
  /path/to/chromium target/release/shz-venue /tmp/shz-browser.json 3
```

The Chromium fixture runs on localhost with a synthetic account and a locally signed test-oracle packet. It checks that the browser and venue agree on the canonical intent, then verifies a hybrid post and cancellation through the actual venue and through the page's wallet and order controls. It also checks rejection of a classical-only post, reuse of a post envelope for cancellation, and an exact replay. The benchmark measures a warm WASM module with fresh instances. SLH-DSA restoration recomputes the public key. Browser signing time includes order and envelope encoding. The memory field reports WASM linear-memory capacity in the signer instance.

The Chromium 158 Windows receipt used three samples per profile. The existing BIP340 browser flow took a median 2.6 ms to encode, sign and self-check an intent. Its key generation and public-key derivation took 0.6 ms. The new WASM module is 254,358 bytes and reached 1,245,184 bytes of linear-memory capacity per instance during this run.

| SLH-DSA profile | Restore ms | Sign and encode ms | Envelope bytes |
| --- | ---: | ---: | ---: |
| SHAKE-128s | 588.0 | 4,420.0 | 7,871 |
| SHAKE-128f | 9.7 | 222.2 | 17,103 |
| SHAKE-192s | 719.2 | 4,902.0 | 16,239 |
| SHAKE-256s | 294.6 | 3,671.5 | 29,807 |

## Reproduce native measurements

```sh
cargo +1.96.1 test --release --locked -p shz-pq-signatures --no-default-features
cargo +1.96.1 test --release --locked -p shz-pq-signatures --all-features
cargo +1.96.1 build --release --locked -p shz-pq-signatures --features lattice-comparison --example signature_bench
python -m pip install psutil==7.2.2
python research/shz_pq_signatures/benchmark.py target/release/examples/signature_bench /tmp/signature-cpu.json --lattice
```

Each algorithm runs in a separate CPU process. The Rust example measures key generation, signing plus encoding, and decoding plus verification of the same wire representation in memory. The receipt includes individual timings and sampled peak resident memory. Signing and verification here cover a single local policy and a constant-size synthetic trading intent. Hardware acceleration and consensus spending require separate experiments.

Pass `--order-test PATH` to the harness to include the compiled HFT-06 admission benchmark. The workflow obtains the path from Cargo's JSON test build output. Both profiles execute 25 synthetic maker/taker matches on separate durable routers, then reopen their journals and check the fill count. Admission includes verification and journal persistence. The benchmark prepares the signatures before the timed segment so the signing delay is measured separately in the primitive cases. Execution timing covers processing already-admitted orders.

The Windows HFT-06 receipt records 50 admissions per profile. These are medians from one run using the same matcher and workload.

| Authorization | Admission ms | Execution ms | Extra binary envelope bytes per order | Final journal bytes |
| --- | ---: | ---: | ---: | ---: |
| BIP340 | 1.141 | 0.916 | 0 | 82,921 |
| BIP340 and SLH-DSA-SHAKE-128f | 15.723 | 1.113 | 17,103 | 1,794,833 |

The current hex field adds 34,206 HTTP payload bytes per hybrid order before JSON framing. The full envelope is retained for independent verification during journal replay. These results measure the durable router and exclude HTTP, browser signing and network latency.

The [order authorization experiment](ORDER_AMORTIZATION.md) compares exact-order Merkle batches with bounded hybrid session delegation using synthetic inputs.

```sh
build=$(mktemp)
cargo +1.96.1 test --release --locked -p shz-dex --features pq-authorization \
  --test hft06_tiered_durable --no-run --message-format=json > "$build"
order_test=$(jq -r 'select(.reason == "compiler-artifact" and .target.name == "hft06_tiered_durable" and .executable != null) | .executable' "$build")
python research/shz_pq_signatures/benchmark.py target/release/examples/signature_bench \
  /tmp/signature-and-admission-cpu.json --lattice --order-test "$order_test"
```

The first Windows CPU receipt used five samples per algorithm. Times below are medians in milliseconds.

| Algorithm | Key bytes | Signature bytes | Keygen ms | Sign and encode ms | Decode and verify ms |
| --- | ---: | ---: | ---: | ---: | ---: |
| BIP340 | 32 | 64 | 0.120 | 0.116 | 0.092 |
| SLH-DSA-SHAKE-128s | 32 | 7,856 | 253.240 | 2,277.584 | 1.929 |
| SLH-DSA-SHAKE-128f | 32 | 17,088 | 3.581 | 82.357 | 4.881 |
| SLH-DSA-SHAKE-192s | 48 | 16,224 | 469.341 | 4,036.177 | 2.850 |
| SLH-DSA-SHAKE-256s | 64 | 29,792 | 293.595 | 3,673.964 | 5.241 |
| ML-DSA-44 | 1,312 | 2,420 | 0.127 | 0.240 | 0.109 |
| ML-DSA-65 | 1,952 | 3,309 | 0.165 | 0.208 | 0.150 |

SLH-DSA follows FIPS 205 using the pinned `fips205` 0.5.0 implementation. ML-DSA follows FIPS 204 via `fips204` 0.5.0 and requires `lattice-comparison`. The checked-in lockfile includes the package checksums. These research builds have no module-validation claim. [FIPS 205](https://csrc.nist.gov/pubs/fips/205/final) · [FIPS 204](https://csrc.nist.gov/pubs/fips/204/final)

## Native SHRINCS reference

Build with `--features shrincs-reference` to add a SHA-256 SHRINCS backend to the versioned authorization policy. Algorithm byte `0x30` fixes the profile to the draft at `ab78e53e09736576adc53a76a0e6aa0efbc8b6b7`. The Rust dependency is pinned to `0ba917d9f0a9989d033d9fc2a31b97de9e1de35f`. Its September stateful encoding differed from this draft. The adapter uses the eight-byte WOTS+C grinding padding in the pinned Python reference. Known answers generated from that Python revision check keys and signature bytes for balanced, unbalanced and stateless cases. [Pinned draft](https://github.com/SHRINCS/shrincs-bip/tree/ab78e53e09736576adc53a76a0e6aa0efbc8b6b7) · [Rust reference](https://github.com/AppliedPQC/shrincs-rs/tree/0ba917d9f0a9989d033d9fc2a31b97de9e1de35f) · [Known answers](receipts/shrincs-draft-kat.json)

`ManagedShrincs` locks two independently maintained authenticated journals and synchronizes both reservations before invoking the cryptographic signer. Each journal stores a high-water mark. Reopening takes the greater authenticated value and can burn a slot after interruption. The signing budget follows the underlying key across changes to the authorization epoch. A missing, unauthenticated or incomplete journal prevents stateful signing. A key restored from its seed can sign statelessly, and the managed path also uses the stateless signature after it exhausts all slots.

The safety argument requires at least one live replica to retain every reservation through storage rollback. The local tests and benchmark use two files on one filesystem to exercise process failure, locking and recovery. A common-mode rollback can restore both files to an earlier authentic prefix. Live stateful deployment requires independently rollback-resistant storage and security review of the reference. [State management guide](https://github.com/SHRINCS/shrincs-bip/blob/ab78e53e09736576adc53a76a0e6aa0efbc8b6b7/docs/state.md)

The Lean model proves that a single retained reservation advances the recovered counter, a single replica rollback cannot reissue a completed slot, and exhaustion refuses further stateful allocation. The model assumes live authenticated data and abstracts cryptography, storage and locking. [Reservation model](formal/ShrincsReservations.lean)

Across three depth-five runs on the local Windows CPU, the six stateful positions per run produced 548–612-byte signatures with a 3.0 ms median including journal synchronization and envelope encoding. The 5,777-byte stateless path took 288 ms after exhaustion and 292 ms after seed restoration. Native median decode and verification took 47 µs for the stateful path and 271–294 µs for stateless signatures. [Native benchmark receipt](receipts/shrincs-native-windows.json)

```sh
cargo test --release --locked -p shz-pq-signatures --features shrincs-reference
cargo build --release --locked -p shz-pq-signatures --features lattice-comparison,shrincs-reference --examples
python research/shz_pq_signatures/benchmark.py target/release/examples/signature_bench \
  /tmp/shz-native.json --samples 3 --lattice \
  --shrincs-recovery target/release/examples/shrincs_recovery_bench
python research/shz_pq_signatures/shrincs_channel_benchmark.py /path/to/shrincs-bip \
  /tmp/shrincs-draft-kat.json --kat
lean research/shz_pq_signatures/formal/ShrincsReservations.lean
```

## Multi-device SHRIMPS

The experimental SHRIMPS profile uses the independent Go implementation at revision `da711b11f03c4af0d610996f89848e9e15770b73`. Its 32-byte public key commits to a compact and a fallback SPHINCS+ root. Signatures are 2,564 and 4,052 bytes, including the sibling root. These sizes identify the pinned implementation's two profiles and are separate from standardized SLH-DSA and the SHA-256 SHRINCS draft. [SHRIMPS proposal](https://blog.blockstream.com/shrimps-2-5-kb-post-quantum-signatures-across-multiple-stateful-devices) · [Pinned Go implementation](https://github.com/andrepatta/hashsig/tree/da711b11f03c4af0d610996f89848e9e15770b73/go/shrimps)

The native reference accepts a compact budget per key object. The managed signer instead has one issuer per raw seed, with a lifetime maximum of 1,024 installations. Each compact-enabled installation can spend one compact reservation and each installation has at most 2³⁰ fallback operations. Issuance and signing each reserve their counter in both authenticated replicas before proceeding. Provisioned devices sign independently of the issuer. Reopening uses the greatest authenticated counter, including a reservation interrupted before signing. When a device loses its live state, the issuer can provision a fresh fallback-only installation under the same public key. See the issuer and signing invariants in the [Lean model](formal/ShrimpsBudgets.lean).

The prototype assumes a trusted issuer, seed custody that prevents unmetered use, and at least one current independently rollback-resistant replica for each counter. Copied or jointly rolled-back live state can defeat those protections. The tests use files on one local filesystem and cover locking, concurrent requests, a process interruption between replica writes, and a single-replica rollback. The Go backend is research code and remains outside browser, venue and consensus enrollment.

Build Rust with `--features shrimps-external` for the `0x31` authorization profile. The policy prepares the full Rust canonical message for the external signer and validates the received envelope under the receiver's configured keys. An explicitly supplied verifier handles only the SHRIMPS entry. BIP340 and other built-in entries still use their own verification paths.

Three local Windows CPU trials with Go 1.27.4 produced six compact signatures and three fallback signatures. Median signing took 1.64 s on the compact path and 1.88 s on the fallback path, including both journal syncs. Repeated warm verification took a median 151 µs and 2.20 ms respectively. The observed peak working set was 172 MiB. [Native SHRIMPS receipt](receipts/shrimps-native-windows.json)

```sh
(cd research/shz_pq_signatures/shrimps && go test -mod=readonly ./... && \
  go build -mod=readonly -trimpath -o /tmp/shrimps-probe ./cmd/shrimps-probe)
SHZ_SHRIMPS_PROBE=/tmp/shrimps-probe cargo test --release --locked \
  -p shz-pq-signatures --features shrimps-external --test shrimps_external -- --ignored
python research/shz_pq_signatures/benchmark.py target/release/examples/signature_bench \
  /tmp/shz-shrimps.json --samples 3 --shrimps-probe /tmp/shrimps-probe
lean research/shz_pq_signatures/formal/ShrimpsBudgets.lean
```

## Wire and authority

Public key records encode ASCII `SHZK`, an 8-bit version of one, a 64-bit big-endian epoch, an algorithm byte and the full fixed-size public key. An envelope encodes ASCII `SHZS`, the same version and epoch format, a one-byte count, then entries in ascending algorithm order. Each entry begins with its algorithm byte. Fixed-size algorithms put the signature immediately after the identifier. The two-path SHRINCS and SHRIMPS profiles add a 16-bit big-endian length before the signature. An empty entry list, duplicate algorithms, unknown identifiers, invalid lengths and trailing bytes fail decoding.

The signed bytes start with the domain string `Lightninger authorization v1` and a zero byte. They then include the active epoch, the complete ordered algorithm/key list, the 32-byte deployment and principal identifiers, the action byte, a 32-byte request identifier, the big-endian 32-bit payload length and the entire payload. The limit is 64 KiB. FIPS signing also uses the non-NUL domain string as its context. The application chooses the expected deployment, principal, policy and action independently of the envelope.

An AND policy accepts exactly its configured signer set and current epoch, with every signature valid over the same intent. The verifier rejects a stripped entry, key changes or a relabelled epoch even when the available signature is otherwise cryptographically valid. Replay of exact same bytes requires an application-level one-use check. The perpetual router does this with the allocation sequence in its journal. Other application actions must commit their own request consumption with the corresponding state effects. Tests cover malformed data, cross-action and cross-request substitution, downgrade, key replacement, epoch changes, entropy failure and concurrent retries.

Lean 4.19.0 checks the single-lane admission model with `lean research/shz_pq_signatures/formal/OrderAuthorization.lean`. In the model an enrolled lane requires both verifiers and the exact epoch. Admission consumes the sequence, a rotation increases the active epoch while preserving the consumed sequence, and an old-epoch envelope remains invalid. The Rust recovery tests separately check journal replay and refusal of a restored prefix below an independent pin.

One option for high-frequency authorization is to sign a Merkle root over (m) exact ordered intents. A receiver that caches the authenticated root amortizes one signature verification over (m) actions and checks a membership path per action. It still consumes each request identifier independently. A safe format needs separate leaf and branch domains, an exact leaf count and index, and the same deployment, principal and policy epoch binding as a single action. This batches fixed actions. Session delegation instead authorizes a constrained future signer and requires an explicit instrument scope, notional and rate limits, expiry, revocation and a separate replay namespace.

## Threat model

| Threat | Affected authority and qualification criterion |
| --- | --- |
| Classical elliptic-curve breakthrough or fault-tolerant Shor execution | Exposed EC public keys lose their discrete-log defense. Inventory both application keys and on-chain authorization. A hybrid conjunction binds an independent hash-based key, while an unmodified Bitcoin EC spend path or Lightning identity retains its own exposure. A NUMS Taproot internal key changes classical knowledge of the scalar and retains a public point. |
| Efficient classical tensor simulation | A concrete classical reduction, oracle complexity and measured resource estimate would establish which cryptographic problem becomes practical. Track advances in quantum-circuit simulation separately from evidence of an efficient attack on deployed keys. |
| Lattice complexity breakthrough | Evaluate the optional FIPS 204 profiles separately under the applicable lattice results. Compare size and throughput independently from migration eligibility. |
| Generic quantum hash attacks | Analyze preimages, collisions, multi-target losses and lifetime signature budgets separately. Track the actual hash outputs and the number of signatures and verification targets in each protocol. |
| Crash, restored backup or concurrent device | Persist epoch and anti-replay state across restart. A stateful signature path must reserve each signing position durably before creating a signature. A backup restore needs a safe fallback, a fresh signing key, or device isolation that prevents reuse of consumed positions. |

## Migration status

| Track | Classification | Evidence required for migration |
| --- | --- | --- |
| SIG-01 BIP340 and off-chain hash authorization | Existing BIP340 baseline is deployable today. Hybrid order, settlement, wallet-link and browser authorization and the native SHRINCS and SHRIMPS references are experimental under current consensus. | Qualify hardware-backed counter storage, independent device provisioning and receiver integration on deployed application paths. |
| SIG-02 oracle confederation | Independent hash quorum certificates are experimental. The NEAR bond custody runs on a local sandbox. | Integrate finalized custody rosters into the live relay and qualify public-network governance, monitoring and payouts. |
| SIG-03 settlement descriptors | Existing P2TR and P2WSH are deployable today under their existing assumptions. P2MR and proposed PQ signature leaves are soft-fork dependent. | Validate inventory, recovery, witness templates and fee models on regtest. Admission of experimental funding must be tied to a qualified consensus environment. |
| SIG-04 DLCs | Hash-conditioned unilateral settlement is qualified on patched regtest and depends on proposed Bitcoin consensus changes. | Qualify independent oracle release, durable package recovery and production dispute liveness. |
| SIG-05 channels | Existing LDK is deployable today. Bilateral PQ settlement is qualified on patched regtest and depends on proposed consensus changes. | Qualify durable peer state and HTLCs, then address transport, gossip, and BOLT interoperability. |
| SIG-06 current consensus custody | PQB and QSB are experimental under current consensus. Archived full-puzzle spends verify offline. Strict stock regtest rejects relay and confirms the synthetic PQB rehearsal by local mining. | Qualify full-puzzle operations and miner access for long-lead reserves. Time-critical unilateral exits remain unqualified. |

Bitcoin BIP revision `1c7f8c0385d6984efd52e6e05f9cc087f9608b54` lists BIP360 v0.12.1 and BIP361 as drafts. P2MR removes the Taproot key-path spend and requires a separate choice of script authorization. BIP361 describes a staged migration and legacy-signature sunset. [BIP360](https://github.com/bitcoin/bips/blob/1c7f8c0385d6984efd52e6e05f9cc087f9608b54/bip-0360.mediawiki) · [BIP361](https://github.com/bitcoin/bips/blob/1c7f8c0385d6984efd52e6e05f9cc087f9608b54/bip-0361.mediawiki)
