# Amortized hybrid order authorization

The opt-in `order-amortization` research feature tests exact-order Merkle commitments and hybrid session delegation. Both use BIP340 and SLH-DSA at the account root. The venue continues to use its per-order admission path. The benchmark uses synthetic orders and measures in-memory authorization.

## Signed scope and replay

The receiver supplies the deployment, owner and 32-byte lane from its canonical order and account registry. The lane represents one sequence domain. The signed window is `lane[32] || first_sequence:u64 || count:u16 || opens_us:u64 || expires_us:u64` in big-endian order. It covers 1 to 256 consecutive sequence positions and at most five minutes. Verification accepts the opening time and excludes the expiry time. It requires exactly the receiver's next lane sequence and the receiver's exact active key set and epoch on every use, including for cached certificates. Only trade and cancel intents are eligible.

The root certificate uses the existing canonical `SHZS` AND policy with distinct action IDs for a batch and a session. Its outer deployment and principal come from the owner context, with an all-zero request ID reserved for these certificate actions. Certificates alone have no order effects. The receiver must derive the canonical order and request ID independently, apply matching and exposure rules, and commit sequence consumption with the order effects. Concurrent requests must serialize this check and write for each lane. Replay must rebuild the same active epoch, lane sequence and certificate evidence at the historical acceptance point with the recorded admission time. A separately retained journal checkpoint is needed to detect restoration of an older valid prefix.

## Exact-order Merkle batch

Append a 48-byte root to the window and sign that certificate once. Use SHA3-384 with the fixed domain `Lightninger order tree v1\0` followed by one byte for the node type. A leaf hashes type 0, its sequence, action, 32-byte order request ID, four-byte payload length and exact payload. A parent hashes type 1 and its left and right hashes in order. Pad to a power of two with type 2 and the big-endian two-byte padding position. The signed count determines the exact proof depth. The sequence determines the proof position. The receipt carries consecutive 48-byte siblings, with zero siblings for a one-order batch. The certificate signs the common deployment, owner and lane for every leaf. [RFC 9162 §2.1](https://www.rfc-editor.org/rfc/rfc9162.html#section-2.1)

For a certified root, accepting new order bytes for a position either creates a collision at the leaf or makes two different child pairs hash to the same parent along the path. An unauthorized root or window requires a forgery of the mandatory root SLH-DSA signature when BIP340 is breakable. This argument assumes a canonical, injective encoding of the economically relevant order fields. SHA3-384 has a generic collision benchmark of roughly 2^128 quantum queries in the BHT model, with substantial memory and coherent computation. This estimate is for the tree hash alone. Deployment-wide security also depends on the SLH-DSA parameter set and multi-user target count. [Brassard, Høyer and Tapp](https://arxiv.org/abs/quant-ph/9705002) · [FIPS 205](https://csrc.nist.gov/pubs/fips/205/final)

A batch gives the lowest bandwidth when all preapproved orders are used. It requires exact orders before the account signs the root. A skipped sequence can stall later positions under the strict-next rule. A new window can authorize a replacement at the current sequence, and the application must define how to cancel any simultaneously valid old authorization. Production use would need durable certificate storage, per-lane admission and explicit expiry and replacement handling.

## Hybrid session

The certificate appends two versioned public keys for independently generated ephemeral BIP340 and SLH-DSA signers. Both have the owner's epoch. The delegated hash key has the same or a larger SLH-DSA seed length as the owner hash key. A delegated order signs a 48-byte SHA3-384 identifier of the exact root policy and certificate signing message, its eight-byte sequence and original payload in the distinct session trade or cancel domain. The outer signing context also binds its original request ID, owner and deployment. The session mechanism can authorize new orders within the window. A stolen or quantum-recovered BIP340 key alone cannot authorize a delegated order. A certificate that delegates only to BIP340 would allow new orders after a quantum break of the delegated key even with an intact owner SLH-DSA key.

Both delegated keys together can authorize any eligible order in the signed lane and window. There is no certificate-level per-order price or size budget. Matching and market risk remain under receiver policy. Immediate invalidation of all outstanding grants uses an owner epoch change. The prototype has no individually journaled revocation or nested delegation. Signatures are stateless at the key level. Preventing a second acceptance after restart is a receiver-state requirement.

## Native CPU results

The direct BIP340 and SHAKE-128f envelope is 17,168 bytes. It took a median 52.12 ms to sign and encode and 3.07 ms to decode and verify across three Windows x86-64 trials.

| Filled batch | Total authorization bytes | Bytes per order | Build and sign ms | Verify certificate and all proofs ms |
| ---: | ---: | ---: | ---: | ---: |
| 1 | 17,274 | 17,274 | 53.93 | 3.18 |
| 8 | 18,426 | 2,303.25 | 53.72 | 3.27 |
| 32 | 24,954 | 779.81 | 56.95 | 3.28 |
| 256 | 115,578 | 451.48 | 53.42 | 4.24 |

The verification column adds the separately measured median certificate and proof times. A filled 256-order batch used 97.4% fewer authorization bytes than 256 independent direct envelopes. The SHAKE-128f session used the same 17,168 bytes per order and added its 17,318-byte certificate. The SHAKE-128s session used 7,936 bytes per order plus the same certificate and took a median 1,487.32 ms to sign and encode each order. It decreased bandwidth at substantially higher signing latency. Both SHAKE-128 profiles are in the same FIPS 205 security category. These timings provide no estimate of end-to-end router throughput, persistence or tail latency.

## Reproduction

```sh
cargo test --release --locked -p shz-pq-signatures --features order-amortization
cargo run --release --locked -p shz-pq-signatures --features order-amortization \
  --example order_amortization_bench -- 3
```

Pass `--order-amortization PATH` to the shared benchmark harness for the same trial data with executable hash and sampled resident memory. The receipt counts the signed descriptor once and raw path or session envelope bytes per delivered order. It excludes order bytes, transport hex, certificate references and framing. The benchmark separates cold certificate verification from work performed with the verified certificate in memory. [Windows native receipt](receipts/order-amortization-windows.json)
