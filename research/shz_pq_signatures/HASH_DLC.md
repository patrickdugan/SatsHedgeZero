# SIG-04 Hash Discreet Contract

## Protocol and settlement rules

This version uses independent hashlock openings from an oracle committee and presigned SLH-DSA settlement transactions on the pinned experimental P2MR node. It uses the existing inverse BTC/USD payoff and dyadic CET compressor. Funding is limited to an offline regtest with both P2MR and the test node’s signature opcodes active. A production funding path requires consensus and channel integration. [BIP360 draft](https://github.com/bitcoin/bips/blob/5fd96e901f0e92c94ed22d6f8e38222384fede09/bip-0360.mediawiki) · [Pinned opcode implementation](https://github.com/DarkincStudio/bitcoin-pq-softfork/tree/486de726b3e60d3f075b860e0c6fe84af09d02df)

### Event and oracle openings

- An event fixes the deployment, event ID, oracle roster epoch, unsigned integer USD price width, and CET locktime height. The two identifiers are 32 bytes and the epoch is unsigned 64-bit. Positive integer prices that fit the declared width are admissible. A price outside that domain is refused. If a provider supplies price e8, the feed policy must specify integer conversion before authorizing releases.
- A prefix consists of its depth and its leftmost price, aligned to the dyadic interval at that depth. For each published prefix and each of five fixed member positions, provision a separate 32-byte opening. The optional deterministic derivation uses HMAC-SHA256 keyed by that member’s independent random oracle secret and commits to the full event, member, depth and leftmost price. The manifest contains SHA-256 of each opening, sorted by prefix. Its pinned root commits to the event and the entire ordered manifest. Secret derivation and manifest distribution are different operations.
- The parties obtain an authenticated manifest before exchanging signatures. The oracle adapter pins the root under the existing event commitment and requires a distinct vote from each of the five members. Each member checks its own commitment column before voting. The regtest fixture supplies a local manifest pin. Each member releases openings only after the event matures and only for published prefixes containing its one final price. A durable one-decision lock and independently authenticated price inputs are needed before operating a signer for live events. A funded script freezes its roster, so revocation requires refinancing before the event or settling through a permitted path.
- A CET requires four of five matching openings. The signed oracle certificate path may use a separate three-of-five rule. The Bitcoin path chooses four-of-five so two accepted opening sets intersect in at least three member positions. With at most two equivocators, conflicting CETs of the same partition cannot both acquire enough openings if honest members release only along one path. Withholding by two members can prevent CET settlement. A participant keeps its independent refund as the timeout path.

### Funding tree and authorization

1. Compute the inverse payoff partition with the existing compression algorithm. Each approved refinement is a partition of exact dyadic child intervals, with each representative payout recomputed from its endpoints under the same bound. Prefixes are sorted, disjoint and cover the price domain. Freeze the payoff, the manifest root, party keys, payout scripts, fee reserve, refund height and a fresh 32-byte contract nonce into the contract identifier.
2. Commit to a balanced P2MR tree with one leaf per CET, one refund leaf and one cooperative leaf. Each leaf contains the contract ID in a dropped push. The compiled tree uses version `0xc0`, nonzero depth and a control byte `0xc1`. Each CET leaf checks its absolute event height and four of five individual SHA-256 locks, then checks both independent SLH-DSA-SHA2-128s signatures. The threshold script takes five witness slots in member order, with a 32-byte opening or an empty byte string in each slot. It hashes each provided opening, fails on a bad value, and adds the successful checks. The refund leaf checks a later absolute height and two signatures. The cooperative leaf checks two signatures.
3. Freeze the funded outpoint and amount before signing. Each CET pays the two exact compressed amounts to the agreed scripts and consumes the explicitly funded fee reserve. Zero payouts are omitted. The refund returns the original margins, using the same fee reserve. The parties use the test node’s SLH-DSA key version with the BIP342 default hash type and empty context. This signature message commits to the input outpoints, amounts, scriptPubKeys, sequences, outputs, version, locktime and exact leaf. Exchange and verify all CET and refund signatures before funding. A real deployment also needs a durable package and a funding protocol that fixes the outpoint, survives replacement and preserves each party’s ability to validate the peer’s package.
4. After maturity, either party uses the signed CET and authentic openings for its prefix. If the oracle withholds, either can publish the previously signed refund after its height. In both cases the first possible confirmation height is the transaction locktime plus one. A late oracle can race a mature refund, since this script expresses only a lower height bound. The UTXO admits one confirmed spend. Two signatures on the cooperative path can authorize a successor funding output or a netted cooperative settlement. An already signed unilateral CET is bound to its own outputs and cannot be transformed into a multilateral batch by combining signatures.

## Security game

The challenger pins the manifest and immutable contract terms, creates both parties’ keys, fixes a funding outpoint and provides only the presignatures for the authorized CETs and refund. The adversary can hold one party’s key, choose and schedule oracle inputs for at most two equivocal members, see all on-chain data and public openings, and mutate transactions. It wins if it produces an admissible spend from the funded outpoint that pays different outputs, takes an early CET or refund path, consumes a wrong-prefix opening, or obtains a conflicting CET without any additional honest member equivocating. The game excludes chain reorganization beyond confirmation policy and treats consensus script execution, approved oracle observation and honest custody as assumptions.

- Output substitution requires a new honest-party signature on a different consensus message, or a hash/commitment collision. Signatures for one outpoint and branch cannot authorize another outpoint or branch. A separate contract can intentionally subscribe to the same public event. Its own outpoint, terms and presignatures govern spending.
- Early settlement at a smaller block height fails the script even if openings leak. Correctness after maturity still depends on honest observation and protected opening custody. Withhold enough openings and the counterparty can force the slower refund, subject to relay and fee conditions.
- A wrong-prefix opening must match an independent commitment. The intersection argument supplies an honest common member if at most two equivocate. Conflicting sets of published openings identify the overlapping positions that released both, assuming public release records are retained. An on-chain hash opening alone binds committed knowledge, while signed public attestations provide attribution and stronger external evidence.
- A copied presignature for the cooperative path from a compromised party does not grant the other party’s signature. Unilateral settlement also requires the peer’s complete signed package before funding, long-term monitoring, and sufficient fees. The prototype models a fixed fee reserve. Changing a CET fee by changing signed outputs requires fresh signatures. Adding independent inputs also changes the signed message.
- The oracle can stay unaware of which prepublished prefixes parties use when its full manifest is public and not tailored on demand. Custom prefix requests, funding metadata, and revealed on-chain scripts can weaken privacy. The released witness exposes the selected threshold conditions, so this construction does not inherit the scriptless on-chain privacy of classical DLCs. [Original DLC construction](https://adiabat.github.io/dlc.pdf) · [Numeric outcome specification](https://github.com/discreetlogcontracts/dlcspecs/blob/master/NumericOutcome.md)

## Compression and alternatives

A balanced TapBranch tree gives logarithmic control blocks, while computing all control paths together shares the node hashes used by multiple openings. The oracle’s commitment manifest can also use a Merkle index to share authentication paths when several records are fetched at once. This version pins a single canonical manifest and downloads it whole. Sharing authentication paths makes commitments smaller to distribute. It does not permit deriving one prefix’s secret from another. In particular, a construction where the parent opening generates its child openings would let a legitimately published coarse prefix unlock incorrect finer payouts in other partitions. An opening per prefix avoids that dependency. The performance study reports the individual commitment and witness sizes separately from complete presignature storage.

Lattice adaptor signatures offer a possible scriptless design. The published construction uses Module-LWE and Module-SIS and evaluates adaptor signatures and payment channels. Integration would need the exact adaptor-compatible verification algorithm and a consensus authorization rule. Existing ordinary ML-DSA comparison support in Lightninger does not provide that adaptor functionality. A covenant with explicit transaction-template checks could reduce the number of large presignatures, but it would change the deployment requirements. [Post-quantum adaptor signature construction](https://eprint.iacr.org/2020/845.pdf)

## Qualification criteria

Regtest qualification must independently confirm unilateral CET and refund spending, refuse early or wrong-prefix spends, and refuse altered payouts. A whole-package verification check must run before synthetic funding. Benchmark output distinguishes preparing unsigned CETs, complete presignature storage, native signing and verification, Bitcoin witness weight, and fee estimates. Counts to evaluate are 64, 256, 1,024, 4,096 and 19,192 CETs. A larger-plan weight estimate carries no implication that every large-plan signature was generated or admitted by Bitcoin Core.

## Observed regtest and scale results

Before broadcasting the funding transaction, the fixture verified 20 CET signature pairs and five refund pairs. It also refused a missing package and signatures exchanged between CETs. The pinned experimental Bitcoin Core 32.1 build confirmed the following spends on offline regtest. Its funding transaction paid 1,011 synthetic satoshis and was 337 vB including five contract outputs and wallet change. [Consensus test receipt](receipts/hash-dlc-regtest-linux.json)

| Spend | Virtual bytes | Witness bytes | Blocks after funding |
| --- | ---: | ---: | ---: |
| Unilateral CET | 4,192 | 16,312 | 6 |
| Timelocked refund | 4,087 | 15,893 | 12 |
| Cooperative rollover | 4,067 | 15,888 | 1 |
| Two-input cooperative netting | 8,099 | 31,776 | 1 |

Core refused early CET and refund broadcasts. It rejected three openings, a token from another prefix, a payout substitution, an earlier transaction locktime and a replay onto another contract’s funded outpoint. The oracle adapter’s unit test requires five distinct manifest votes. Lean checks the conditional opening-quorum uniqueness result, the timelock gates, one-spend state transitions and collateral conservation in the abstract model.

The synthetic scale fixture splits dyadic intervals to reach the requested counts and recomputes each child’s midpoint payout with the same inverse function. Compile times include the oracle commitment manifest, script tree and validation. Unsigned preparation serializes and measures every CET. Presignature storage counts both 7,856-byte signatures including the refund, before transport framing or additional backups. [Scale measurements](receipts/hash-dlc-sizing-linux.json)

| CETs | Compile ms | Unsigned prep ms | Signature bytes | CET virtual bytes | Estimated force-close sats at 10 sat/vB |
| ---: | ---: | ---: | ---: | ---: | ---: |
| 64 | 0.23 | 0.02 | 1,021,280 | 4,224 | 42,240 |
| 256 | 0.81 | 0.06 | 4,037,984 | 4,240 | 42,400 |
| 1,024 | 3.28 | 0.24 | 16,104,800 | 4,225–4,256 | 42,250–42,560 |
| 4,096 | 13.83 | 1.07 | 64,372,064 | 4,241–4,272 | 42,410–42,720 |
| 19,192 | 91.71 | 4.93 | 301,560,416 | 4,256–4,288 | 42,560–42,880 |

The same single-input, single-output no-change funding estimate applies to each scale case. A P2WPKH funding input and one P2MR output weigh up to 122 vB, or 1,220 sats at the stated example rate. The regtest spends used fixed fee reserves. Network-fee forecasts, liquidity during a refund race and a durable independent recovery package remain deployment obligations.

The Linux fixture also generated both native SLH-DSA-SHA2-128s signatures for every CET and refund in all five scale cases. It verified every pair against its exact settlement transaction. The CPU run used 16 signing workers. Other workloads shared the host, so the timings describe these runs. Peak RSS is sampled from the fixture process. The chain-admission measurements above come from the separate funded regtest fixture. [Signed scale receipt](receipts/hash-dlc-signed-scale-linux.json)

| CETs | Verified pairs, including refund | Signing s | Verification s | Peak RSS MiB |
| ---: | ---: | ---: | ---: | ---: |
| 64 | 65 | 2.87 | 0.026 | 4.6 |
| 256 | 257 | 10.35 | 0.102 | 7.9 |
| 1,024 | 1,025 | 49.26 | 0.419 | 20.0 |
| 4,096 | 4,097 | 197.63 | 1.968 | 69.5 |
| 19,192 | 19,193 | 2,553.83 | 13.216 | 311.7 |

## Reproduction

```sh
cargo test --release --locked -p shz-margin -p shz-dlc -p shz-oracle -p shz-utxoref \
  --features shz-utxoref/experimental-p2mr
cargo build --release --locked -p shz-utxoref --features experimental-p2mr --example hash_dlc_lab
lean research/shz_pq_signatures/formal/OracleQuorum.lean
lean research/shz_pq_signatures/formal/HashDlc.lean

bash research/shz_pq_signatures/build_reserve_core.sh /tmp/shz-hash-dlc-core
python research/shz_pq_signatures/hash_dlc_regtest.py /tmp/shz-hash-dlc-core/core-build/bin/bitcoind \
  target/release/examples/hash_dlc_lab /tmp/hash-dlc-regtest.json
python research/shz_pq_signatures/hash_dlc_benchmark.py \
  target/release/examples/hash_dlc_lab /tmp/hash-dlc-signing.json \
  --jobs 16 --checkpoints /tmp/hash-dlc-checkpoints
```

Omit `--jobs` to measure plan construction and wire sizes without generating presignatures. The unified `benchmark.py` accepts `--hash-dlc-fixture` for the unsigned measurement.
