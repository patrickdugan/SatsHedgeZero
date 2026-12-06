# SHZ-CHAR-01: Char ordering for Lightninger

Date: 2026-12-06.

This integration adds an opt-in Char gate to `DurableTieredRouter`, a local operator service, and a read-only journal mirror for the existing venue. The native adapter consumes decisions from published Char revision `36a0fa8a88cf4373d00f4a7973d19b223bed6952`. Its network gate accepts private Bitcoin regtest.

The qualification uses five funded native anchors and six router processes. All native bonds belong to one local operator; five separate test keys sign application votes. The recorded runs establish local behavior. Independently controlled operators, WAN operation and real channel settlement require their own qualification.

## Components

| Component | Entry point | Behavior |
| --- | --- | --- |
| Canonical protocol and application quorum | [`crates/shz-char`](../../crates/shz-char) | Versioned encoding, pinned stake electorate, BIP340 votes and strict weighted quorum |
| Native adapter | [`native.rs`](../../crates/shz-char/src/native.rs) | Cookie-authenticated loopback RPC, bounded wire parser, stake checks, canonical ancestry and exact decision binding |
| Durable application signer | [`signer.rs`](../../crates/shz-char/src/signer.rs) | Fsync before signing, permanent ballot fence, independent rollback checkpoint and exclusive writer lock |
| Router command gate | [`char_durable.rs`](../../crates/shz-dex/src/routing/char_durable.rs) | Replay before endorsement/application, atomic certified journal frames, original custody checks and replicated settlement authorization |
| Gateway admission | [`ingress.rs`](../../crates/shz-char/src/ingress.rs) | Signed receipts, pinned sessions, monotone counters, deterministic eligibility cuts and inclusion checks |
| Venue shadow | [`char_shadow.rs`](../../crates/shz-dex/src/routing/char_shadow.rs) | Complete WAL archive with prefix comparison, atomic checkpoint publication and recovery checks |
| Operator service | [`shz-char-router`](../../bins/shz-char-router) | JSON-line API for proposals, durable votes, native publication, application, status and settlement reconciliation |
| Formal specification | [`formal`](formal) | Lean 4.19 kernel checks with per-theorem axiom audit |
| Executable reference model | [`model`](model) | Exhaustive finite quorum enumeration and adversarial transition scenarios |

`shz-dex/char-ordering` enables the authoritative router API. `shz-dex/char-regtest` additionally exposes simulated native evidence. The operator binary uses native mode by default; mock mode requires the `mock-regtest` feature and the invocation flag `--mock-regtest`. `shz-venue/char-ordering` adds `--char-shadow DIRECTORY` and observer status under `/api/status`.

## Proposal and acceptance

A proposal binds network and venue, domain, ballot, electorate snapshot, Bitcoin anchor, preceding accepted proposal, complete router/gate configuration, execution policy, tariff, logical window, command count, command and availability roots, execution prefixes before and after replay, mark inputs, perpetual risk, batch phases and clearing view. Every application signature commits to that complete proposal.

The outer protocol uses explicit lengths and little-endian integers. A router command carries the canonical JSON of an `AuthenticatedCommand`; byte-for-byte re-encoding rejects unknown fields, alternative encodings and nested journal control records. [`canonical_check.py`](canonical_check.py) independently checks the Rust fixture's encoding, tagged hashes and BIP340 signatures in Python.

The pre/post execution roots commit to the full command prefix and its configuration. The specialized risk root describes perpetual positions and balances. Option, spot, delegated and collateral events receive full router replay and remain committed through the prefix. A succinct proof of Rust execution requires a further refinement layer.

1. The proposer retains the complete signed command bytes and chooses an explicit logical window.
2. Every application signer checks configuration, native stake and historical Bitcoin anchors, then replays the candidate through its own router.
3. A signer persists its ballot decision before returning a vote. A conflicting digest for that ballot remains forbidden across anchor changes and restarts.
4. The publisher stages the proposal digest at the expected native ballot when its Char node reports local leadership. The controlled regtest scheduler is explicitly awakened after staging.
5. The consumer obtains the native decision and checks its bytes, active stake, distinct anchors, strict consumer threshold and exact proposal binding.
6. Independent application votes must separately exceed two thirds of enrolled application stake.
7. The router replays into a clone, compares proposal commitments and accounting invariants, then writes one complete `CharApply` frame through its hash-chained, fsynced WAL.
8. After persistence succeeds, the replayed state becomes visible. Repeating the accepted envelope checks its payload and certificate before returning an idempotent receipt.

```mermaid
flowchart TD
    Commands["Signed commands"] --> Replay["Replica replay"]
    Replay --> Votes["Durable application votes"]
    Replay --> Publish["Publish proposal digest"]
    Publish --> Native["Native decision and stake checks"]
    Votes --> Gate["Verify proposal and both certificates"]
    Native --> Gate
    Gate --> WAL["Fsync one certified frame"]
    WAL --> State["Install router state"]
```

The cursor advances one ballot at a time. Missing data, an unresolved ballot or a mismatched parent stops advancement. Operators retain and distribute full commands and certificates. The availability root commits to the bytes; transport and independent archive retention remain deployment responsibilities.

## Authority and logical time

Activation persists the gate configuration. The ordinary public mutators, including the legacy crash-testing append hook, reject further business changes after activation. Subsequent mutations require certified envelopes. Exhaustive Rust matches classify event authorization and clocks, forcing an explicit decision when a future event is added.

Original trader signatures, owner batch approvals and channel acknowledgements remain mandatory. Operator transfers and feature changes require an extra allocation-authority signature. Each authenticated administrative command is consumed once, including a rejected business operation. Fresh funding therefore needs fresh signed authorization; exact envelope retries credit once.

Marks carry the full independently signed oracle packet. Its sequence, price, HOLD status, release time and digest must match. An existing options desk uses the gate's pinned oracle. Committee application keys cannot serve as an allocation authority, oracle, account owner, lane peer, monitor or delegated trading/approval key. Activation and later registration/grant commands enforce that separation.

Logical time is certified with every command. Backdating, mismatched inner timestamps and excessive steps fail. Time remains monotone across events that leave the original router clock untouched. Queue processing still requires explicit `Process` commands, preserving scheduler order, cancellation races and feed-tier delays. Operators that need elapsed wall-clock deadlines must supply a shared clock policy for their unattended signers.

Business rejections remain deterministic outcomes, including the original router's time advancement. Authentication failures and invariant violations reject the whole segment before a write.

## Optional receipt admission

An operator can pin `gate.ingress_policy` to require gateway receipts for trader
commands. A certified `AdmitIngressCut` event records the complete candidate
payloads and receipt evidence. Receipt payloads bind the signed intent together
with its entitlement or delegated grant, while scheduler time is assigned when
the router executes it. Cut time must equal the certified command time.

Each replica rebuilds gateway counters, finalized cutoff and a bounded queue
from the log. A cut orders admitted intents by the time their configured receipt
threshold was reached, then by intent digest. A trader submission must consume
the next eligible entry, including a submission whose business validation later
fails. This covers the ordinary and delegated perpetual, option and spot paths,
including their cancellation actions. Registration, key grants/revocations,
scheduler processing, oracle/admin updates, acknowledgements and settlement
retain their separate authority rules. Revoking a delegated key can pull its
resting and queued orders through the existing owner-authorized path. The cut
orders admission attempts; feed tiers and router processing determine execution.

The quorum agrees which fully supplied cut to adopt. A signed receipt establishes
what its pinned gateway accepted; it does not establish delivery to every
sequencer. Receipt clocks remain a deployment assumption, and evidence omitted
before the agreed cut requires external delivery evidence. The policy defaults
to disabled for deployments that use the existing ingress rules.

## Replicated settlement authorization

An owner-approved Prepared batch can produce a clearing vector. `effect_template` derives an operation ID from venue, original router configuration, batch digest and lane. Its identity survives changes in Char ballot or Bitcoin anchor.

First, include `AuthorizeSettlement { effect }` in a certified batch. Every replica then records the same authorization before an executor can claim it. Later replay checks every authorized vector against the resulting state. A fenced abort or an option-side cash change that invalidates a pending vector is rejected. Commitment preserves the batch's exact historical clearing report.

The dedicated executor calls `claim_effect` before dispatch. Its local claim is fsynced before permission to send returns. A duplicate returns `newly_claimed: false`, requiring downstream reconciliation. `complete_effect` records the external receipt and remains available during a freeze. Authorization and send fences survive journal recovery.

Each lane needs an exclusive executor or a downstream adapter that deduplicates on the stable operation ID. A local WAL fence covers its own executor. Separate replicas can each hold a local claim for the replicated authorization, so deployment must provide executor ownership or downstream deduplication. Real Lightning sends belong to the channel adapter holding the original custody authority.

## Recovery and shadow operation

Restarting an activated router requires an independently retained minimum WAL tip. The application signer has its own recovery pin. Missing or truncated journals fail that check. Changing a signer's local namespace with the same key, domain and ballot does not create a new protocol epoch; old voting fences must survive migration.

Native operations check all accepted Bitcoin anchors before another signature, authoritative apply or external effect. Changed or unavailable ancestry persists a freeze. The cursor remains fixed and settlement authorizations survive. Reconsidering an invalidated block does not clear the freeze. Recovery requires explicit operator reconciliation; automatic rollback and resume are outside this version.

A single WAL frame contains the proposal, commands, application votes, native observation and cursor transition. Torn frames fail recovery. An invalid protected record is corrupt. A bounded serializer checks router command size before endorsement and the full evidence envelope before append. An encoding-limit failure leaves the writer usable; uncertain I/O poisons it until recovery.

The venue observer archives complete source frames, checks prefixes on restart, and publishes `checkpoint.json` through temporary write, rename and directory sync. It repairs a missing checkpoint from the valid archive. Source replacement, rollback and corruption stop the observer and appear in status.

## Published Char behavior

The source's native threshold is inclusive: `3 * weight >= 2 * total`. This consumer requires `3 * endorsed > 2 * total` with `u128` arithmetic for native evidence and its separate application certificate. An upstream decision at exact two thirds therefore stalls the application. The strict rule supplies the overlap needed when Byzantine stake is at most one third of a fixed authenticated electorate.

The source exposes `ImpossibleRoll`; current website documentation discusses a newer `BallotSkipCertificate`. This adapter halts at the legacy impossible outcome. A safe skip needs a separately pinned protocol revision and complete proof semantics. A timeout grants no cursor or settlement authority.

Native background signing can null-fill pending ballots. The private-regtest recipe sets a long periodic attestation interval and explicitly wakes signing after each staged proposal. Each signer node needs that scheduling policy. Unexpected null decisions still stop this consumer. The qualification covers consecutive application batches under this controlled schedule, and carries no claim of arbitrary-network liveness.

RPC names, stake decimals and proof encodings follow the pinned source. Scheduling uses `domain_registry`. A source-specific `TaggedHash(const char*)` overload serializes a boolean byte; a compiled upstream-header probe verifies the resulting domain-chain bytes. [`upstream/README.md`](upstream/README.md) records the source findings and exact wire contract with primary-source links.

PureSign signature and attestation-chain validation belong to the pinned local full node. Rust independently checks retrieved structures, hashes, stake and context. Authenticated enrollment supplies the mapping from native bonds to application public keys. The full enrolled weight must equal the active native denominator; stake changes can require migration.

Native signing treats application bytes as opaque. The separate replay certificate supplies Lightninger execution authorization. Char's native bond penalties apply to their own cryptographic evidence. An orderbook error or gateway omission does not automatically create that evidence.

## Evidence

The local combined gate passed 248 Rust tests with zero failures or ignored tests.
Both default build checks and Clippy with warnings treated as errors passed.
The native fixture applied ballots 0 and 1 across six processes and recovered
cursor 2 after restart before exercising a real Bitcoin reorg. Each decision
carried four native proofs representing 40,000,000 of 50,000,000 satoshis of stake.

| Check | Scope | Artifact |
| --- | --- | --- |
| Rust gate | Protocol, signer, router integration, legacy router/venue suites, default builds and Clippy | [`receipts/local-checks.json`](receipts/local-checks.json) |
| Independent canonical fixture | Encoding, SHA256 commitments and BIP340 | [`receipts/canonical-python.json`](receipts/canonical-python.json) |
| Six-process CLI run | Application votes, matching replay, certificate failures and pinned recovery | [`receipts/cli-demo.json`](receipts/cli-demo.json) |
| CLI ingress run | Two gateway receipts per candidate, agreed cut, queue recovery and enforced admission order across six processes | [`receipts/cli-ingress.json`](receipts/cli-ingress.json) |
| Native qualification | Source build, real regtest bonds, native decisions, router application and Bitcoin reorg | [`receipts/native/qualification.json`](receipts/native/qualification.json), [`native-router.json`](receipts/native/native-router.json) |
| Lean | 30 abstract theorems with per-theorem axiom audit | [`formal/receipt.json`](formal/receipt.json) |
| Finite models | 1,024 stake distributions, 36,024 strict pairs, 46,184 inclusive pairs and 684,138 fault-budget checks | [`model/receipt.json`](model/receipt.json) |
| Local timing | Same Process trace through direct router, static quorum, durable shadow and mock-native gate | [`BENCHMARK.md`](BENCHMARK.md), [`receipts/local-latency.json`](receipts/local-latency.json) |

Lean proves properties of abstract transitions under explicit authentication and storage assumptions. Rust execution, filesystem behavior, PureSign and native Bitcoin consensus remain outside that refinement boundary. Native tests use one operator controlling all bonds. Timing samples use an empty Process workload; delay/tail cells are explicit models. Their scope is recorded alongside each receipt.

## Reproduce

With Rust and Lean 4.19 installed, run from the repository root:

```sh
python3 research/shz_char_01/run_checks.py --lean "$(command -v lean)"
cargo build --locked -p shz-char-router --features mock-regtest
python3 research/shz_char_01/cli_demo.py --binary target/debug/shz-char-router
```

The GitHub workflow's optional `native_regtest` input builds the pinned C++ source and executes the private-regtest qualification. [`upstream/README.md`](upstream/README.md) gives equivalent local commands. [`CLI.md`](CLI.md) documents the complete API, configuration and recovery pins.

For the venue observer, build `cargo build --locked -p shz-venue --features char-ordering`, then add `--char-shadow /absolute/path/to/shadow-directory` to the existing launch command. `/api/status` reports `mode: "shadow"` and `certified_ordering: false`. The authoritative path lives in `shz-char-router` and the Rust API. Connecting public venue HTTP routes to a distributed operator transport remains a deployment step.
