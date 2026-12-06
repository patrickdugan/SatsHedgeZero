# Char router operator interface

`shz-char-router` runs the durable Lightninger router behind the Char gate. Its
stdin/stdout interface accepts one JSON request per line. Each operator can run
one replica with a separate router WAL and an optional application signer WAL.
The caller transports complete commands, proposals and certificates between
replicas. The service validates native evidence through a local Char node.

The implementation targets Char revision
`36a0fa8a88cf4373d00f4a7973d19b223bed6952` and private Bitcoin regtest. A native
decision commits the proposal digest. Independent application signers replay
the commands and sign that exact proposal before the router accepts it.

## Build and run

```sh
cargo build -p shz-char-router
target/debug/shz-char-router \
  --config /srv/lightninger/operator.json \
  --journal /srv/lightninger/router.wal
```

Native mode is the default. Reopening an existing router WAL requires a trusted
checkpoint supplied by the operator:

```sh
target/debug/shz-char-router \
  --config /srv/lightninger/operator.json \
  --journal /srv/lightninger/router.wal \
  --minimum-tip /mnt/independent-checkpoints/router-tip.json
```

The minimum-tip JSON has `records` and `digest` fields. The service reads this
checkpoint and never overwrites it. Copy a returned `journal_tip` to the
independent checkpoint store through the deployment's authenticated persistence
process after each accepted mutation. A checkpoint copied from a possibly
rolled-back WAL cannot establish freshness.

The source WAL holds an exclusive lock. Errors that indicate failed persistence
require reopening and reconciliation. Gate activation persists its immutable
configuration, and ordinary router mutation methods become unavailable once
the gate is active.

## Configuration

The version-1 configuration has these top-level fields. Hashes and x-only
public keys use arrays of exactly 32 JSON byte values. Native RPC domain
preimages and key files use hexadecimal text.

| Field | Contents |
|---|---|
| `version` | `1` |
| `registry` | Registry authority public key and signed allocation records |
| `router` | Scope, router identifier, entitlement key, tariff, execution policy and revenue policy |
| `lanes` | Channel outpoint, peer key, monitor key and starting head for each lane |
| `fee_recipients` | Oracle and router recipient public keys |
| `gate` | Pinned electorate, evidence mode, initial ballot, independent oracle key, minimum confirmations, logical clock step limit and optional ingress policy |
| `native` | Loopback RPC socket, cookie path, domain preimage hex and RPC timeout in milliseconds |
| `signer` | Optional application signer identity, private key file, separate WAL path and minimum-tip path |

`gate.electorate` contains `network`, `venue`, `domain`, a Bitcoin `anchor`
(`height`, `block_hash`), and `members`. Each member has a stable native bond
`anchor`, a separate application `operator` public key, and a positive `weight`
in satoshis. Native replay checks all enrolled anchor weights against the active
stake snapshot. Application key enrollment remains an operator-pinned mapping.
Every configured native voter must be covered by that mapping.

The `gate.mode` value is `native`. `first_ballot` must equal the next native
ballot for a new deployment; fresh domains start at zero in this source pin.
`max_clock_step_us` is positive and at most 60,000,000. `min_confirmations` is
positive. Application signing keys must remain separate from trader, lane,
registry and oracle keys.

The native settings have this shape:

```json
{
  "address": "127.0.0.1:18443",
  "cookie_file": "char-regtest/.cookie",
  "domain_preimage_hex": "6c696768746e696e6765722d636861722d707269766174652d7631",
  "timeout_ms": 10000
}
```

Relative configuration paths resolve from the configuration file's directory.
The transport accepts loopback addresses and timeouts from 1 through 60,000 ms.
It authenticates with the node's cookie and permits a fixed set of native
operations through typed requests.

A signer identity binds the network, venue, domain, signer namespace, operator
anchor and application public key. Its private key file contains 64 hex digits
for a 32-byte secret followed by optional whitespace. On Unix the file must have
no group or other permissions. The service checks its derived public key during
startup. The private key never belongs in JSON requests or CLI arguments.

An existing signer WAL requires its configured `minimum_tip_file`, with
`records` and `digest` fields from the returned `signer_tip`. A missing signer
WAL with any configured minimum-tip path is rejected, including an unavailable
checkpoint file. Set `minimum_tip_file` to `null` only for initial signer
creation, then preserve its returned tip independently and configure that
checkpoint path before restarting. Operators must
preserve both the signer namespace and its independently pinned history across
recovery. Starting a replacement signer with fresh storage would lose its
non-equivocation record.

The signer namespace protects the local journal identity. It creates no protocol
epoch. Changing that namespace cannot authorize another vote under the same
application key, domain and ballot. Before proposing or voting in native mode,
the service rechecks all previously accepted Bitcoin anchors and persists a
freeze if their canonical history changed.

The Rust configuration DTOs live in
[`bins/shz-char-router/src/main.rs`](../../bins/shz-char-router/src/main.rs).
The public fixture generator below writes complete parseable JSON with every
required field and public test keys.

## Request and response format

```json
{"id":1,"action":"status"}
```

Successful responses contain `id`, `ok: true`, and `result`. A rejected request
returns `ok: false` and an error object. Invalid JSON or an unknown request
field returns the generic `invalid_request` code. Request lines and configuration
files are bounded at 16 MiB before JSON parsing. An oversized input line stops
the process. Protocol limits additionally bound command counts, payloads and
proof collections.

| Action | Request fields | Returned data or effect |
|---|---|---|
| `status` | None | Gate mode, cursor, logical tip, freeze reason, effect counts, ingress status, physical WAL tip, signer tip and source revision |
| `encode_command` | `command`, `logical_time_us` | Canonical `Command` bytes for an authenticated router event |
| `ingress_payload` | `command` | Canonical signed submission payload and its receipt-bound intent digest |
| `ingress_cut` | `candidates`, `cutoff_us` | Eligibility cut under the pinned policy and its canonical `AdmitIngressCut` command |
| `pending_ingress` | None | Ordered certified payload queue, including intent IDs and eligibility times |
| `ingress_command` | `payload`, `logical_time_us` | Canonical submission command for a queued payload |
| `propose` | `commands`, `window: [start_us,end_us]` | Full deterministic proposal and its digest |
| `vote` | `proposal`, `commands` | Application vote after local replay and a durable non-equivocation fence |
| `publish` | `proposal`, `commands` | Provisional native publication after local replay and native pending-ballot/leader checks; requests one asynchronous native attestation after successful staging |
| `poll` | `start`, `end` | Parsed native resolutions; each request covers at most 100 ballots |
| `apply` | `proposal`, `commands`, `certificate` | Native evidence verification, application certificate check, deterministic replay and one durable envelope |
| `native_status` | None | Local regtest identity check and native domain status |
| `request_attestation` | None | Explicit asynchronous wake for the connected native node |
| `schedule_domain` | `info` | Explicit native domain scheduling request |
| `freeze` | `reason` | Persistent stop on further proposal, consumption and new effect claims |
| `effects` | None | Existing effect claims and completion receipts |
| `authorized_effects` | None | Effect authorizations committed through certified batches |
| `account` | `channel` | Current balance and channel head |
| `batch` | `sequence` | Batch metadata and phase, owner approval messages, acknowledgement and clearing report |
| `ack_message` | `sequence`, `disposition`, `ack` | Existing channel-acknowledgement message to sign |
| `effect_template` | `sequence`, `channel` | Exact effect binding for an approved clearing lane |
| `claim_effect` | `effect` | Persist claim before an external effect; returns whether this call created it |
| `complete_effect` | `effect_id`, `receipt` | Persist the external result hash for an existing claim |

`status.result.gate.production_ready` remains false. The upstream native
signature verifier and chain view come from the connected node. The Rust
adapter independently checks serialized proofs, hashes, context, native stake
and the application certificate. The current source's legacy `ImpossibleRoll`
halts the adapter. A native publication acknowledgement alone permits no router
mutation.

## Drive a certified batch

Supply events through `AuthenticatedCommand`. For example, this event advances
the existing scheduler clock:

```json
{"id":2,"action":"encode_command","logical_time_us":1000000,"command":{"event":{"Process":{"now":1000000}},"admin_signature":null,"mark_packet":null}}
```

Collect the returned `command` values in `{"commands":[...]}`. Their order is
binding. The `propose` action reads the current canonical Bitcoin anchor,
validates the enrolled native stake at that anchor, and replays the full command
batch without appending it. Each signing replica receives the complete batch
and proposal in a `vote` request. A successful vote returns the updated signer
tip, which the operator must preserve independently.

Combine votes as a certificate with the exact proposal digest:

```text
certificate = {"proposal": proposal_digest, "votes": application_votes}
```

Application weight must satisfy `3 * signed_weight > 2 * total_weight`.
Duplicate voters are rejected. With five equal operators, four signatures meet
that requirement. The pinned native source uses its own inclusive threshold;
the adapter also requires strict endorsed weight for the observations it accepts.

The native leader submits `publish` with the proposal and full command batch.
After successful staging the service requests one native attestation and returns
`attestation_requested: true`. Wait for `poll` to return the matching `Decision`, then send `apply` to each
replica. The apply path refreshes native evidence and rechecks the historical
Bitcoin anchors. An unresolved ballot returns an error while preserving the
cursor. Mismatched commands, context or certificates fail validation.

The apply receipt contains each router command's outcome. Business-level
rejections are deterministic outcomes inside the ordered batch, so callers must
inspect `outcomes` even when the outer apply request succeeds. A repeated apply
of the same accepted proposal returns `replayed: true` and preserves the WAL.

Trader intents, allocations, marks, administrative changes, batch preparation,
acknowledgements and settlement events retain their existing signatures and
lane policies. Use the existing Rust types and signing helpers to construct
those events. `AuthenticatedCommand::signed_admin` binds an administrative
authorization to `status.result.ordering_config_hash` and logical time. That
hash commits the full router and gate configuration, including the ingress
policy. `config_hash` remains the underlying router hash for diagnostics. A valid Char
certificate supplies order; the event's own authorization is checked during
replay.

An accepted administrative command consumes its signed digest. Reusing that
authorization in a later ballot is rejected. A subsequent administrative action
needs its own authorization for the intended payload and logical time.

## Control native ballot cadence

The pinned source can fill an unstaged domain ballot with null data when its
background attester runs. The private qualification starts Char with
`-charattestintervalms=86400000` and wakes it explicitly after each staged
proposal. This provides time to prepare the following application ballot.
The current qualification exercises ballot zero followed by ballot one under
that controlled cadence.

Every participating native operator needs compatible cadence control and an
explicit wake for the staged ballot. `publish` wakes the connected leader node;
`request_attestation` provides the corresponding local action for the other
operators. A wake may service multiple tracked domains, so deployment orchestration
must account for every domain that the node signs. An extra delayed wake can
fill a later ballot before its application payload is ready.

If publication stages successfully and the wake request fails, inspect `poll`
and `native_status` before deciding whether another wake is required. The
response remains provisional until the exact decision is observed. An
unsupported null or skip outcome cannot advance this router's application
cursor. Scheduling a domain is an explicit operator action and should occur
under the deployment's cadence controls.

## Admit gateway-attested submissions

Set `gate.ingress_policy` to a pinned network/venue policy containing gateway
keys, gateway sessions, the required receipt count and the accepted clock skew.
Its default is `null`. The policy becomes part of `ordering_config_hash`.

`ingress_payload` extracts the signed intent, entitlement and any delegated
grant from a submission event. The scheduler's `now` field is excluded from
this payload. Gateways issue signed `IngressReceipt` records for the returned
intent digest using their pinned session and monotone counters. Their signed
clock claims determine eligibility under the configured threshold.

Pass complete candidates, including payload bytes and their receipts, to
`ingress_cut`. The helper builds a deterministic eligibility cut and encodes an
`AdmitIngressCut` event at its cutoff time. Certify and apply that command through
the ordinary batch flow. `pending_ingress` then returns the replicated queue in
the admitted order.

Take the first pending payload, use `ingress_command` to assign its actual
logical submission time, and certify the resulting command. The router consumes
only the admitted queue head. A later payload cannot overtake it at admission.
Existing tier scheduling and cancel precedence still control execution after
admission; business-level rejection is recorded as the command's outcome.

Gateway receipts prove what configured gateways signed. They establish no
global arrival time for messages that those gateways never acknowledged.
Omission checks apply to the agreed candidate cut. The CLI helpers create
reviewable commands; authority comes from the application/native batch path and
the original trader signatures.

## External effects and recovery

Call `effect_template` only after the relevant batch reaches an approved
clearing phase. The returned record binds the venue, router configuration,
batch, channel, clearing authorization and exact amount. Encode the event
`AuthorizeSettlement { effect }` with that record, obtain its proposal and
application votes, and apply the native-certified batch to every replica.
This replicated authorization fences subsequent clearing changes and aborts
before any replica dispatches an external action. It uses the prepared batch's
existing owner approvals.

After that authorization is committed, pass its exact effect record to
`claim_effect` on the dispatching replica. The local durable claim must precede
signing or sending anything externally. A replica's dispatch progress leaves
the common proposal inputs unchanged.

Assign each channel to one dedicated settlement executor and use an idempotent
downstream adapter. The local claim fence protects one WAL. Independently
operated replicas must coordinate their executor assignment so that they cannot
each dispatch the same replicated authorization.

`newly_claimed: true` reports that the claim was durably created. Complete the
external action under the existing settlement protocol and record its receipt
with `complete_effect`. If the process stops between the claim and completion,
inspect the external system using the stable effect identifier and reconcile
its outcome.

`newly_claimed: false` always directs the caller to `reconcile_existing_effect`.
It never authorizes another send. A lost response from the first claim has the
same recovery requirement. Reusing an operation identifier with different
amounts or authorization is rejected.

A historical Bitcoin anchor mismatch persists a freeze. The gate retains its
cursor and every effect claim. Restoring the canonical chain leaves that freeze
in place. This CLI exposes no reset or unfenced resume action. Preserve the WAL,
independent checkpoints and externally observed effects for the deployment's
recovery decision.

## Reproducible local exercises

Build the explicitly enabled mock path and run the public fixture generator:

```sh
cargo build -p shz-char-router --features mock-regtest
target/debug/shz-char-router --make-regtest-demo /tmp/shz-char-demo
target/debug/shz-char-router \
  --config /tmp/shz-char-demo/config.json \
  --journal /tmp/shz-char-demo/router.wal \
  --mock-regtest
```

The target directory must be new. Its five deterministic application private
keys are public fixtures. They have no bonded BTC backing. Mock operation
requires the Cargo feature, invocation flag and matching configuration mode.

The process harness runs one coordinator and five separately journaled signing
replicas, applies 25 batches across 100/250/500/1000/2000 ms logical windows,
checks rejection paths, and reopens a replica at pinned router and signer tips:

```sh
python3 research/shz_char_01/cli_demo.py \
  --binary target/debug/shz-char-router
cargo build -p shz-char-router --features mock-regtest --example ingress_cli_fixture
python3 research/shz_char_01/cli_ingress.py \
  --binary target/debug/shz-char-router \
  --fixture-generator target/debug/examples/ingress_cli_fixture
python3 research/shz_char_01/canonical_check.py
python3 research/shz_char_01/model/run.py
python3 research/shz_char_01/formal/check.py --lean "$(command -v lean)"
```

Receipts distinguish the CLI's local timings, independent canonical/crypto
checks, finite models and Lean proofs. The CLI timing samples include local
serial votes and fsync, with native quorum, network delay, matching and settlement
outside that measurement.

For the complete native exercise, build the pinned upstream source following
[`upstream/README.md`](upstream/README.md), then invoke the private
regtest runner with `--router-binary`. Its router helper uses the generator to
write public test keys, replaces the config with real native stake enrollment,
and starts all six services in native mode. The helper uses a fresh domain,
publishes and consumes two consecutive router proposals through Char, reopens a replica,
invalidates the anchored Bitcoin block and checks the persisted freeze.

```sh
cargo build -p shz-char --example native_probe
python3 research/shz_char_01/upstream/qualify_native.py \
  --char-source /path/to/pinned-char \
  --bitcoind /path/to/pinned-char/build/bin/bitcoind \
  --probe target/debug/examples/native_probe \
  --router-binary target/debug/shz-char-router \
  --receipts research/shz_char_01/receipts/native
```

The native exercise creates one local node controlling five funded native
anchors. Its six router processes replay two `Process` clock events with distinct
application signing keys. These observations cover the native-to-router path
and recovery drills. Multi-operator deployment, live matching, custody settlement
and WAN behavior require their own evidence.
