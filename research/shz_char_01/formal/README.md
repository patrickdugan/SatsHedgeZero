# Lean safety obligations for SHZ-CHAR-01

`CharIntegration.lean` builds with Lean 4.19.0 and its bundled `Std` library.
The checker compiles every theorem, inspects each theorem's kernel dependencies,
and writes a receipt containing source hashes. It accepts Lean's standard
`propext`, `Classical.choice`, and `Quot.sound` foundations. Added axioms and
unfinished proof terms cause the checker to fail.

```sh
cd research/shz_char_01/formal
lake build
python3 check.py --lean "$(command -v lean)"
```

The module proves 30 declarations across these boundaries:

| Boundary | Proved statement | Input the implementation must establish |
|---|---|---|
| Weighted quorum | Strict application quorums overlap above one-third; inclusive snapshot quorums overlap at least one-third | One fixed authenticated electorate with nonnegative weights and unique eligible identities |
| Canonical decision | Honest non-equivocation plus the appropriate fault budget gives equal payloads in the same context | Signature verification, membership, domain, snapshot, Bitcoin anchor and exact context binding |
| Threshold edge | An inclusive two-thirds certificate permits an entirely faulty intersection when faulty stake equals one-third | The native fault budget must be strictly below one-third |
| Ordered consumption | Accepted records advance exactly one ballot; gaps, repeated ballots, wrong parents and frozen cursors are rejected | Verified records supplied to the modeled consumer |
| Replay | Equal starting states and command lists replay equally through a deterministic transition function | Canonical command decoding and deterministic router transitions |
| Trading authorization | A successful claim requires ordering, available data, replay, reservation and all trading-lane approvals | Correct evaluation of each authorization flag under the existing lane policy |
| Settlement fence | An operation can be claimed once; reorg and explicit resume retain its claimed identifier | A durable claim must precede signing or payment; operation identifiers must remain stable across anchors |
| Clearing | A balanced delta preserves the clearing identity; updating one asset leaves other assets untouched | Each actual delta satisfies the stated equation and amounts remain within machine bounds |

The Lean natural numbers and integers are unbounded. Checked machine arithmetic
must preserve their meaning. The proof of a conserved delta is conditional on the
delta equation; it does not verify the matching engine or derive its payouts.

`resume` represents a separately authorized recovery step. The model proves that
even this step cannot clear a prior settlement fence. It does not prove when a
checkpoint is safe to resume from. Filesystem crashes, hostile RPC replies,
cryptographic assumptions and Bitcoin reorg depth need executable tests and
review of the implementation.

The public Char snapshot at `36a0fa8a88cf4373d00f4a7973d19b223bed6952`
uses an inclusive quorum and its older `ImpossibleRoll`. The formal module gives
that skip mechanism no safety theorem. It also makes no liveness claim.
