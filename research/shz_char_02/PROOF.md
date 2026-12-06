# Matching, clearing and settlement proof boundary

The bounded Nova example demonstrates price-time selection between two asks, a crossing long taker, a monotonically increasing nonce, a 1% price collar, and nonnegative reservation and free balances. Inputs and outputs are public. It uses standard zero fees, one-times leverage, and a full-fill toy book. At fixed positive maker price `p` and taker notional `q`, the margin `m` is constrained by `0 ≤ p m − 10^8 q < p`. The maker reservation and taker free balance each fund one margin unit in escrow. The example proves the resulting integer price and margin updates with Nova over BN256/Grumpkin and verifies a compressed Spartan/IPA proof. [Example](../lightninger_bitvm3_clearing/examples/char_match_lab.rs)

The example's domain and proposal limbs are entirely synthetic public labels. The relation does not reconstruct a Char proposal, authenticate gateway or trader signatures, derive a clearing waterfall from matched legs, or control a Bitcoin spend. This proof only supports the bounded arithmetic experiment.

| Local CPU proof | Primary constraints | Compressed bytes | Compression | Verification |
| --- | ---: | ---: | ---: | ---: |
| Two-ask matching and margin escrow | 14,575 | 11,168 | 28.51 s | 0.46 s |
| Existing waterfall over one signed liquidation fixture batch | 451,732 | 13,112 | 381.54 s | 10.73 s |

The matching proof was reopened with a freshly derived verification key. A changed domain failed verification. Its R1CS controls also reject incorrect price, margin, balance, nonce and taker limit. The clearing proof matched the actual router waterfall output and rejected a changed initial state and a flipped proof. All five clearing differential tests passed. The liquidation fixture requires a six-slot account table, and setup with four slots failed before proving. [Matching receipt and proof](receipts/nova-match/) · [Waterfall receipt and proof](receipts/nova-clearing/)

Run `cargo run --locked --release --manifest-path research/lightninger_bitvm3_clearing/Cargo.toml --example char_match_lab -- <output>` followed by the same command with `-- --verify <output>`. The existing `prove-clearing drill_fund 1 6 4` command produces the separate waterfall receipt.

## Canonical transition design

The full relation must use one instance for the exact accepted input and resulting settlement. Its public input should identify the network, venue, Char domain, ballot, anchor, parent, ordering configuration, tariff and execution policy. It must include the exact accepted proposal digest and command and availability roots, both logical journal checkpoints, pre-state and post-state commitments, and the exact authorization record digest. Encode hashes as 32 bytes, counts and integers with explicit widths and endianness, arrays with checked lengths, and ordered maps by their existing keys. Scope the relation with a dedicated versioned domain separator.

The witness must open those commitments to the following data.

1. The original bounded batch bytes, complete signed gateway evidence, canonical trader command payloads, outcome order and source cutoff. Recompute the existing command and availability roots in the circuit. Any typed decoding used by the match must be constrained to those same bytes. A future binary proof-oriented command codec requires separate consensus enrollment.
2. Per-lane owner, authorized agent and grant, nonce, due time, expiry, entitlement, mark and tariff. Verify the associated signatures or constrain a separately verified signature accumulator over the exact same keys and messages. Replay receipts, authorization scopes, signed fee caps and unchanged account sequence checks. A proposer-supplied verified flag carries no authority.
3. Every selected and skipped price-time candidate in the committed state, with an authenticated prefix/range proof that prevents hiding a better eligible resting order. The circuit must derive admission and rejection outcomes, reservation changes, margin, fee splits and rounding. Verify quote expiration and the applicable mark-release rule.
4. The exact clearing input rows derived from matched and realized positions. Fold the existing clearing waterfall's collection, own claims, insurance fund, haircut, carry, payment order and digest. Atomically match its output to the proposal's clearing root while conserving each collateral asset.
5. The accepted effect event, operation ID, reservation, collateral outpoints, nullifiers, asset and exact spend script/value outputs. Bind the proof to the current proposal and journal prefix with the same byte commitments inside the circuit. Recompute the settlement statement and all spend commitments before using any proof to authorize a downstream action. Custody authorization remains with the existing signers.

The existing clearing and TapSighash circuits provide reusable arithmetic and commitment constraints. The existing UTXORef BitVM3 codec defines a different statement domain. The Char accepted-effect digest is a host-side commitment, and no verifier yet proves the required refinement between these statements. Independent proof success and Core acceptance of the existing Taproot challenge paths therefore provide baseline evidence only. [Existing clearing circuit](../../research/lightninger_bitvm3_clearing/src/clearing_step.rs) · [Existing BitVM3 statement](../../crates/shz-nova-bitvm/src/bitvm3.rs)

The integrated verifier must reject a changed domain, old or divergent pre/post state, a missing eligible order, wrong price, wrong asset, nonconservation, stale reservation, duplicate effect and altered spend. Crash recovery must query the downstream operation ID before retrying and persist its authenticated result. A Bitcoin reorg may invalidate a confirmation while a real Lightning payment remains completed. Reconcile each effect from authoritative evidence and retain its operation ID.
