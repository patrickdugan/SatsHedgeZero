# LGTR-01: Lightinger route-binding and funded connector qualification

**Status:** research candidate stacked on MNR-05 (#21), pinned base
`904ee1af512c319e6e6f1236133b80c7a6aad11c`.
No production changes, no public-network broadcast, no GPU spend.
The new Rust/Nova/Core jobs must pass before any execution claim.

## What the fixed profile checks

Two grant slots, two distinct physical vaults, two exact recipient claims,
eight grant/vault/recipient permissions, exact unsigned Bitcoin settlement
bytes, and a separately funded 10,000-sat assertion connector. The bounded
integer allocation uses u32 amounts and u64 sums. Nova checks route-specific
caps, grant limits, exact recipient amounts, vault conservation and protected
residuals. The public state binds a policy SHA256 digest, a plan SHA256 digest,
raw SHA256d transaction digest (each split into two big-endian 128-bit
limbs), and a 0-to-1 step counter.

### Wire ABI

Policy = 494 bytes:

| Offset | Length | Meaning |
|---:|---:|---|
|0|8|LGRPOL01|
|8|32|regtest genesis (display byte order)|
|40|32|deployment identity|
|72|32|parent-state pin|
|104|8|epoch LE|
|112|72|two Bitcoin wire-order outpoints|
|184|68|two prevout P2TR scripts|
|252|8|two funding amounts u32 LE|
|260|8|two protected residuals u32 LE|
|268|8|two allocated miner fees u32 LE|
|276|8|two grant budgets u32 LE|
|284|32|eight route caps u32 LE, index 4g+2v+j|
|316|8|two exact demands u32 LE|
|324|170|five ordered output scripts (two creditors, two residuals, bond refund)|

Plan digest = SHA256(LGRPLAN1 || SHA256(policy) || eight allocation
amounts u32 LE). Assertion boundary = LGRBND01 || policy digest ||
plan digest (72 bytes). This boundary is established before funding the
connector; there is no circular dependency between its outpoint and the plan.
The actual 348-byte stripped settlement transaction adds the funded assertion
outpoint as input 2 (CSV 6), two funding inputs and five fixed P2TR outputs.
The circuit hashes the exact transaction, constrains its serialization and
compares its output scripts and amounts to the policy and allocation.
The native host checks the snapshot signature, independent pins and live
Core prevout values/scripts; these external predicates are not proved in R1CS.

## Qualification plan

1. Reproduce the committed static Node vector; require identical policy,
   plan and transaction hashes from Rust.
2. Native plus TestConstraintSystem controls: grant substitution preserving
   vault and recipient totals, cap/budget/protected-claim violation,
   wrong demand/fee/recipient/amount/outpoint/sequence, public digest and
   step-counter substitution.
3. Fund two disposable vaults and a Taproot assertion connector on isolated
   Core 31.1 regtest. Reconstruct the proof pins from the signed snapshot,
   funded assertion and Core decoded txid. Produce and verify the compressed
   one-step Nova proof; save proof, VK, policy, stripped transaction and
   receipt. Verify public-pin mutations are rejected.
4. Require CSV premature rejection, honest boundary-slash rejection,
   confirmed payout and residual amounts. In a disjoint faulty-assertion
   fixture, use the same connector outpoint in the proposed settlement and
   the boundary dispute. Confirm the dispute, then require the proposed
   settlement to fail and the vaults to remain unspent.
5. Required **counterexample**: sign an allocation-inconsistent payout with
   all fixture keys, confirm that the circuit and native guard reject it,
   but that Core mempool policy can accept the fully signed transaction.
   Never broadcast this negative control. It demonstrates the exact remaining
   security gap between an off-chain proof and on-chain proof enforcement.

## Limits and next gate

All keys and wire connectors are disposable self-play fixtures; this is not
an independent challenger or a complete garbled-verifier graph. The CSV leaf
does not enforce a proof, and ordinary vault keys can authorize another
transaction. Conflict over the connector blocks the one pinned transaction,
not every unauthorized alternative. The fixture pins a parent but does not
implement durable global successor exclusion, authenticated private channel
balances, real Lightning/Ark routing or the full UTXORef snapshot schema.
The proof keys are generated and decoded within one test process. A valid
circuit and a slashed boundary are not evidence of full BitVM3 proof
verification.

Next: establish an independently pinned verifier key and complete assertion
graph; bind the same statement to a funded spend authority with precommitted
transaction alternatives, independent challenge data and a tested recovery
graph. Add a real UTXORef snapshot exporter and durable successor fencing,
then compare fixed-service capital and recovery against native routes.
