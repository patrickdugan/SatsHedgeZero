# HASH-DLC-01 | Hash-only derivatives settlement

Status: executable research simulator; Lean theorem source is UNCOMPILED. No Bitcoin transactions are created or broadcast. Do not use this code to hold funds. Public test seeds are deliberately insecure.

## Run

```sh
python -m unittest -v
python quorum_audit.py > QUORUM_AUDIT.json
# From a compatible existing Mathlib Lake project:
lake env lean /absolute/path/to/HashDLC.lean
```

The Python implementation requires only the standard library. Lean source imports Mathlib; the local environment lacks Lean/Lake and the exact MathCan dependency lock was inaccessible.

## Model and chosen design

Four independent oracle Lamport public keys, quorum three, tolerated faulty oracle count one. Each key is dedicated to a single contract and intended for one distinct message. Message binds chain, logical funding identifier, event, recipient identities, balances, price parameters, timing, threshold and oracle keys via a SHA-256 contract digest. The simulator binds a logical outpoint; an actual on-chain commitment cannot include its own funding txid circularly. A concrete design would commit to a pre-funding contract identifier and bind the actual input separately in the settlement verifier.

Payout (integer price p, strike K, slope s): A = clamp(a + s*(p-K), 0, a+b); B = a+b-A. Total collateral is fixed, fees zero, outputs ordered, zero-amount outputs retained abstractly. Only settlement heights in [start, expiry) are valid. A refund after expiry restores original balances. Anybody can submit a correct spend; destination and amount are fixed by the predicate. Funding is an idealized pre-authorized event, not wallet authorization.

The oracle message is contract-specific rather than globally reusable. In a production design, oracle event certificates could be shared across contracts by separating oracle event identity from binding the settlement to a committed contract; that requires another proof and key-management design.

## Quorum theorem

For any two sets A and B of at least q distinct members drawn from n identities, |A intersect B| >= max(0, 2q-n). A shared honest member exists for every pair if 2q > n+f, where at most f members are corrupt. If all honest members can agree and participate, q <= n-f permits quorum formation. Together these require n >= 3f+1. For n=3f+1, q=2f+1 works. This is a certificate safety bound, not a consensus or network liveness proof. Honest members must be able to agree on a price, and must not sign multiple distinct outcomes. Stale snapshots, cloned signing keys, signer identity compromise and false but unanimously observed prices are separate risks.

The finite audit enumerates every pair of equal-size quorums for n=1..8 and checks 240 (n,q,f) parameter cells. It records an actual set-intersection counterexample for each unsafe cell. Larger quorums contain size-q subsets, so the same safety bound applies to them.

## Proof status

`HashDLC.lean` provides draft Mathlib theorems for bounded payout, conservation, uniqueness given a fixed authorized outcome, mutual exclusion at a fixed height, refund availability in the abstract predicate, quorum intersection and certificate agreement, quorum feasibility and terminal-state exclusion. The latter models irreversible terminal states. Signature authenticity, honest non-equivocation and binding to the same contract are assumptions of the quorum reduction. The file contains no `sorry` or `axiom` declarations; that fact is not a compilation receipt. No theorem proves SHA-256 security, post-quantum concrete security, Byzantine agreement liveness or Bitcoin implementation correctness.

## Bitcoin integration blockers

- BIP 360 is a draft output type removing the elliptic-curve key path, not a general covenant or hash-signature verifier. A deployable path needs a hash signature opcode or equivalent script/proof verification, transaction output binding and an enforcement design. https://bips.dev/360/
- BIP 65 provides a lower-bound timelock, not a consensus upper-bound spend deadline. The simulator's strict cutoff is extra assumed functionality. A Bitcoin construction may need a different state-transition design that explicitly handles settlement/refund races. https://bips.dev/65/
- An actual UTXO model must include authorized funding, fees, dust, transaction serialization, input binding, mempool races, reorgs, and finality. No private outcomes, MPC, aggregated signatures or STARKs are implemented.
- Lamport demonstration costs 8192 bytes per signature and 16384 bytes per public key, excluding framing. Three signatures alone are 24576 bytes. Use this as a correctness reference only, then compare reviewed WOTS/XMSS/SHRINCS or stateless alternatives. Do not equate raw lengths with a Bitcoin fee quote or a consensus-valid witness.
- Signer guard is volatile. Restoring the same seed resets the guard. The tests explicitly reproduce this failure. Need durable atomic index/state reservation, clone/rollback controls, and fresh keys. A compromised oracle counts toward the corruption budget.
- Hash functions, HMAC-based derivation, key secrecy, canonical encoding, signature security and honest execution remain assumptions. No analysis of concrete quantum attack cost has been completed.

## Next gates

HD-02: durable signer state and rollback qualification (including concurrent reservation, crash injection, cloned seeds and backup recovery). HD-03: an exact Bitcoin transaction-level authorization design with consensus feature matrix, adversarial race tests, and proof that every accepted spend binds payouts and fees. HD-04: reviewed signature backend and transparent aggregation benchmarking. HD-05: formal crypto-to-certificate and implementation refinement proof. HD-06: independent verification, privacy, oracle economic incentives and reorg-aware liveness.

Suggested repository: SatsHedgeZero `research/hash-dlc-01/`; move Lean source into MathCan after confirming project conventions. GitHub contents requests for the intended repositories returned 404 during this session. No remote writes were made.
