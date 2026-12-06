# PQ-GPU-05 Stage 3: Protocol Design Research Note (Separate from Performance Benchmarks)

**Status:** Research note only — **no protocol deployment, no parameter change, no mainnet/testnet custody enablement.**  
**Scope:** Formal threat model, Bitcoin Script consensus/policy resource budgets, independent proof obligations, and one-use binding requirements for post-quantum hash/ECDSA-grinding spending schemes (Espresso PQSB SegWit/Legacy and Fireblocks PQB) evaluated under PQ-GPU-03/04/05.

---

## 1. Separation from Measured Performance & Conditional Frontier Arithmetic

Measured RTX 5080 (`sm_120`) locktime throughput from PQ-GPU-03 (`e2ea27fc348501a88d1254bd9007082a9b61a62c`):
- **SegWit L80 (`n=30/30` completed):** `1.3346 G/s` (`1.335 G/s` median locktime candidates/s).
- **SegWit L88 (`n=4` completed + `1` right-censored at `115.14 s`):** `1.1023 G/s` (`1.102 G/s` median locktime candidates/s).

Using PQ-GPU-04's fixed-gap conditional screen (`A_req = b_target - log2(R * t)`), a **128-bit classical** one-disclosure per-query target on this single RTX 5080 requires:
- At **L80 rate (`1.335 G/s`)**:
  - `t = 60 s` (`log2(R*t) = 36.22` bits): **`A_req = 91.78` bits** of selection advantage (`+43.47` bits beyond released single-position L88's exact `48.31`-bit gap; `+40.51` bits beyond the announced multi-position L88's `51.27`-bit gap under a strictly hypothetical rate transfer).
  - `t = 7200 s` (`log2(R*t) = 43.13` bits): **`A_req = 84.87` bits** of selection advantage (`+36.57` bits beyond single-position L88; `+33.60` bits beyond announced multi-position L88 hypothetically).
- At **L88 rate (`1.102 G/s`)**:
  - `t = 60 s` (`log2(R*t) = 35.94` bits): **`A_req = 92.06` bits** of selection advantage (`+43.75` / `+40.79` bits additional).
  - `t = 7200 s` (`log2(R*t) = 42.85` bits): **`A_req = 85.15` bits** of selection advantage (`+36.84` / `+33.88` bits additional).

**No achievability claim:** These figures are pure budget arithmetic. Achieving `85–92` bits of owner selection advantage inside Bitcoin consensus Script without violating opcode, script-size, or one-disclosure soundness limits remains an open research problem. Furthermore, applying single-position locktime throughput to the unimplemented December 5 multi-position-pin layout is strictly hypothetical; and non-locktime grinding (e.g., PQ-GPU-04 `OP_RETURN` 256-bit random nonces, measured at `26.10 M cand/s` persistent on RTX 5080 — `~51x` slower than locktime Mode 4 because `hashOutputs` changes per candidate) operates on an entirely different throughput curve.

---

## 2. Formal Threat Model

Any protocol design claiming post-quantum spend security under existing Bitcoin consensus rules must state its adversary model explicitly along five orthogonal axes:

1. **Quantum adversary with full ECDSA/Schnorr break (Shor's algorithm) and bounded quantum query budget (Grover's algorithm):**
   - Once any raw public key `P` is revealed on-chain or in the mempool, Shor's algorithm recovers the discrete log `sk` in polynomial quantum time. Therefore, **classical ECDSA/Schnorr verification offers zero standalone security once `P` is exposed**, and security relies solely on the commitment/hash/subset-grinding structure enforced by Bitcoin Script before confirmation.
   - Against hash-based predicates and subset/pin commitments, Grover's algorithm provides a quadratic query speedup (`O(2^{b/2})` quantum queries for a `b`-bit classical one-disclosure per-query forgery probability `alpha = 2^{-b}`). Consequently, an `80`–`88`-bit classical per-query bound corresponds to roughly `40`–`44` bits of naive Grover query resistance (before accounting for circuit depth, serial SHA-256 gate cost, and memory bandwidth), whereas a `128`-bit classical per-query bound corresponds to `~64` bits of Grover query complexity.
   - **Generic hash security terms must remain separate from the per-query grinding bound:** SHA-1 (`160`-bit output, `~80`-bit quantum collision / classical collision already broken for chosen prefixes), `HASH160 = RIPEMD160(SHA256(.))` (`160`-bit output), and `SHA256` (`256`-bit output) introduce independent second-preimage and multi-target collision limits that cannot be hidden inside `alpha`.

2. **One-disclosure fresh-query model vs. mempool replacement (front-running) window:**
   - All evaluated schemes (Espresso Legacy Mode 7/8, Espresso SegWit pins, Fireblocks PQB) assume **at most one valid spend (one disclosure) per locked UTXO**.
   - **Mempool exposure window:** The moment the honest spender broadcasts a valid transaction revealing the witness/scriptSig (subset selections, preimages, and public keys), a quantum-capable or high-hashrate adversary observes the revealed secrets while the transaction is unconfirmed and attempts to race a conflicting spend (RBF or miner-assisted replacement) paying a higher fee to a different destination.
   - Thus, the adversary's effective attack wall-clock budget `T_attack` is bounded below by the confirmation time (plus any reorg depth `k * 600 s`) — **not** by a single offline trial. The protocol security parameter must bound total forgery probability `Q_adv * alpha` over the entire adversarial query capacity `Q_adv(T_attack)` available before finality, not merely `alpha` for one query.

3. **Distinction between pre-reveal (at-rest) security and post-reveal (in-flight) security:**
   - **At rest (output committed to `P2WSH` / `P2SH` hash):** The adversary does not know the hidden preimages or secret scalar vectors; security reduces to `SHA256` / `HASH160` preimage resistance of the script hash (provided the script itself was never reused or leaked).
   - **In flight (after broadcast, before confirmation):** The witness exposes the entire locking script plus the disclosed subset of commitments/preimages. If the attacker can construct a conflicting sighash matching the *same* disclosed subset or the *undisclosed* complement, funds can be stolen in-flight.

4. **Adaptive vs. non-adaptive query advantage and candidate-space exhaustion:**
   - In schemes with finite round search spaces (e.g., Fireblocks PQB Round 0 `C(109,8)` and Round 1 `C(101,9)` subsets, or Espresso SegWit locktime space `1.2e9` per sequence number), the honest signer can fail to find a hit in a given round (requiring re-pinning), while the attacker can select arbitrary non-standard transaction malleations (additional inputs/outputs, variable witness padding, arbitrary `nSequence`/`nLockTime`) to expand their candidate space beyond the honest signer's template.
   - The threat model must explicitly allow **arbitrary valid Bitcoin transaction templates** for the attacker — not restrict the attacker to the honest signer's locktime/sequence search domain.

5. **Out-of-scope / environmental threats:**
   - Side-channel leakage of preimage pools during GPU/CPU signing, accidental retry/reuse of the same vault after a failed broadcast, and multi-target attacks across many deployed vaults sharing common script prefixes.

---

## 3. Bitcoin Script Consensus and Policy Resource Budgets

Any candidate post-quantum grinding script deployed without a soft fork must fit strictly inside **both Bitcoin consensus limits and practical relay standardness limits**:

| Constraint | Bitcoin Consensus Limit | Standardness / Relay Policy (Core 31.1) | Implication for PQ Grinding Designs |
|---|---:|---:|---|
| P2WSH `witnessScript` size | `10,000` bytes | `3,600` bytes (`MAX_STANDARD_P2WSH_SCRIPT_SIZE`) | Released SegWit L88 (`1,985 B`), L95 (`2,176 B`) and announced multi-pos (`2,526 B`) fit policy; P2SH Legacy (`520 B` scriptSig push limit for `redeemScript`) forces bare/legacy tricks or multi-input splits. |
| Counted non-push opcodes (SegWit v0 / Legacy) | **`201` opcodes** (`MAX_OPS_PER_SCRIPT`) | `201` opcodes | **Binding bottleneck.** Announced multi-pos SegWit already hits **`201 / 201` opcodes**. Adding more pins, hash checks, or range checks is impossible in a single SegWit v0 script without dropping other checks or moving to Tapscript. |
| Single stack element / push size | `520` bytes (`MAX_SCRIPT_ELEMENT_SIZE`) | `520` bytes | Caps individual hash/pubkey/DER pushes and forces chunked commitments. |
| Stack + altstack combined items | `1,000` items (`MAX_STACK_SIZE`) | `1,000` items | Bounds how many commitment hashes/preimages can be pushed simultaneously in witness. |
| P2WSH witness stack item count | Consensus bounded by `1,000` stack limit | `100` stack items (`MAX_STANDARD_P2WSH_STACK_ITEMS`) | Tightly caps witness pool size (`n`) for standard relay without miner direct-submission. |
| Transaction weight | `4,000,000` WU (block limit) | `400,000` WU (`MAX_STANDARD_TX_WEIGHT`) | SegWit L80/L88 spends measure `4,239 WU` (`1,060 vB`); Legacy L124/L132 are larger due to non-discounted `scriptSig` bytes; Fireblocks PQB spans multi-stage commitments / larger footprints. |
| `OP_CHECKMULTISIG` / SigOps | `80,000` block sigops; `20` keys per `OP_CHECKMULTISIG` | `16,000` tx sigops | Exploiting `OP_CHECKSIG` DER-encoding grinding (Fireblocks PQB) or `OP_SHA1`/`OP_HASH160` length/value pinning (Espresso) must account for `OP_CHECKSIG` cost and strict DER (`BIP66`) / `LOW_S` policy rules. |
| Tapscript (BIP342) differences | No `201`-opcode cap; no `10,000 B` script cap; `520 B` stack item limit remains; `OP_CHECKSIGADD` replaces `OP_CHECKMULTISIG` | `400,000` WU tx weight | Tapscript removes the `201`-opcode wall, **but** Schnorr (BIP340) uses fixed `64`-byte signatures and `32`-byte x-only pubkeys (eliminating DER length/encoding diversity used by PQB and legacy ECDSA-DER tricks), and Taproot key-path spends must use a provably unspendable NUMS internal key (`H`) to avoid Shor key-path bypass! |

**Core design tension:** Under SegWit v0, the `201`-opcode ceiling is already saturated (`201/201`) at the announced `88`–`96`-bit multi-position layout (`51.27`-bit selection gap). Scaling selection advantage from `51` bits toward `85–92` bits (required for a `128`-bit classical bound at single-GPU signing times) cannot be done incrementally inside SegWit v0's `201`-opcode budget; it would require either:
- Moving to Tapscript with a provably unspendable NUMS internal key and pure hash-based / arithmetic gadgets (losing ECDSA-DER encoding leverage),
- Multi-input / multi-stage commit-reveal transactions (expanding in-flight exposure time and interactive/mempool failure modes), or
- A Bitcoin soft fork introducing native post-quantum signature opcodes (e.g., SLH-DSA / SPHINCS+, Falcon, ML-DSA) or `OP_CAT` / `OP_CHECKTEMPLATEVERIFY` hash-based Lamport/Winternitz constructions.

---

## 4. Independent Proof Obligations

Before any new parameter set, Script layout, or grinding optimization can claim a concrete security level `b`, five independent proof obligations must be discharged (extending the methodology established in PQSB-01's Lean/exact-rational audit and PQ-GPU-04):

1. **Exact Rational Probability Accounting (No Floating-Point Rounding Above Threshold):**
   - Compute exact rational forgery probability `alpha` and honest hit probability `theta`, explicitly including **chained exceptional-predicate terms** (e.g., hash collisions, degenerate pin overlaps, non-strict-DER rejections, low-S malleability exclusions).
   - As PQ-GPU-04 demonstrated on Espresso SegWit `L87` and `L95`, rounded nominal labels can sit strictly *below* the exact integer bit threshold (`per_query_bound_bits < 95.0` at `L95`) once exceptional terms are accounted for. Every claimed level must verify `-log2(alpha) >= b_claimed` in exact rational arithmetic (and ideally machine-checked in Lean 4).

2. **Adversarial Optimality Over Full Bitcoin Consensus Validity:**
   - Prove that `alpha` upper-bounds the success probability over **all** consensus-valid spending scripts/witnesses, not just those matching the honest signer's solver template.
   - Check every Script edge case: minimal-push rules (`MINIMALDATA`), `MINIMALIF`, clean-stack (`CLEANSTACK`), non-canonical integer representations in `OP_SIZE` / `OP_EQUAL` / arithmetic opcodes, `BIP66` strict DER vs. consensus laxity, and `SIGHASH_NONE` / `SIGHASH_SINGLE` / `SIGHASH_ANYONECANPAY` sighash-bug interactions (especially the classic `SIGHASH_SINGLE` `0x0100...00` constant-hash footgun if `vin >= vout`!).

3. **Bit-Exact Semantic Equivalence Between Specification, CPU Reference, and GPU Solver:**
   - Every GPU solver (and every implementation optimization) must preserve exact candidate semantics, predicate acceptance, and hit verification against an independent CPU reference implementation and stock Bitcoin Core consensus validation (`testmempoolaccept` + block mining on isolated regtest).
   - Reduced-work known-answer tests (KATs) verify predicate equivalence, **never** full-parameter signing feasibility or security bounds.

4. **Statistical Independence and Unbiasedness of Search & Timing Estimates:**
   - When a solver uses randomized sampling (e.g., Fireblocks `zpre` random `(t-1)`-prefix draws) or deterministic enumeration (`--queue`), prove that the candidate distribution is unbiased across the commitment space, and separate empirical single-stage throughput models (`fleet.expected_hours`) from measured end-to-end full-sign latency.
   - Report right-censored runs explicitly with exact censor durations; never present completed-only quantiles as uncensored population quantiles.

5. **Non-Transferability of Throughput Across Layouts:**
   - Any new Script layout (such as announced multi-position pins or Tapscript hash gadgets) requires its own compiled kernel, register/spill profile, and matched hardware benchmark before its signing budget can be claimed.

---

## 5. One-Use Binding and Custody Fence Requirements

Because one-disclosure PQ grinding schemes lose their security guarantee if two distinct transactions are signed from the same lock:

1. **Cryptographic Sighash Binding (Single-Spend Invariant):**
   - Every produced witness/scriptSig is cryptographically bound to one specific transaction digest (`sighash`) committing to exact inputs, outputs, amounts, locktime, and sequence numbers.
   - Re-signing a different destination or fee-bumped output with the **same** lock exposes a second subset/pin reveal from the same secret pool, collapsing the adversary's remaining forging work exponentially (two-disclosure break).

2. **Mandatory Host Custody Fence (`IndependentFence` + `VaultStore`):**
   - Any experimental harness or future prototype must enforce an atomic, persistent, monotonic **one-disclosure fence** outside the solver process (as implemented in `research/pqsb_01/custody.py`):
     - **State transition before reveal:** A vault transitions atomically from `UNSPENT` -> `SPENT(tx_digest, raw_tx_bytes)` before the signed transaction is emitted or broadcast.
     - **Exact-byte idempotent replay:** Re-requesting the *exact same* serialized transaction bytes (identical SHA-256 digest) is permitted to recover from network/broadcast failure without leaking any new disclosure.
     - **Hard refusal on conflicting spend:** Any attempt to authorize or emit a second transaction with a different digest for the same vault ID MUST fail closed (`CustodyError`), even across process restarts or worker crashes.
     - **No automated RBF fee-bumping via re-signing:** Fee bumping an unconfirmed PQ-grinding spend MUST use **CPFP** (Child-Pays-For-Parent) on a pre-planned change/anchor output rather than re-signing the PQ input with a new sighash!

3. **Zero-Reuse Key Hygiene & Operational Boundary:**
   - Every UTXO MUST use a fresh, independent synthetic lock derived from fresh high-entropy CSPRNG material; address reuse is catastrophic.
   - All PQ-GPU-05 experiments remain strictly confined to isolated Bitcoin Core 31.1 regtest with ephemeral synthetic keys, production custody disabled, and no mainnet/testnet deployment.
