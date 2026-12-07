# PQ-DLC-09: Rovik compatibility and readiness preflight

Status: **BLOCKED_NO_VERIFIED_ROVIK_SOURCE**. New research branch stacked on PQ-DLC-08 execution commit 056bab853c01c51de8dbbffc9773f6bd8dd2ba83. No production changes, live signing, GPU work, regtest transactions, or new Lean proof in this pass. Root and research AGENTS.md returned 404 at the parent. Existing execution artifacts remain untouched.

## Reproduce

Run from the repository root with Node.js 18+ (built-in modules only):

```sh
node research/pq_dlc_09/preflight.mjs research/pq_dlc_08/receipt.json > /tmp/pq-dlc-09.json
diff -u research/pq_dlc_09/receipt.json /tmp/pq-dlc-09.json
```

39 assertions passed by executing the exact model/test function bodies in the preparation runtime. The standalone Node CLI and CI have not been run here. Receipt records model results and author claims separately.

## Readiness thresholds

Two independent exponential search jobs scheduled serially on one GPU; p99 factor 6.638352068. Means for Target-80 are prior censored MLE estimates; Target-88 means are prior bounded-throughput projections. The following thresholds are conditional rate multipliers, not Rovik predictions or new hardware results. A ten-minute target is a hypothetical pre-event preparation window, not a promise about Bitcoin confirmation.

| Layout | Bits | Baseline mean (min) | Required speedup p99 <=2h | Required speedup p99 <=10m | P(2 ready <=2h) at hypothetical 28x |
|---|---:|---:|---:|---:|---:|
| compressed_direct_63_9_4 | 80 | 2.37 | 0.13x | 1.57x | 100.00% |
| compressed_direct_63_9_4 | 88 | 299.40 | 16.56x | 198.75x | 99.98% |
| compressed_direct_maturity_59_9_4 | 80 | 4.47 | 0.25x | 2.97x | 100.00% |
| compressed_direct_maturity_59_9_4 | 88 | 631.80 | 34.95x | 419.41x | 96.90% |
| compressed_imm_rec_6a_53_9_4 | 80 | 6.25 | 0.35x | 4.15x | 100.00% |
| compressed_imm_rec_6a_53_9_4 | 88 | 2082.60 | 115.21x | 1382.50x | 47.94% |
| compressed_imm_rec_6a_maturity_75_7_6 | 80 | 10.88 | 0.60x | 7.22x | 100.00% |
| compressed_imm_rec_6a_maturity_75_7_6 | 88 | 4113.60 | 227.56x | 2730.75x | 19.73% |

## Source and security gate

Rovik v2 public announcement dated 2026-12-07 (Vikram Singh, @vikramcantsingh, quoted by user). Search did not locate a public source or exact scripts. Public Espresso reference: https://github.com/EspressoSystems/PQSB and https://github.com/EspressoSystems/PQSB/blob/main/pqai-btc-everything/implementation-app/docs/security.md . Inherited exact baseline is pinned in PQ-DLC-08 receipt: 944bc932151ea61bfd4774b6855a36a2b96b62bb. The announcement's 11-opcode distance gate, five-byte barrier, shared pool, 32-byte commitments and performance are unverified here. The claim audit contains arithmetic, not an equivalence proof. In particular 28x is a simple standalone 80-bit comparison; it is not a validated transfer factor for an 88-bit DLC.

The claimed classical bits, idealized quantum search exponent, at-rest preimage bound, number of admissible openings, and disclosure-window assumptions must be reported separately. A shared commitment pool changes the proof obligations; a smaller opcode count alone does not establish an unchanged forgery bound. Require exact byte-level semantics and a reviewed bound for every spending path including legacy and P2WSH. The existing one-use assumption also applies to private CET handoffs. There is no security claim from passing a finite mutation suite. No mainnet/testnet broadcast, real coins, external key data or cloud spending.

## Backend interface decision

Preserve PQ-DLC-08 Policy/Prepared/Finalizer and independent VaultStore fence architecture conceptually; do not pass a different witness shape to its Espresso-specific validate_structure. Add an explicit backend ID, source commit, parameter digest, script version and witness format to a new versioned binding domain before integration. Independently validate the frozen unsigned template, stack shape, all SIGHASH flags and branch selectors. Existing P2WSH-only policy/observation types cannot accept bare legacy by relabeling them. A separate legacy study needs its own parser, funding binding and consensus-versus-policy receipts. The metadata eligibility helper is a preflight checklist with synthetic tests, not a proof, signer, permission check or deploy switch.

## Local execution handoff

1. Obtain Rovik source, license, immutable commit, complete scripts, vectors and published security argument from authors. If unavailable, stop at source-blocked and preserve the negative receipt; never guess missing opcodes or market the result as Rovik.
2. In a fresh worktree and disposable offline Core 31.1 regtest, build pinned Espresso and Rovik with compiler/toolchain receipts. Preserve all existing custody modules; use synthetic ephemeral pools, networkactive=false, peers=0, SIGHASH_ALL, no real funds, no cloud. Verify source hashes and toolchain. Run standalone 80/88-bit arms using matched 20B/32B modes, same GPU and build flags; record layout, pool size, exact script bytes, non-push opcodes, sigops, witness item counts, vbytes, CPU/GPU parity, setup and kernel times separately, GPU wall and peak VRAM. Pre-register 10 independent seeds per feasible arm; cap GPU at 12 GiB and 120 minutes total, preserve timeouts and use bounded throughput probes if full trials cannot fit. Do not substitute expected times for measured times.
3. Before any composed benchmark, compare independent parser and Core libbitcoinconsensus, then separately testmempoolaccept and actual regtest mining. Record first failure. Exercise honest synthetic spends and mutations of amount, destination, fee, locktime, sequence, hash type, branch selectors and oracle binding. Check exact script budget after the 2-op compressed oracle gate, maturity and immediate recovery wrappers. Legacy arms require distinct relay-policy classification and must not count as normal relay without evidence.
4. Keep prepared candidates private, with zero witness generation/export before claim. Fence claim precedes assembly. Race competing recovery/refund/fee plans under same pool; allow at most one artifact and same-byte retries. Test crash before claim, after claim before cache (burn fail-closed), after cache before seal (resume), reorg and mempool-present exact replay. No second witness and no fee re-sign. Reject any reused pool or changed source/backend/parameter identity.
5. Compare four DLC layouts using fresh pools and the previous censored estimates as reference, plus fresh matched Espresso measurements. Report preparation, post-attestation and total time, exact parameter/security evidence and all right-censored runs. Publish raw sanitized receipts, hashes, tests, and explicit failure gates. Keep production disabled. Lean proof scope: conditional state-machine and binding invariants only until the exact script and cryptographic arguments have been formalized and reviewed.

Promotion requires pinned source and security review, independent verification, stock Core acceptance and standard policy for claimed SegWit arms, no disclosure failures, and measured matched comparison. No automatic production promotion.
