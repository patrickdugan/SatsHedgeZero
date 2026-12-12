# SHZ-AUCTION-03A: authenticated optimistic clearing, native pilot

**Status:** experimental; synthetic public inputs only; production_ready=false; funded_verdict_binding=false; global_auction_validity=false; whir_equivalence_proved=false; full_setup_cost_measured=false; paid_cloud_resources=0.

Parent SHZ-AUCTION-02: 296059f6883e2eda6408d3b4cc240c44c1c18f21. Related evidence: zk-rusto-no-bitcoino 75df3082e6e5bac9cb0a217c3de591cf2aa55bc9; BitVMArena c98d6ee5fd0b789404e2e8e3f34fbaa21086f971. These repositories are unchanged by this pilot. AGENTS.md at the parent root and research/ and research/shz_auction_gym/ returned 404.

## Question

Can a challenger evaluate an authenticated settlement transition directly from an ordered fill commitment and an authenticated account state, instead of executing a full WHIR verifier trace? This is a scoped native feasibility experiment. The fill manifest, oracle price, clearing price, fee destination, initial account root, terminal account root, trace root and counts form a trusted public statement in this pilot. Establishing that trust in a Bitcoin protocol is future work.

## Reproduce

Use Node.js (no dependencies): `node research/shz_auction_03/pilot.js`. Compare output with receipt.json. The committed source was executed in a JavaScript V8 isolate; Node CLI and the full existing repository suite were not run in this environment. The portable ASCII SHA-256 implementation passed three known-answer tests. Use a vetted hash library and a fixed binary encoding before considering integration.

| Fills | Accounts | Local transitions verified | Trace depth | Mean JSON witness bytes | Full trace tree raw hash bytes | Fill manifest JSON bytes |
|---:|---:|---:|---:|---:|---:|---:|
| 16 | 256 | 16 | 5 | 4,608.5 | 2,016 | 630 |
| 1,024 | 256 | 1,024 | 11 | 5,815.55 | 131,040 | 41,994 |
| 8,192 | 256 | 65 | 14 | 6,419.89 | 1,048,544 | 343,787 |

All 8,192 fills were executed, and the final account vector matched a separate arithmetic replay; the direct verifier checked every 128th transition and the terminal transition. A separate attempt to verify every transition in the 8,192-fill case timed out in the hosted code execution environment; the committed receipt preserves the completed sample. The original run passed 30 assertions including 1,105 locally verified transitions, exact conservation on each complete epoch, all endpoint openings, ten malformed-witness controls, a substituted endpoint rejection, and three authenticated invalid-claim controls (committed post-root inconsistency, maturity, reservation).

## Relation and limitations

An account leaf is [balance, remaining opening reservation budget]. A settlement consumes opening margin, credits payout, and credits a designated fee account. Payout credits do not replenish opening reservation budget. The prototype uses exact integer inverse-price arithmetic, signed ties-to-even rounding, and margin clamps. Its fee convention requires nonnegative short payout after fees; this is a deliberately scoped synthetic relation. V5 and the historical 600-byte transcript equivalence are unproved.

Each trace leaf contains its state index and account root. Fill leaves are position-bound. Open both adjacent trace states and the fill at its expected index; authenticate the three distinct account leaves against the same pre-state. Sequential Merkle updates then authenticate changes against the evolving root. A valid opening showing an inconsistent post-root is separated from unauthenticated evidence. Both trace endpoints must be checked against the externally trusted statement before accepting a local verdict. A complete proof must also anchor all statement fields, initial balances and input roots, and ensure the challenged data can be retrieved. Under binding commitments, a fixed deterministic total transition function and trusted endpoints, a wrong terminal state implies an inconsistent adjacent transition or an invalid committed input. The pilot demonstrates the local check for its partial settlement function, not that entire theorem in Lean or Bitcoin Script.

The 8,192-fill sampled witness contains 89 sibling hashes (two 14-level trace paths, one 13-level fill path, six 8-level account paths) or 2,848 raw bytes before values, roots, and framing. This suggests logarithmic local witness growth. The full trace tree is approximately 1 MiB of raw hashes; the 343,787-byte fill manifest, initial account data and replay work are additional. These numbers exclude complete dispute setup, presigned paths, garbled labels, data availability replication, authentication of the manifest, network transport and all Bitcoin enforcement. Do not divide AUCTION-02's projected 705.316 TiB of garbling by this witness size as a claimed improvement.

The pilot accepts an already ordered manifest. It cannot establish complete order admission, price selection, priority, maximum match quantity, completeness of fills, order/withdrawal authorization, oracle signature validity, or payout authorization. A committed but incomplete input manifest can pass the local relation. No transaction or private key is present. No production deployment or funded claim is authorized.

## Next research gate

1. Port the exact model to Rust with a standard SHA-256 implementation and explicit binary schemas. Reproduce all 8,192 local checks, compare against a separate full replay for every prefix, and use the V5 fixture corpus for a bit-exact semantic comparison. Include nontrivial fee, negative oracle move, extreme prices and clamping, duplicate fill IDs, malformed encodings and reserved-margin cases. Require a trusted statement commitment and explicit endpoint qualification.
2. Add deterministic order intake and fixed-price matching with committed original orders, deterministic priority, remaining quantities, admission/completeness and a terminal stop condition. Initially scope price as an externally agreed input; separately specify and test price discovery. Establish full auction validity only after these checks pass.
3. Build a native authenticated dispute transcript for adjacent-step selection. Model availability failure, challenger participation, deadlines, label and setup delivery costs, and the trusted input boundary. Quantify every precomputed path and byte; separate native witness size from garbling and transaction costs.
4. Independently compare the direct relation, WHIR-only verification and any recursion or accumulation alternative using matched scope. Do not claim an enforceable funded verdict from a synthetic preimage or a native verifier. Keep all funded flags false.
5. On the 5080, respect 6 GiB aggregate host RSS, 12 GiB VRAM, vramorama leases, and zero paid cloud. First replay the existing trace06b_terminal_manifest hosted CI failure in zk-rusto-no-bitcoino (run 48851131840, missing TRACE06B_MANIFEST_OUT). Fix test configuration separately and confirm hosted replay without weakening checks. Retain cold/warm throughput and end-to-end time separately.

## Reproducibility bundle

pilot.js + receipt.json + this README are the complete dependency-free source and deterministic synthetic result bundle for this scope. The fixture generator is embedded in pilot.js. No external inputs, keys, proving keys, or private data are required. The current result is a native feasibility pilot; all existing AUCTION-02 blockers remain open.
