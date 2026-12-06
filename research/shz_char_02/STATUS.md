# SHZ-CHAR-02 qualification status

The research branch remains private-regtest work. The artifacts below are the evidence for the current draft. The full qualification remains open.

| Handoff stage | Verified evidence | Remaining qualification |
| --- | --- | --- |
| 1. Mandatory certified windows | Fresh-domain commitment and canonical enforcement through proposal, signing, consumption, and WAL replay. Signed same-input comparison and mutation checks. [Policy and receipt](WINDOW.md) | Live switching is outside this enrollment. Broader heterogeneous asset traffic remains to be qualified. |
| 2. Native latency | Five separately funded native daemons converged and reopened from independent lab pins on one host. Ten of 15 delay cells completed. A separate native run committed the signed approvals and channel acknowledgements. Actual LDK payments and lost-response recovery ran separately. [Native results](NATIVE.md) | Independent operators, full quorum recovery, asymmetric jitter, sustained queue lag, separate fetch and fsync metrics, and one shared Char-to-LDK settlement trace. |
| 3. Continuous ballots and archives | Real null and impossible outcomes halt with the application cursor intact. Verified archive bytes, bounded prefetch, corrupt/missing replica handling and reconstruction under the original certificates. [Continuity](CONTINUITY.md) | Independent remote archive retention and a justified recovery procedure for halted domains. |
| 4. Signed replay | Immediate FIFO, due cancel priority and mandatory windows replayed the same signed trace. A separate versioned candidate tariff and a shadow post-only check were exercised. [Market replay](MARKET.md) | Larger signed distributions, tier latency, realized spread and model validation against actual market flow. |
| 5. Matching and clearing proof | Independently verified bounded matching and escrow proof. Separate waterfall proof reproduced over the signed router fixture. [Proof boundary](PROOF.md) | Full signed-order and command decoding inside the relation, tied to the same accepted proposal and effect as the clearing proof. |
| 6. BitVM enforcement | Fresh MNR-05 authorization and unified clearing proofs independently verified. Existing Taproot challenge paths and LDK operation deduplication exercised on real private-regtest transactions. [BitVM evidence](BITVM.md) | A full verifier for the same Char-derived proof and spend, with exact outpoints, asset, reservation, nullifier and output binding. |
| 7. Unilateral exit | A paused, disconnected native committee and actual DLC/UTXORef exits in parallel, including refund and watchtower reorg checks. [Exit evidence](EXIT.md) | The exit runs use independent fixture funding. Qualify the same collateral and downstream effect used by the native trading fixture. |
| 8. Formal model | Thirteen Lean theorems and axiom audit. Conditional decision/skip exclusivity and a checked counterexample when overlapping weight can be reused. [Model](FORMAL.md) | Implementation refinement, economic risk bounds and native exclusivity under the intended adversity model. |
| 9. Publication | Source and raw, commit-addressable artifacts are retained on the research branch and indexed in draft PR #56. | The draft remains open for the qualification gaps above. |

## Verification receipts

- The full local Char, router and DEX test run and strict Clippy passed. The certified router suite had 47 passing tests, including authorization, journal replay and deadline-abort coverage.
- GitHub passed parity, the bounded Nova job, Char integration, the workspace suite and the MNR-05 baseline at the published proof revision. The GitHub proof and parity downloads are retained separately from the commit-pinned copies. [Parity and Nova CI](https://github.com/patrickdugan/SatsHedgeZero/actions/runs/47603242236) · [Proof artifact](https://github.com/patrickdugan/SatsHedgeZero/actions/runs/47603242236/artifacts/15967558686) · [Workspace CI](https://github.com/patrickdugan/SatsHedgeZero/actions/runs/47603242198)
- The private DLC refund and reorg CI passed at the exit revision. [DLC regtest CI](https://github.com/patrickdugan/SatsHedgeZero/actions/runs/47602317810)
