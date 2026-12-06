# CPU-first backend selection (LIGHTNINGER-PQ-01 addendum)

This addendum supersedes the primary-backend ordering in README.md. Keep the statement and trust boundaries; do not commit to an AIR rewrite before measuring. This is a benchmark plan, not executed results.

## Candidates
- Flock (https://github.com/succinctlabs/flock): GF(2) R1CS, zerocheck/lincheck, Ligerito PCS, CPU-optimized hash circuits and recursion. Test SHA256, Merkle paths and arbitrary clearing constraints; pin actual revisions and audit proof soundness, privacy, transcript and recursive dependencies.
- Binius64 (https://github.com/binius-zk/binius64): 64-bit words, AND/MUL constraints, shifts, existing hash components. Audit exact selected proof variant: architecture documentation distinguishes ordinary word proofs from Iron Spartan ZK. Confirm privacy separately.
- WHIR (https://github.com/WizardOfMenlo/whir): multilinear coded PCS and sumcheck; compare against direct FRI in Plonky3. PCS benchmark is not an end-to-end clearing proof.
- LatticeFold+ (https://github.com/NethermindEth/latticefold): retain R1CS/CCS folding pattern where possible; prototype plus branch is work in progress. Re-arithmetize for ring/field parameters, audit norm bounds, choose and verify a PQ terminal decider. A folding receipt alone is not a succinct proof. Keep as research comparison, not a default given unresolved lattice-specific security concerns.
- RoKoko and other lattice arguments: use reproducible upstream PCS benchmarks as a preflight; no assumed production readiness. See https://opencryptology.org/2026/575.
- Compare with https://github.com/LayerZero-Labs/pcs-benchmarks and Flock's benchmark scripts, which have different workload/parameter scopes. Do not compare a commitment benchmark with a full proof.

## CPU tournament
Hard 6 GiB process-tree memory cap, 4 threads, CPU only; isolate build from runtime. Run smallest case first. Pin source, compiler, features, actual machine ISA and parameters. Test x86 CI and Apple silicon separately. No GPU budget until measured bottleneck warrants it.
1. Reproduce upstream SHA256 compression batch at 1, 32, 128, 1024 operations and authenticated Merkle paths; measure actual verification, proof bytes, peak RSS, witness/proving times, cold/warm latency. A native hash throughput number is not proving throughput.
2. Native clearing parity and minimal full proof: one real batch, A=4/R=2 or smallest available shape, then K=2,4,8,12 using identical frozen input and output commitments. Include exact PnL provenance boundaries, rounding, integer bounds and nullifier updates. First prove exact public clearing; privacy separate. Match security targets and disclose all parameter differences.
3. Verify independent negative controls: wrong public roots, invalid private witness, malformed proof, transcript mutation, changed step count, replay, mixed proof profile. Audit dependencies and all ECC uses. Track actual ZK status and quantum security of each transcript.
4. For each viable candidate, measure verifier Boolean/word circuit gate counts, witness publication, and worst-case dispute graph size, independently of off-chain proof time. Direct authenticated trace dispute is a control, not a claim of full enforcement.
5. Stop expanding a candidate on repeat failure under cap; retain receipts. Choose based on measured prove/verify cost and Bitcoin dispute economics, not proof size alone.

## Network test
Use 3 synthetic traders, one router/prover, separate challenger/verifier process, simulated oracle quorum and Bitcoin Core regtest. Execute same honest and adversarial fixtures against selected transparent proof; testnet4 only after complete dispute enforcement and funding constraints are measured. Traders do not need GPUs. The operator can batch asynchronously outside matching; provisional exposure and settlement finality must be explicit, with no unverified payout release. Existing LN/PTLC, Bitcoin signatures and source-oracle assumptions remain classical. For realistic load use deterministic replay, not recruitment. Multi-party liveness and economics require separate later testing.

No actual benchmarks or proofs were run by the author of this addendum. Keep every capability flag false until receipts exist.
