# PQ-GPU-04 source audit and experiments

Observed on 2026-12-06. Espresso's fetched main branch points to
[`944bc932151ea61bfd4774b6855a36a2b96b62bb`](https://github.com/EspressoSystems/PQSB/tree/944bc932151ea61bfd4774b6855a36a2b96b62bb).
Its executable SegWit implementation uses single-position pins. The December 5
[Delving post](https://delvingbitcoin.org/t/practical-quantum-safe-bitcoin/3228)
describes a newer design whose pins bind several positions. The benchmark needs
to identify the layout in every row because their work factors differ.

## Source identity

| Item | Source at the fetched commit | Implication for this run |
|---|---|---|
| Executable solver | [`implementation-app/solver/search.cu`](https://github.com/EspressoSystems/PQSB/blob/944bc932151ea61bfd4774b6855a36a2b96b62bb/pqai-btc-everything/implementation-app/solver/search.cu) | Modes 4, 7, and 8 cover SegWit locktime, legacy sequence, and legacy subsets. |
| Released SegWit layouts | [`qsb2/p2wsh_pins.py`](https://github.com/EspressoSystems/PQSB/blob/944bc932151ea61bfd4774b6855a36a2b96b62bb/pqai-btc-everything/implementation-app/qsb2/p2wsh_pins.py) | Levels are 64, 72, 80, 87, 88, and 95. |
| CUDA timing and prior tuning | [`docs/opt-cuda.md`](https://github.com/EspressoSystems/PQSB/blob/944bc932151ea61bfd4774b6855a36a2b96b62bb/pqai-btc-everything/implementation-app/docs/opt-cuda.md) | Supplies the measured breakdown and experiments below. |
| New multi-position pins | [Delving announcement](https://delvingbitcoin.org/t/practical-quantum-safe-bitcoin/3228) | Keep these as announced projections until the matching implementation can be pinned and reproduced. |
| Lean snapshot | [`pqsb-lean/README.md`](https://github.com/EspressoSystems/PQSB/blob/944bc932151ea61bfd4774b6855a36a2b96b62bb/pqsb-lean/README.md) | The fetched tree reports 349 theorems across 20 files. The post's 417-theorem count and `MultiPins.lean` refer to a later development absent from this tree. |

### SegWit parameter comparison

These exponents describe expected candidate transactions. The rate and the time
for complete signing require separate measurements.

| Source and layout | Nominal level | N / positions / pins | Script bytes | log2 expected trials |
|---|---:|---|---:|---:|
| Pinned executable, single-position pins | 80 | 79 / 9 / 4 | 1,985 | 31.79 |
| Pinned executable, single-position pins | 88 | 79 / 9 / 4 | 1,985 | 39.79 |
| Pinned executable, single-position pins | 95 | 88 / 8 / 6 | 2,176 | 45.79 |
| Announced multi-position pins | 80 | 105 / 8 / 3 | 2,526 | 28.73 |
| Announced multi-position pins | 88 | 105 / 8 / 3 | 2,526 | 36.73 |
| Announced multi-position pins, arrangement cutoff 2 | 95 | 105 / 8 / 3 | 2,526 | 44.15 |
| Announced multi-position pins, arrangement cutoff 1 | 96 | 105 / 8 / 3 | 2,526 | 44.73 |

The 88-bit rows differ by about 8.3 times in expected work. The newer row needs
its own source, checks for Script behavior, and record of the permitted
arrangements. Carrying its exponent into a timing result for the existing
executable would mix two constructions. Both sources use rounded level names.
Our exact model places the executable's nominal levels 87 and 95 just below
those integer thresholds. [`PQSB-01 parameter study`](../pqsb_01/parameter_frontier.md)
retains the rational bounds and the exceptional-predicate term.

## What the published timings suggest

The following numbers belong to the upstream RTX 5090 measurements in
[`opt-cuda.md`](https://github.com/EspressoSystems/PQSB/blob/944bc932151ea61bfd4774b6855a36a2b96b62bb/pqai-btc-everything/implementation-app/docs/opt-cuda.md).
Device results for the RTX 5080 remain an output of the local handoff.

At legacy level 124, the upstream breakdown averages 2.02 seconds per search.
The solver accounts for 0.56 seconds; its starts and finishes consume another
1.36 seconds over roughly 6.73 starts. A CUDA context takes about 0.155 seconds
per process. Keeping a worker alive therefore deserves the first experiment.
The authors estimated about 1.1 seconds of recoverable startup time for that
specific workload.

Their kernel already has several improvements. SHA rounds are unrolled, shared
blocks reuse precomputed message schedules, and the lookup rejects most targets
after examining their high words. Mode 8 tiles subset work to reduce divergence
and runs the end pieces on another stream. Its remaining unranking and prefix
state work suggests a cache keyed by the first deletions. Upstream estimates
about one fifth of a candidate's work could be saved there.

Hashing consumes about 82% of mode 4 and 97% of mode 7 in the reported breakdown.
Useful profiling therefore needs SHA compressions per candidate, register use,
and the time spent between launches. The same source measured a build forced
to `sm_120` about 10% slower than driver-generated code from PTX. Preserve the
upstream compiler command as the baseline and compare native code alongside it
on the user's driver and toolkit.

## The custody worker has its own cost model

The PQSB-01 wrapper supplies OS-generated 256-bit samples in an `OP_RETURN`
output. [`nonce_search.cu`](../pqsb_01/nonce_search.cu) recomputes `hashOutputs`
for every sample, then computes the changed suffix of each required BIP143
digest. Depending on the frozen transaction, the output hash consumes one to
four inner SHA-256 blocks plus its outer hash; a digest context uses one or two
changed suffix blocks plus its outer hash. The kernel can reject a candidate
after its first failing position, so later contexts have a conditional cost.

Upstream mode 4 varies locktime and can reuse a different set of hash states.
Its 4.05 billion candidates per second supplies a reference point for that
workload. Benchmark the custody wrapper separately, including the entropy
source and transfer time, before using a rate in its expected signing time.
Matching candidate counts alone leaves the amount of hashing unspecified.
[`Kernel parity documentation`](../pqsb_01/kernel_parity.md) records the
existing digest and finite candidate comparisons.

PQ-GPU-04's persistent worker keeps the frozen job for a session and accepts
successive nonce batches. Compare it to the existing process-per-batch wrapper
using identical public fixtures and byte-identical nonce buffers. Full signing
callers must pass each returned candidate through the host's exact pin selection
and transaction checks. This worker experiment covers fixed-work parity and
transport; complete signing continues through the existing PQSB-01 path. The
CPU comparison checks the transport change. CUDA compilation and execution
belong in their own receipts, and a future signing integration must preserve
the one-disclosure custody fence.

## Ranked experiments

| Priority | Experiment | Evidence needed | Scope of a useful result |
|---:|---|---|---|
| 1 | Keep the custody worker alive across nonce batches | Same accepted indexes and digest probes; setup, per-batch time, host wall time; peak memory over repeated batches | Removes repeated process and context costs at the existing protocol parameters. |
| 2 | Compare upstream default PTX with native `sm_120` | Alternating fixed-work runs after warm-up, compiler and driver versions, per-mode throughput | Picks the faster code path on the actual machine. |
| 3 | Size custody batches and overlap transfer with compute | Transfer time, entropy time, kernel time, memory use, candidate count and overflow checks | Finds the latency/throughput tradeoff under the 12 GiB budget. |
| 4 | Cache prefix state in legacy mode 8 | Same subset ranks and hits; count saved SHA blocks, cache size, memory traffic | Tests the upstream estimate of roughly 20% less per-candidate work. |
| 5 | Specialize hashing in the 256-bit nonce wrapper | Full digest equality across output sizes, measured register/spill data, both build targets | Evaluates the wrapper's repeated byte insertion and variable-index arrays. |
| 6 | Reproduce and extend pin gadgets | Exact arrangement counts, script bytes and operations, rational forgery terms, measured release-filter rate | Tests whether more useful selections fit the existing Script resources. |

Experiments 1 through 5 preserve the candidate predicate and commitment layout.
Experiment 6 changes the construction and needs a fresh argument for its
selection rule and release cutoff. Start with a finite pool enumerator for new
gadgets, validate every small case exhaustively, and then compare the actual
Script behavior on public synthetic fixtures. The existing five-pin study in
[`parameter_frontier.md`](../pqsb_01/parameter_frontier.md) gives a reproducible
baseline for that search.

## Screening the 128-bit relay objective

Let `alpha` be the classical bound for a fresh forgery query in the declared
one-disclosure model, and let `theta` be the honest success probability of a
candidate. Define `b=-log2(alpha)` and `A=log2(theta/alpha)`. For independent
trials the expected work is `W=1/theta`, hence

\[
\log_2 W=b-A.
\]

This identity describes those probabilities. Holding `A` fixed while changing
`b` gives a screening calculation; a proposed construction still needs its own
probabilities and enforceable Script rules. The complete security statement
also has commitment and nonce terms, and the exact relaxed-predicate bound can
change which term dominates at tighter lengths.

The announcement's 88-bit, arrangement-cutoff-one row has a rounded effective
gap of `88-36.73=51.27` bits. A hypothetical row retaining that gap at 128 bits
would require about `2^76.73` trials. Using the borrowed 4.05-billion-candidate
rate projects about 981,000 years of search. This is conditional arithmetic for
one fixed gap. It makes the scale of the construction work visible without
imposing a universal limit on no-soft-fork schemes.

With the same borrowed rate, a 60-second budget permits about `2^37.82` trials.
Reaching 128 bits at that expected-work budget asks for an advantage of about
90.18 bits, roughly 38.91 bits beyond the announced row. Two hours permit about
`2^44.73` trials and ask for an advantage near 83.27 bits. A factor-two kernel
improvement contributes one bit in this fixed-gap calculation.

The screen suggests bounded research questions: how many useful selections can
a pin gadget bind per operation, how much arrangement ambiguity remains after
disclosure, and whether a new source of independent signer choices survives
SegWit's transaction-digest rules. Any proposal to multiply independent
acceptance probabilities must establish that independence under the disclosed
witness and the adaptive query model. Faster measurements can guide the budget;
the extra advantage needs a construction and proof.

## Reproduce the arithmetic

From the repository root:

```sh
python3 -m unittest discover -s research/pq_gpu_04 -p 'test_frontier_model.py' -v
python3 research/pq_gpu_04/frontier_model.py --output /tmp/pq-gpu-04-frontier.json
```

The default rate is explicitly labeled as the reported upstream RTX 5090
locktime rate. The output contains source identifiers, the exact-model rows,
announced projections, geometric completion probabilities, and the fixed-gap
screen. It has an empty array for measured GPU results. A local measurement can
be passed with `--candidates-per-second` and a `--rate-label` describing its
receipt and nonce representation. Projection scope stays visible in the output.
