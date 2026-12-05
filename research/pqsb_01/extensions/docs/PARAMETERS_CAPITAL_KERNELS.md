# PQSB-01E/F/H: parameters, reserve exposure and accelerator work

This extension reuses the existing exact parameter search in `research/pqsb_01/parameter_frontier.py`. It adds an independently replayed comparison for every configured upstream level, an executable model of a shared attacker budget, and measurements of the host work around nonce batches. The tensor probe supplies an exact unsigned-integer SHA256d component that can run through NumPy or JAX.

The upstream source is pinned to [`944bc932151ea61bfd4774b6855a36a2b96b62bb`](https://github.com/EspressoSystems/PQSB/tree/944bc932151ea61bfd4774b6855a36a2b96b62bb). The comparison imports an extracted Git archive through the existing `pinned_source.snapshot` helper. That helper checks the extracted bytes against Git blob identities and rejects an existing `qsb2` import. Each receipt retains the archive provenance.

## Reproduce the extension

From the SatsHedgeZero repository root, with `PQSB_SOURCE` pointing to the pinned upstream checkout:

```bash
python3 -m unittest discover -s research/pqsb_01/extensions/tests \
  -p test_parameters_capital.py -v
python3 research/pqsb_01/extensions/analysis/capital_model.py \
  --research research/pqsb_01 --upstream "$PQSB_SOURCE" \
  --output-dir research/pqsb_01/extensions/results
python3 research/pqsb_01/extensions/analysis/nonce_transport_probe.py \
  --receipt research/pqsb_01/extensions/results/kernels_host_transport.json
python3 research/pqsb_01/extensions/analysis/tensor_sha_probe.py \
  --backend numpy --batch 2048 --repeats 3 \
  --receipt research/pqsb_01/extensions/results/kernels_tensor_numpy.json
```

The completed run passed 13 tests. Exhaustive small-budget comparisons check the attacker's allocation optimizer, including its fractional relaxation. Further checks cover amount conservation, saturation, fee rounding and the mean amount awaiting confirmation. The source comparison checked 18 probability terms and seven Legacy work vectors, producing 13 configured parameter rows.

## Parameters and the timing model

The existing search covers 2,927,980 canonical points and retains a 204-point optimistic frontier after 42,504 exact evaluations. Its scope and retained-fraction estimates remain in `parameter_frontier.md`. This extension checks all six configured SegWit settings and seven Legacy settings against the pinned source. It preserves exact numerators and denominators for the classical probability bound.

| Mode and named level | Classical target in the model | RTX 5090 seconds | M3 GPU seconds | Four x86 cores seconds |
|---|---:|---:|---:|---:|
| SegWit 80 | 80.093109187 | 0.916 | 72.423 | 88.077 |
| SegWit 87 | 86.999999889 | 58.585 | 4,634.162 | 5,635.845 |
| SegWit 88 | 88.093109136 | 234.385 | 18,540.186 | 22,547.685 |
| SegWit 95 | 94.999972513 | 14,997.749 | 1,186,345.390 | 1,442,776.341 |
| Legacy 124 | approximately 124 | 0.447 | 23.806 | 41.033 |
| Legacy 132 | approximately 132 | 9.365 | 741.896 | 1,188.923 |
| Legacy 140 | approximately 140 | 867.362 | 61,234.706 | 100,188.370 |

Every time in this table is a projection from rates reported by upstream. The receipt labels the nonce mode `upstream_locktime_sequence`. SegWit uses 4.05 billion, 51.2 million and 42.1 million trials per second respectively. Legacy uses the source's separate nonce and subset rates. Device setup and witness construction add work. Applying these rates to the new random 256-bit nonce path requires a separate measurement.

The earlier `parameter_frontier.py` table used 52 million trials per second for M3. The pinned [`estimates.py`](https://github.com/EspressoSystems/PQSB/blob/944bc932151ea61bfd4774b6855a36a2b96b62bb/pqai-btc-everything/implementation-app/qsb2/estimates.py) supplies 51.2 million. The new comparison uses 51.2 million throughout.

Rounded level names require care in policy. The named 87 and 95 levels fall below those exact integer thresholds because the bound includes an exceptional term. `alpha <= 2^-required_bits` can be checked with integer arithmetic using the stored fraction. The existing frontier already contains the paper's 91.415-bit setting and its strict-threshold comparisons.

The calculated search bounds assume the commitment properties, transaction-hash model and script-to-predicate link stated in the paper. `beta/2` in the receipt describes the exponent of generic Grover query search. A quantum resource claim also needs a reversible circuit, depth, error correction and a chosen attack window. Those resources remain outside this calculator.

## A reserve model with one attacker budget

Let an exposed output hold `v_i` satoshis and let a fresh classical forgery test against that output succeed with probability at most `alpha_i`. With `q_i` target-specific evaluations assigned to each output, the model uses

\[
\sum_i q_i\le Q,\qquad
\Pr[\text{any theft}]\le\min\left(1,\sum_i q_i\alpha_i\right),
\]

\[
\mathbb E[\text{direct loss}]\le
\sum_i v_i\min(1,q_i\alpha_i).
\]

The word *target-specific* defines the unit of `Q`: one evaluation of one lock's forgery predicate. A hardware measurement has to determine how much computation that costs. Shared work between locks would change the mapping from machine time to this budget.

`worst_classical_bound` maximizes the expected-loss upper bound over a continuous allocation of `Q`. It orders outputs by `v_i alpha_i` and fills each until its probability bound reaches one. Fractional queries enlarge the feasible allocation set, which preserves an upper bound for an attacker issuing integer queries. The chance of any success has its own bound, `min(1, Q max_i alpha_i)`; the allocation maximizing expected loss can have a different objective.

Splitting equal-security reserves reduces the value available after one successful forgery. The global probability bound stays the same when the shared trial budget stays fixed. The following example uses a 100 BTC reserve, the SegWit-80 model, 600 seconds of exposure, and a hypothetical global rate of `10^18` target-specific trials per second. That rate is an explicit scenario input. It is unrelated to an observed Bitcoin mining hashrate.

| Outputs | Largest output | Upper bound on any theft | Upper bound on expected direct loss | Model fees to fund and withdraw all outputs |
|---:|---:|---:|---:|---:|
| 1 | 100 BTC | 0.000465289 | 0.046528916 BTC | 0.00006125 BTC |
| 10 | 10 BTC | 0.000465289 | 0.004652892 BTC | 0.0006125 BTC |
| 100 | 1 BTC | 0.000465289 | 0.000465289 BTC | 0.006125 BTC |
| 1,000 | 0.1 BTC | 0.000465289 | 0.000046529 BTC | 0.06125 BTC |

Fees assume 5 sat/vB, a separate 122-vB funding transaction per P2WSH vault, and a conservative 1,103-vB full withdrawal to P2WPKH with the 32-byte nonce output. Batched funding shares transaction overhead. A withdrawal that creates change requires a new vault and a larger transaction. The model counts direct theft; price shocks, correlated operational failures and losses elsewhere in a settlement system require additional terms.

The exposure interval begins when a signature transcript becomes available to another party. A private presignature handed to a counterparty enters that interval. Confirmation time is a random variable, and a censored or reorganized transaction can remain exposed longer than an initial fee estimate assumes. A Lightninger receipt should therefore retain the release timestamp, the exact transaction bytes and each observed confirmation transition.

### Hash targets while reserves are idle

The paper's conservative classical commitment term is approximately `Q_H E 2^-159` for 160-bit commitments, where `E` counts all eligible targets and chain links. `rest_commitment_bound` uses the total across the wallet. At 1,000 counted targets per vault, the work exponent where this term reaches one falls from 149.03 for one vault to 139.07 for 1,000 vaults. This calculation illustrates the growth in public hash targets. It covers that term of the argument under the paper's assumptions.

### Signing capacity and reserve liquidity

At six withdrawals per hour, a mean value of 1 BTC and an assumed mean confirmation delay of 1,200 seconds, Little's law gives two outputs and 2 BTC awaiting confirmation on average. A mean signing time of 73 seconds gives one worker a modeled capacity of 49.32 withdrawals per hour. Its utilization at six per hour is 12.17%.

These are steady-state means. A service limit needs an arrival model and delay quantiles. The signing search has variable runtime, so an expected time alone cannot promise a withdrawal deadline. The fee and liquidity interfaces should accept measured distributions and report which horizon produced each bound.

The calculator supplies no attack-price threshold in BTC. Treating forgery work as lost mining revenue requires assumptions about reusable hardware, the costs of changing workloads and the attacker's objectives. An adversary can value disruption or positions in other markets, which changes that objective.

## Measured host work for random nonce batches

The current `accelerated_nonce.py` obtains 32 bytes from the operating-system CSPRNG per candidate, writes the nonce buffer to a temporary file, starts the solver, and reads its records. These steps sit around the GPU kernel. The current random-nonce path uses a computational assumption about the OS generator.

On this shared x86 Linux host, three repeats per batch gave:

| Batch trials | Nonce buffer | Median RNG trial rate | Median file roundtrip trial rate |
|---:|---:|---:|---:|
| 65,536 | 2 MiB | 11.77 million/s | 35.88 million/s |
| 262,144 | 8 MiB | 10.99 million/s | 36.65 million/s |
| 1,048,576 | 32 MiB | 8.40 million/s | 25.64 million/s |

The file measurement writes and immediately rereads through the page cache. It excludes durability. `kernels_host_transport.json` records each timing and its scope; the test compared every roundtrip buffer with its input.

SegWit-80 needs about `2^31.788` candidate trials under the repository's retained fraction `f=0.952`. At 32 bytes per trial, the expected nonce volume is **118.657 GB**. SegWit-88 raises it to **30.376 TB**. The volume can move in bounded batches, so it does not imply that much memory is needed at once.

For illustration, supplying a 4.05-billion-trial/s kernel with a 1-GB/s RNG, a 16-GB/s host/device transfer path, and an 8-GB/s file write/read path gives 156.65 seconds of summed stages at SegWit-80. A pipeline that overlapped those stages perfectly would still spend at least 118.66 seconds in its slowest stage. Those are scenario calculations. The 4.05-billion rate comes from the upstream locktime search and has yet to be measured for this kernel.

At the measured host RNG rate, the corresponding entropy-generation component would take roughly 315 to 441 seconds. That figure projects the host probe over the expected input volume; it makes no claim about an RTX 5080 or M4 signing run.

### Prefix caching and tensor lanes

The fixed-prefix SHA256d probe matched **98,304** digests against direct `hashlib` calls. A 9,984-byte fixed prefix gave a 14.25-times ratio between direct hashing and a copied prefix state in this Python microbenchmark. The upstream solvers already cache prefix states, so this ratio identifies reusable work in the primitive.

The added `tensor_sha_probe.py` expresses both SHA-256 compressions using `uint32` arrays across independent candidate lanes. NumPy execution checked **2,048 lanes**, including all-zero and all-`ff` inputs, against `hashlib`. It measured about **173,220 SHA256d operations per second** for 32-byte messages at that batch size. This measures a component and includes the Python/NumPy execution path. BIP143 processing, scalar windows and pins are outside the probe.

The JAX option can compile the same unsigned-integer operations for an attached TPU. It separates the first call, warm execution, placement and readback; each timed JAX result calls `block_until_ready`. JAX's [benchmarking guidance](https://docs.jax.dev/en/latest/faq.html#benchmarking-jax-code) describes the need to wait for asynchronously dispatched work. Device parity and speed remain measurements for that host.

## Accelerator experiments that the current code supports

| Host | Runnable now on that host | What a new receipt would establish |
|---|---|---|
| RTX 5080 under WSL2 | Existing `run_accelerated.py --backend cuda` and `RTX5080.md` | CUDA device execution of the random-nonce kernel, full signing checks and stage timings |
| Mac M4 CPU | Existing `run_accelerated.py --backend cpu` | Random-nonce CPU path on that Mac; compiler and output parity |
| Mac M4 GPU | Existing `run_upstream.py`, whose build script selects Metal on Apple silicon | Upstream locktime/sequence Metal behavior and hardware-specific rate |
| TPU through JAX | Added `tensor_sha_probe.py --backend jax --require-platform tpu` | Exact integer SHA256d component parity and warmed device throughput |

The new random-nonce wrapper currently has CPU and CUDA backends. Its Metal port requires a matching `NonceJob` layout, buffer binding and kernel implementation. The upstream Metal baseline provides a host reference for that work. A TPU signer additionally needs the BIP143 suffixes, modular arithmetic and gate filter; the component probe supplies a bounded first measurement.

Use these commands from the repository root after setting `PQSB_SOURCE`, `PQSB_CORE_BIN` and `PQSB_VERIFIER` to the reviewed source and local test binaries:

```bash
python3 research/pqsb_01/run_upstream.py \
  --source "$PQSB_SOURCE" --bitcoind "$PQSB_CORE_BIN/bitcoind" \
  --verifier "$PQSB_VERIFIER" \
  --receipt research/pqsb_01/local-receipts/m4-upstream-metal.json

python3 research/pqsb_01/run_accelerated.py \
  --source "$PQSB_SOURCE" --backend cpu --level 64 --runs 5 \
  --batch 65536 --max-trials 2000000 --timeout-seconds 120 \
  --bitcoind "$PQSB_CORE_BIN/bitcoind" --verifier "$PQSB_VERIFIER" \
  --receipt research/pqsb_01/local-receipts/m4-random-nonce-cpu.json

python3 research/pqsb_01/extensions/analysis/tensor_sha_probe.py \
  --backend jax --require-platform tpu --batch 65536 --repeats 5 \
  --receipt research/pqsb_01/local-receipts/tpu-sha-component.json
```

`run_upstream.py` reports which binaries it built and tests every solver it finds. Its aggregate wall time includes several steps; obtain an isolated Metal timing from a reviewed snapshot before using it as a signing service estimate. The TPU command verifies the selected platform and raises an error if it would run elsewhere. Provisioning paid compute remains a separate user action.

## Implementation work supported by the measurements

1. Keep the native solver alive across batches, retaining a reviewed job and allocated device buffers. The transport probe gives a baseline for removing temporary-file roundtrips. Exact request IDs, lengths and bounded output buffers belong in the protocol.
2. Fill one host buffer while a previous batch runs. Record RNG time and the queue depth separately. CPU-generated randomness preserves the present sampler interface, while a proposed device generator needs its own algorithm pin and assumption.
3. Replace byte-at-a-time insertion with validated word masks for each supported nonce offset. `nonce_search.cu` currently uses indexed local arrays for output and BIP143 suffix blocks. Its existing parity fixtures cover offset and block boundaries and can check this rewrite.
4. Specialize the number of output blocks and digest contexts after the job layout has been validated. Compare complete accepted candidate sets before retaining a faster build. Buffer overflow must keep returning failure.
5. On M4, reuse shared buffers and measure dispatch costs before changing run sizes. The entropy volume remains 32 bytes per trial even with shared memory.
6. For TPU, start from `uint32` bitwise lanes. SHA-256 uses rotations, Boolean functions and additions modulo `2^32`; a matrix representation needs an exact treatment of carries and a measured compiler lowering. The [Pallas TPU documentation](https://docs.jax.dev/en/latest/pallas/tpu/details.html) supplies the relevant layout and memory model for a later kernel.

These changes can be benchmarked independently of reserve custody. Any improvement that changes the nonce distribution, released transcript or acceptance cutoff must also update the corresponding security model.
