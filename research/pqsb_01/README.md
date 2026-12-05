# PQSB-01: Bitcoin authorization experiments

This folder turns Espresso Systems' PQSB paper into a reproducible experiment for SatsHedgeZero and Lightninger. It includes a signer that samples a fresh 256-bit `OP_RETURN` nonce, CPU/CUDA code for the same search, a custody lifecycle, a parameter search, and an audit of the accompanying Lean developments.

The upstream source is fixed at [`944bc932151ea61bfd4774b6855a36a2b96b62bb`](https://github.com/EspressoSystems/PQSB/tree/944bc932151ea61bfd4774b6855a36a2b96b62bb). Experiments execute an extracted Git tree whose file set and blob hashes are checked against that commit. Local export attributes, modified worktree files, and Python bytecode cannot substitute for the recorded source.

## Lightninger handoff

The continuation in [HANDOFF.md](HANDOFF.md) adds durable transaction delivery, recovery after an ambiguous broadcast, block-hash reorg tracking, a real CPFP child, and a second reserve spend after restoring fresh key material. It also adds the conditional Legacy boundary proof, shared-budget reserve analysis, host transport measurements and an exact integer tensor SHA256d probe. [SOL_PROMPT.md](SOL_PROMPT.md) specifies the venue, Rust, SDK and UI integration against the inspected Lightninger tree.

The original evidence below retains its execution provenance. Fresh observations and their limits appear in the handoff; the continuation includes 107 local unit tests across the original and added suites.

## What ran

The committed JSON receipts describe the machine and inputs used for each observation. Replaying a command makes a fresh receipt; timing and signature-search length will vary.

| Work | Evidence |
| --- | --- |
| Full 124-bit legacy spend on CPU | [`legacy124_cpu.json`](receipts/legacy124_cpu.json): 527,039,699 trials, 39.2 seconds inside the solver, Core consensus acceptance and private regtest block inclusion. Default mempool policy rejects the nonstandard funding and spend. This uses the upstream locktime/sequence nonce. |
| 256-bit nonce reference | [`nonce_reference.json`](receipts/nonce_reference.json): three level-64 spends with fresh OS-generated nonces, full BIP143 parity, consensus checks, default mempool acceptance and private mining. Each run uses a fresh lock. |
| Compiled nonce search | [`nonce_accelerated_cpu.json`](receipts/nonce_accelerated_cpu.json): the same experiment through the CPU build of `nonce_search.cu`, including full host verification of kernel candidates. |
| Independent kernel oracle | [`kernel_parity.json`](receipts/kernel_parity.json): 40,960 candidates, 322 positive gate candidates, 1,536 digest comparisons, zero disagreement with independent Python enumeration. Fixtures span one through four SHA-256 output blocks and up to ten positions. |
| Finite Script selection checks | [`selection_conformance.json`](receipts/selection_conformance.json): 89,288 witnesses across four small pool families, plus 88 checks through Bitcoin Core's consensus library. The independent specification agrees on every case. |
| Custody lifecycle | [`custody_tests.json`](receipts/custody_tests.json) and [`custody_demo.json`](receipts/custody_demo.json): one-use reservation, exact replay, counterparty exposure, crash recovery, rollback detection and fee planning. The demo receipt labels its synthetic artifacts. |
| Custody reserve rollover | [`custody_regtest.json`](receipts/custody_regtest.json): a real level-64 signature, verified and mined on private regtest, transfers 98,000 sats into a fresh independent PQSB reserve. One signer invocation; identical bytes reach the counterparty, broadcaster and reopened store. |
| Nonce and provenance review | [`nonce_review_tests.json`](receipts/nonce_review_tests.json): 18 checks, including a second native candidate corpus, repaired ECDSA cosignatures, template changes, hostile export attributes and overflowing job offsets. |
| Parameter search | [`parameter_frontier.json`](receipts/parameter_frontier.json) and [`parameter_frontier.csv`](receipts/parameter_frontier.csv): exact arithmetic over 2,927,980 canonical parameter points, reduced by monotonicity-based pruning to 42,504 evaluated points; 204 optimistic frontier entries. |
| Upstream replay | [`upstream_replay.json`](receipts/upstream_replay.json): 359 checks passed, zero skips, across the source tests, pin tests and scanner tests, with Core checks and private regtest demos. |
| Lean audit | [`formal_audit.json`](receipts/formal_audit.json): both projects compiled with Lean 4.36.0; all 50 selected theorem reports contain only subsets of `propext`, `Classical.choice` and `Quot.sound`. [`formal_review.md`](formal_review.md) records the remaining Script obligations. |
| CUDA compilation | [`cuda_compile.json`](receipts/cuda_compile.json): nvcc 13.1.80 compiled and linked the current kernel for `sm_120`, with zero register spills. GPU execution requires a run on the target card. |
| Complete local unit suite | [`local_tests.json`](receipts/local_tests.json): 70 tests passed, with zero failures, errors or skips, including the native kernel and real custody adapter checks. |

Level 64 is the upstream's real low-work setting. The resource layout remains the 79-commitment, nine-position, four-pin construction. Its security target and exact signature lengths appear in each receipt. These experiments do not measure signing at 80, 88 or 91 bits with the new nonce kernel.

The ordinary ECDSA cosignature is recomputed in the transaction-mutation controls. This removes its rejection as the reason a changed payment, nonce, sequence, locktime, input amount or outpoint fails. The tests then exercise the PQSB constraints on the changed transaction.

## The nonce change

The paper's signing game samples a uniform 256-bit nonce in a zero-value `OP_RETURN` output. Upstream's accelerated measurements vary locktime and sequence. The distinction affects both the freshness argument and the amount of work required for each trial.

`nonce_reference.py` freezes the transaction and calls `secrets.token_bytes(32)` for each trial. It caches SHA-256 states preceding `hashOutputs` in the BIP143 preimages. Each new nonce changes the serialized outputs, their double hash and the signature digests. Successful candidates are reconstructed and checked through upstream's unmodified `try_tx`, `items_ok`, witness builder and Script interpreter.

The implementation relies on the operating system CSPRNG to supply pseudorandom bytes. That is the concrete entropy assumption behind the uniform-sampling interface. The code has not received a machine-checked refinement proof.

`nonce_search.cu` takes explicit 32-byte samples. Both the CPU build and CUDA build use upstream's hash and modular-arithmetic routines. The kernel checks distance predicates and distinct gate openings; Python checks the pins, arrangement cutoff, full transaction hashes and final witness. Job buffers contain ephemeral scalar material and live in private temporary directories.

This direct sampling path moves 32 bytes per trial. The 80-bit layout's modeled `2^31.79` trials therefore require about 120 GB of sampled data. Hardware receipts distinguish CSPRNG generation, transfers, kernel execution, witness assembly and complete search. A future GPU CSPRNG design would need its own computational argument for substituting a seed-expanded stream for independent samples.

The nonce output adds 43 non-witness bytes to this transaction shape. The reference's P2WPKH payment spends observed here occupy 1,104 vB at level 64. Template size and selected witness encodings determine the exact size for another layout.

## Parameter results

The exact model reproduces the published settings and extends the search over the declared layout domain. `f` is the fraction of candidate arrangements retained by the signer. Empirical estimates of `f` affect the projected signing cost, while the enforced arrangement cutoff controls the modeled forgery probability.

| Layout | Classical target, bits | Expected nonce trials, log2 | Evidence |
| --- | ---: | ---: | --- |
| 79 commitments, 9 positions, 4 pins; first length 56 | 80.0931 | 31.7910 | Paper setting reproduced |
| Same pool; first length 55 | 88.0931 | 39.7910 | Paper setting reproduced |
| 110 commitments, 8 positions, 4 pins; first length 54 | 91.4150 | 42.6440 | Paper setting reproduced |
| 88 commitments, 8 positions, 6 pins; first length 55 | about 87 | about 37.79 | Newer upstream setting; exact bound lies slightly below 87 |
| 99 commitments, 8 positions, 5 pins; first length 55 | 85.4150 | 36.1119 | Additional parameter candidate, `f=0.9626` in 5,000 samples |
| Same five-pin pool; first length 54 | 93.4150 | 44.1119 | Additional parameter candidate with the same sampled `f` |

The five-pin script occupies 2,402 bytes and uses 201 counted operations. Its modeled signing advantage exceeds the four- and six-pin comparisons at some target ranges. These findings describe a parameter frontier under the paper's model. The frontier uses `f=1` as an optimistic envelope; individual candidates retain their sampling uncertainty. The code does not turn an optimistic envelope into a guaranteed achievable signing time.

Moving a shortened signature byte to an earlier position can reduce the exceptional term while preserving honest work. The upstream `(55,58,59,...)` 95-bit setting becomes `(54,59,59,...)` with a slightly tighter modeled bound. Rounded labels must not be used as strict minimum-security checks.

[`parameter_frontier.md`](parameter_frontier.md) derives the equations, resource conditions, pruning and uncertainty. It also contains a finite disclosure experiment: one key's permitted gate arrangements grow from 1 to 17, 130, 182 and 240 after successive disclosures, although each individual signing transcript met its one-use cutoff. The counts explain why the custody wrapper reserves the key before signing and replays the identical completed artifact.

## Custody and settlement

`custody.py` claims an independent fence before invoking a signer. A completed artifact is validated and cached before release. The first recipient is recorded before any signature bytes leave the wrapper. A retry retrieves the cached bytes; a fresh settlement or changed parent fee would require another signing decision and is rejected.

The supplied SQLite fence models an independently retained store. Restoring the fence and vault together defeats rollback detection. The integration contract therefore requires a durable recovery pin or a service outside the vault backup's rollback domain.

For a reserve UTXO, the intended flow is a single authorized spend into the next reserve or payment. A CPFP child can change the package fee while preserving the parent. A crash before a signed artifact is cached burns the key for new signing. This makes loss of availability visible instead of reopening uncertain one-time material.

`run_custody_regtest.py` executes that flow with Core 31.1 and the compiled consensus verifier. The adapter binds the commitment pool, funding outpoint and witness script, then requires the appended nonce output to be the sole change to the frozen unsigned transaction. It recounts the disclosed arrangements independently. The recorded 1,116-vB spend pays a 2,000-sat fee, reaches one confirmation and leaves 98,000 regtest sats in a fresh PQSB output. Restart replay returns the same signed bytes; attempts to change the parent fee or start another search are rejected before calling the signer.

An off-chain counterparty sees a presigned witness before its eventual broadcast. That exposure can last for the contract's lifetime. The paper's discussion of a short mempool attack window therefore needs a new analysis for presigned DLC settlements, timeouts and channel updates. Standard SegWit presets already use all 201 counted operations, which also constrains added timelocks and additional signers.

[`custody_design.md`](custody_design.md) connects the prototype to Lightninger and the existing SatsHedgeZero migration work, then develops the threshold, adaptor-signature, unilateral-exit and soft-fork questions. The migration crates were inspected in the separate local checkout at `d9c9738b84bf29f160159dc913bab60b83b730d2`; this folder is self-contained on the repository's `main` base at `c9f6e934c8194ad34aa30d41d6b9a2a271b5dd49`.

## Reproduce

The transaction experiments require Python 3.12+, a C++ compiler and Rust. The formal audit also requires Lean 4.36.0 on `PATH`. Use a private regtest node and the published source commit:

```bash
git clone https://github.com/EspressoSystems/PQSB.git /tmp/pqsb-upstream
git -C /tmp/pqsb-upstream checkout --detach 944bc932151ea61bfd4774b6855a36a2b96b62bb
export PQSB_SOURCE=/tmp/pqsb-upstream

cargo build --locked --release \
  --manifest-path "$PQSB_SOURCE/pqai-btc-everything/implementation-app/verifier/Cargo.toml"

export PQSB_NONCE_BINARY=/tmp/pqsb-nonce-review
PYTHONPATH=research/pqsb_01 python3 -c 'import os; from pathlib import Path; from run_accelerated import build; build(Path(os.environ["PQSB_SOURCE"]), "cpu", Path(os.environ["PQSB_NONCE_BINARY"]))'
python3 -m unittest discover -s research/pqsb_01 -p 'test_*.py' -v
python3 research/pqsb_01/parameter_frontier.py \
  --upstream "$PQSB_SOURCE" --output-dir /tmp/pqsb-receipts

python3 research/pqsb_01/run_reference.py \
  --source "$PQSB_SOURCE" --receipt /tmp/pqsb-receipts/reference.json \
  --level 64 --runs 3 \
  --bitcoind /path/to/bitcoin-31.1/bin/bitcoind \
  --verifier "$PQSB_SOURCE/pqai-btc-everything/implementation-app/verifier/target/release/qsb_verify"

python3 research/pqsb_01/run_accelerated.py \
  --source "$PQSB_SOURCE" --receipt /tmp/pqsb-receipts/cpu.json \
  --backend cpu --level 64 --runs 3 \
  --bitcoind /path/to/bitcoin-31.1/bin/bitcoind \
  --verifier "$PQSB_SOURCE/pqai-btc-everything/implementation-app/verifier/target/release/qsb_verify"

python3 research/pqsb_01/kernel_parity.py --source "$PQSB_SOURCE" \
  --count 8192 --receipt /tmp/pqsb-receipts/kernel.json

python3 research/pqsb_01/run_custody_regtest.py \
  --source "$PQSB_SOURCE" --receipt /tmp/pqsb-receipts/custody.json \
  --bitcoind /path/to/bitcoin-31.1/bin/bitcoind \
  --verifier "$PQSB_SOURCE/pqai-btc-everything/implementation-app/verifier/target/release/qsb_verify"
```

The native checks use `PQSB_NONCE_BINARY`, set by the commands above. CI compiles that binary first, then runs the complete suite. `run_upstream.py` builds an isolated source tree and includes the earlier snapshot's public transaction fixtures used by the scanner tests.

The formal runner checks both source projects, builds their pinned dependencies and prints selected theorem axioms:

```bash
python3 research/pqsb_01/formal_audit.py --source "$PQSB_SOURCE" \
  --receipt /tmp/pqsb-receipts/formal.json --require-build --timeout-seconds 1800
```

The formal runner builds on the pinned source directory's parent filesystem by default; `--build-parent` selects another location. The first local attempt exhausted a 4.9 GB temporary filesystem during Mathlib cache extraction; the failure receipt is retained. Allow space for the compiler and expanded dependency cache. `formal_review.md` explains the imported artifacts trusted by the build and the obligations that still require a full Bitcoin Script semantics.

The repository workflow [`shz-pqsb-01.yml`](../../.github/workflows/shz-pqsb-01.yml) runs CPU/regtest experiments and Lean builds in separate jobs. [`RTX5080.md`](RTX5080.md) contains the bounded Windows/WSL runbook.

## Reading the security claims

The reported 80/88/91/124-bit numbers describe classical forgery search under the paper's assumptions after one transcript is disclosed. Grover's algorithm changes the ideal search exponent to roughly half, with reversible hashing and circuit depth contributing substantial additional costs. The Lean developments verify classical games and algebraic/counting statements; the complete concrete quantum security argument requires further work.

The paper's approximately 150-bit at-rest discussion concerns hidden hash openings and its modeled multi-target loss. Every fallback spending path belongs in an application's threat model. A conventional curve-key path that remains sufficient to spend controls the output's behavior under curve-key recovery, regardless of an optional PQ path elsewhere.

The current deliverable supplies experiments, a custody contract and a route for evaluating the target hardware. Production channel authorization still requires a complete protocol for threshold control, repeated settlement states and unilateral exits.
