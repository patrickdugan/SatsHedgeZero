# PQSB-01C/D: proof review and Script conformance

Review date: 5 December 2026, Asia/Taipei.

Source: Espresso Systems PQSB at [`944bc932151ea61bfd4774b6855a36a2b96b62bb`](https://github.com/EspressoSystems/PQSB/tree/944bc932151ea61bfd4774b6855a36a2b96b62bb).

## Executed evidence

Both pinned Lean developments compiled locally with **Lean 4.36.0**. The axiom audit produced **50 reports**, covering 14 counting/algebra declarations and the 36 declarations in the framework's `Audit.lean`. Each report contained a subset of `propext`, `Classical.choice`, and `Quot.sound`. Both dependency manifests stayed byte-identical. The commands, outputs and axiom sets are recorded in [`receipts/formal_audit.json`](receipts/formal_audit.json).

| Development | Library build | Audited declarations | Unexpected axioms |
| --- | --- | ---: | ---: |
| `pqsb-lean` | Passed | 14 | 0 |
| `Paper/introspection-lean` | Passed | 36 | 0 |

`formal_audit.py` checks the 87 formal project files against their pinned Git objects. Before compilation it also verifies the complete extracted archive's file set and every Git blob hash. These checks catch local `export-ignore` and `export-subst` rules that can change `git archive` output while leaving the commit unchanged. The source scan covers 78 Lean files and removes nested comments and strings before checking for proof placeholders and unsafe escape hatches. Its result is recorded separately from compilation and axiom inspection.

The compiler came from the [official Lean 4.36.0 Linux release](https://releases.lean-lang.org/lean4/v4.36.0/lean-4.36.0-linux.tar.zst). The observed release SHA-256 is `2b7ab1ed8b92d2e6abfaf41344823b510064dbc9c0260cac73eb496ab2dea6eb`; the binary hash and exact version appear in [`receipts/lean_toolchain.json`](receipts/lean_toolchain.json). Mathlib dependencies used the pinned package's compiled-artifact cache. The build therefore trusts those imported artifacts along with the compiler and kernel. The PQSB source libraries themselves were compiled in fresh isolated directories.

`selection_conformance.py` compared an independent pool specification with the bytecode produced by upstream `script_of(..., gates=False)`. Its four finite witness families produced **89,288 test executions**, with zero differences. Twelve controls reversed the order of the script's commitments; every control changed the expected result. A sample of 24 accepting and 64 rejecting executions also agreed with the compiled `bitcoinconsensus` verifier. Full counters, domains, source identity and the verifier's SHA-256 appear in [`receipts/selection_conformance.json`](receipts/selection_conformance.json).

The finite checks cover the stack operations that select commitments and consume pin neighbours. Openings use fixed public bytes and the fixture checks that its commitments and tags are distinct. Every opening identity can be repeated in the witness, and supplied tags include the tags of gate openings and an unrelated value. Negative indices and indices beyond the pool are included. The largest family also mutates each index of each accepted canonical witness.

| Pool entries | Gates | Pins | Executions | Accepting executions | Index coverage |
| ---: | ---: | ---: | ---: | ---: | --- |
| 3 | 1 | 1 | 84 | 2 | Every tuple in the stated finite range |
| 4 | 2 | 1 | 5,120 | 6 | Every tuple in the stated finite range |
| 5 | 2 | 2 | 72,900 | 4 | Every tuple in the stated finite range |
| 6 | 3 | 2 | 11,184 | 80 | Canonical tuples and all single-index mutations of accepts |

Accepting execution counts include repetitions introduced by the mutation loop. This evidence concerns the generated selection projection. A complete extraction theorem must also handle arbitrary stack byte strings, witness lengths, the ECDSA blocks and their digest semantics.

With `gates=False`, the generator omits each gate's `T/A/B` fields and the ordinary cosignature. The production selector computes depths within a larger initial stack. Checking that full witness layout remains part of the extraction work.

The first build attempt exhausted the 4.9 GB `/tmp` filesystem while expanding Mathlib's cache. Its failure remains in [`receipts/formal_audit_tmpfs_failure.json`](receipts/formal_audit_tmpfs_failure.json). Moving the build to the workspace allowed both projects to finish. The runner now defaults to the pinned source directory's parent filesystem, shares identical pinned dependencies between projects and accepts `--build-parent` for another location. The successful final replay reused locally retained dependencies, after checking their Git revisions and tracked-file cleanliness.

## What the formal statements establish

The repository contains two developments. [`Paper/introspection-lean`](https://github.com/EspressoSystems/PQSB/tree/944bc932151ea61bfd4774b6855a36a2b96b62bb/Paper/introspection-lean) formalizes games using VCVio. Its manifest pins VCVio to `341b29d92a73002b3593a9ef34f0ad1cbd6126d1`. Both projects pin Mathlib to `fc4f59e577feb1a4956671bc04ac18aaaf8cd842` and Lean to 4.36.0. The algebra and counting development lives in [`pqsb-lean`](https://github.com/EspressoSystems/PQSB/tree/944bc932151ea61bfd4774b6855a36a2b96b62bb/pqsb-lean).

| Assertion | Declaration or file | Scope of the assertion |
| --- | --- | --- |
| One round of introspection signing | `Introspection.theorem_five` | Classical adversary, finite domains, bounded signing attempts and at most one signing request |
| Signing with fresh nonce retries | `Introspection.Retry.corollary_one`, `corollary_one_expected`, `corollary_one_uniform` | Every finite cap; the uniform result bounds the expression independently of the cap |
| Commit-and-reveal base signature | `Introspection.Malleable.CommitReveal.advantage_le_of_injective`, `advantage_le_add_collision` | Plain commitments, with explicit guessing and collision terms |
| General Script construction | `Introspection.Script.Construction.unforgeable` | An abstract construction satisfying `ForgerBound` and `Simulatable`, with a finite retry cap |
| Distance acceptance set | `PQSB.card_accSet`, `PQSB.theta_alpha` | Finite cardinalities under the stated separation and field assumptions |
| Four ECDSA equations | `PQSB.signer_correct`, `PQSB.distPred_of_ECV_fixed_r` | Abstract curve data, fixed first signature component in the latter implication |
| Extra acceptance from arbitrary short signature components | `PQSB.lemma1_secp` | Conditional curve data and authentic committed opening; arbitrary other hash-type digests are quantified |
| Adjacent gates sharing digests | `PQSB.shared_bound`, `PQSB.relaxed_alpha_pinned` | Counts exceptional cases explicitly; accepts a supplied set of allowed arrangements |
| Legacy entry selection | `PQSB.scalar_selection_fixed`, `PQSB.aux_selection_fixed` | Assumes the selection, eligibility and disclosure conditions established by Script extraction |
| Legacy search bound | `PQSB.legacy_search_bound` | Random-oracle search after fixing disclosed entries |
| Pin selection and arrangement counts | `PQSB.card_picks_isSome`, `PQSB.arrangementCount_eq` | Abstract index pools |
| Numerical target values | `PQSB.legacy_target_124`, `PQSB.segwit_forgery_88`, `PQSB.segwit_forgery_91` | Exact numerical inequalities and the corresponding conditional forgery bounds |
| Resource arithmetic | `PQSB.pinOps_le_iff` and the resource files | Arithmetic of the supplied formulas |

The source maps and hypotheses are documented in the pinned [framework README](https://github.com/EspressoSystems/PQSB/blob/944bc932151ea61bfd4774b6855a36a2b96b62bb/Paper/introspection-lean/README.md) and [counting README](https://github.com/EspressoSystems/PQSB/blob/944bc932151ea61bfd4774b6855a36a2b96b62bb/pqsb-lean/README.md). The audit runner prints axiom dependencies for 14 central counting/algebra declarations and the upstream framework's audit file. The permitted axiom set is `propext`, `Classical.choice`, and `Quot.sound`. It also checks how many axiom reports were produced so an empty output cannot pass the audit.

## The boundary between a theorem and deployed authorization

The generic Script theorem has the following form, using the source's notation:

\[
\operatorname{Adv}\leq
\Gamma\operatorname{Adv}_{\rm base}(B_1)
+\operatorname{Adv}_{\rm base}(B_2)
+\frac{Q_cT+T(T-1)/2}{|R|}
+(Q_c+1)\alpha.
\]

`B_2` covers a signer that returns failure after exhausting its cap. `ForgerBound α` and `Simulatable sim Γ` enter as hypotheses. The implementation still needs a concrete instance that discharges both and connects the resulting verifier to Bitcoin's execution rules. The exact statement is in [`Introspection/Script/Main.lean`](https://github.com/EspressoSystems/PQSB/blob/944bc932151ea61bfd4774b6855a36a2b96b62bb/Paper/introspection-lean/Introspection/Script/Main.lean).

Several boundaries matter for that instance:

- `CurveData` assumes an additive group, a scalar module, a generator and bounds on the fibers of the x-coordinate map. The secp256k1 specialization further receives the group-order primality and the equality of the chosen half-generator x-coordinate to `secpR` as hypotheses. Checking the numerical inequalities leaves those curve facts as inputs. See [`ECDSA.lean`](https://github.com/EspressoSystems/PQSB/blob/944bc932151ea61bfd4774b6855a36a2b96b62bb/pqsb-lean/PQSB/ECDSA.lean) and [`Params.lean`](https://github.com/EspressoSystems/PQSB/blob/944bc932151ea61bfd4774b6855a36a2b96b62bb/pqsb-lean/PQSB/Params.lean).
- The base commitment proof covers plain commitments. SegWit pins expose an intermediate SHA-256 tag, and legacy selection uses hash chains. Their concrete disclosure rules need a matching base security reduction.
- The games use finite classical random-oracle interfaces. Quantum query access, reversible circuit costs and the economic comparison to mining require their own analyses.
- The published code varies locktime and sequence during search. The paper's proof uses a fresh uniform 256-bit nonce at each round. An adapter must carry that value in a transaction output and commit every relevant canonical digest to it.
- The 79-entry lock's signer applies an arrangement cutoff. The quoted retained fraction is sampled; the security bound itself conditions on the signer enforcing the cutoff. A new layout requires an implemented cutoff check and its own evidence.
- Reusing auxiliary subsets across legacy slots affects the signing distribution and simulator argument. The paper estimates a correction and lists its composition as unfinished. This concerns the route from concrete search to the generic theorem; the successful disclosed subsets have their separate disjointness conditions.

These boundaries follow the paper's [formalization appendix](https://github.com/EspressoSystems/PQSB/blob/944bc932151ea61bfd4774b6855a36a2b96b62bb/Paper/introspection-pqsb.tex). A theorem can have only Lean's standard axioms while still requiring substantial hypotheses about the cryptographic object it models.

## Completing Script extraction

The following obligations define a concrete continuation of PQSB-01D.

| Obligation | Inputs to model | Result required |
| --- | --- | --- |
| SegWit original-pool invariant | Arbitrary initial stack, exact generated script, stack-item identity | Every accepted selection and pin consumes a distinct original commitment |
| SegWit group recovery | Clean-stack rule and the generated fetch depths | The accepted witness has the expected groups and the same opening reaches its hash check and ECDSA gate |
| Byte-level signatures | Strict DER, public-key encodings, signature-hash byte and size constraints | Accepted bytes imply the relaxed mathematical ECDSA predicate |
| Transaction hashing | BIP143 serialization and `CODESEPARATOR` positions | Every gate's digest equals the digest assigned to its abstract challenge |
| Legacy extraction | `ROLL`, `PICK`, `MIN`, multisig ordering, `FindAndDelete`, retained checked fields | An accepted execution yields either ordinary admissible selections or the paper's explicit auxiliary-commitment preimage case |
| Base disclosure relation | Authentic openings, pin tags and chain depth | Concrete variants fit the base scheme's `mall` relation |
| Construction composition | Extraction, base bound, simulator domination, per-label count and nonce sampler | One end-to-end theorem for a specific parameter set |

The finite checker here targets the first row within its stated domains. Its source of expected results is `pool_spec`, which takes explicit supplied indices and deletes entries from a Python list. The upstream code independently computes stack depths and emits bytecode; upstream `model.run` executes that bytecode. Selected witnesses then pass through the separate Core-linked implementation.

The upstream interpreter itself accepts only `SIGHASH_ALL` in its ECDSA helper. The mathematical relaxed predicate quantifies other hash-type digests. Consequently, full transaction validation should use Bitcoin Core or its consensus library when testing that part of the theorem boundary. See [`qsb2/model.py`](https://github.com/EspressoSystems/PQSB/blob/944bc932151ea61bfd4774b6855a36a2b96b62bb/pqai-btc-everything/implementation-app/qsb2/model.py).

## Reproduce

From the SatsHedgeZero repository root:

```bash
python3 research/pqsb_01/formal_audit.py \
  --source /path/to/pinned/PQSB \
  --build --require-build --timeout-seconds 1800 \
  --receipt /tmp/pqsb-formal-audit.json

python3 research/pqsb_01/selection_conformance.py \
  --source /path/to/pinned/PQSB \
  --core-verifier /path/to/pinned/PQSB/pqai-btc-everything/implementation-app/verifier/target/release/qsb_verify \
  --receipt /tmp/pqsb-selection-conformance.json
```

`--require-build` exits unsuccessfully when the toolchain, dependencies, compilation or axiom inspection fails. Each fresh build preserves the pinned manifests. Allow space for the compiler and expanded Mathlib cache; the local toolchain occupied about 3.1 GB, and the retained dependency directory about 7.6 GB. `--dependency-cache /path/to/packages` can reuse a prior download after the runner checks the revisions and tracked files. The selection checker emits its exact finite domains, and a disagreement causes failure.
