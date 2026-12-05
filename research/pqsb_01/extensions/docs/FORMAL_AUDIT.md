# PQSB-01C/D continuation: legacy boundary arithmetic

Review date: 5 December 2026, Asia/Taipei.

The new result is a kernel-checked lemma for the retained-signature boundary in Legacy PQSB. It covers every finite selector count under the stated recurrence and guards. An independent Python runner also exhausts 131,070 extraction patterns and checks 168 fixed-depth equalities across all seven published Legacy parameter sets.

## Evidence provenance

Espresso source is pinned to [`944bc932151ea61bfd4774b6855a36a2b96b62bb`](https://github.com/EspressoSystems/PQSB/tree/944bc932151ea61bfd4774b6855a36a2b96b62bb).

The SatsHedgeZero branch `research/pqsb-01` already contained a completed proof audit and a SegWit selection checker. This task preserves those receipts and extends the Legacy proof work. The previous branch's `research/pqsb_01/formal_review.md` remains the detailed review of the two upstream proof projects.

| Evidence | Origin | Result |
| --- | --- | --- |
| Both upstream Lean projects built with pinned dependencies | Inherited receipt `receipts/formal_audit.json` | 50 axiom reports; each uses a subset of Lean's standard axioms |
| SegWit selection projection | Inherited receipt `receipts/selection_conformance.json` | 89,288 executions; 88 selected executions also checked with the Core-linked verifier |
| Pinned upstream source scan | Executed in this task | 87 files match their Git blobs; 78 Lean files contain 687 theorem declarations and zero flagged proof escapes after comments and strings are stripped |
| Legacy retained-boundary lemmas | Executed in this task | Lean 4.36.0 compiles the file; all four audited theorem dependency sets are `{propext, Quot.sound}` |
| Legacy extraction-pattern search | Executed in this task | Every Boolean pattern for 1 through 16 selectors, totaling 131,070 patterns |
| Production fixed fetches | Executed in this task | 168 equalities checked across seven parameter sets |
| Boundary checker regression suite | Executed in this task | Six tests pass |

The new receipts are `results/formal_source_review.json` and `results/formal_legacy_boundary.json`. Each inherited receipt has its SHA-256 and source commit recorded separately. The full upstream library builds retain their original execution provenance.

## The arithmetic result

Appendix D.3 keeps a previously checked signature immediately above the as-yet-unconsumed witness group. Write `t` for the number of selectors in the current slot. Let `r_j` count how many of the first `j` variable `ROLL` operations extracted an item from below that boundary.

The next fixed index fetch lies

\[
d_j=t-j-r_j
\]

places below the retained signature. A witness extraction increments `r_j` by one. Each step therefore reduces `d_j` by one or two.

`LegacyBoundary.lean` establishes the following implications.

| Lemma | Statement |
| --- | --- |
| `no_early_extraction` | If every fixed index fetch remains below the boundary, every extraction before the final selector is excluded |
| `first_crossing` | The first nonpositive index offset is exactly zero or minus one |
| `opening_fetch_below` | A positive index offset also puts the fixed opening fetch below the boundary |
| `accepted_boundary_has_no_extraction` | Combining the index guard with the final key guard excludes every witness extraction |

The terminal case matters. With an extraction only at the final selector, all index fetches stay in the witness region. The following fixed key fetches then reach the retained signature. Its DER prefix is `0x30`; a valid secp256k1 public-key encoding has a different prefix. The byte-level proof must connect that encoding fact to the final guard.

The central theorem receives the guards as hypotheses:

```lean
(index_guard : ∀ j, j < t → j + extracted delta j < t)
(last_key_guard : extracted delta t ≠ 1)
```

It concludes that `delta j = false` for every `j < t`. The index guard bounds the final extraction count by one. Rejecting the remaining count of one finishes the argument.

This proof closes the arithmetic step after establishing the Script guards. Proving the guards from an arbitrary accepting Bitcoin execution remains part of the full extraction theorem.

## Finite checks and controls

The Python checker independently evaluates the integer recurrence. It deliberately leaves hash equations and ECDSA checks unconstrained. Its domain consists of all Boolean extraction patterns, including multiple adversarial extractions in one slot.

Only the all-false pattern passes both guards for each selector count. For counts from 1 through 16, 16 patterns pass, 16 reach the final key rejection, and the other 131,038 hit an overlong index field. The first rejected index is always the retained signature or its immediate checked neighbor.

Two controls exercise the checker:

* Removing the index guard admits the pattern `[true, true]` in the abstract model.
* Removing the final key guard admits `[false, false, true]`.

The model also regenerates the seven upstream Legacy scripts and compares their fetch-depth constants with Appendix D's formulas. The 168 checked equalities cover every index and opening fetch. The size inequalities place those fixed fetches beyond the collected signature block for each displayed setting. It imports the upstream module through the existing `pinned_source.snapshot` helper: the complete extracted app is checked against Git blob hashes, local export rules are checked, and worktree Python caches are excluded.

The finite search establishes complete coverage of the stated pattern domain. Arbitrary witness byte strings, auxiliary hash collisions, signature validation and transaction serialization require their own semantic treatment.

## Assumptions that Lightninger must retain

The central upstream security games concern classical adaptive queries to finite random oracles. The quantum discussion in the paper estimates generic search costs; a proof with quantum oracle queries remains open. UI fields and API receipts should identify the published target as a *classical forgery target*.

`PQSB.scalar_selection_fixed` assumes injective selections, prefix eligibility and disclosure conditions. The auxiliary theorem assumes cardinalities and disjointness. These are premises to establish from accepted Script execution. The new arithmetic lemma supports that extraction work.

Legacy scalar selection can reach an auxiliary commitment. The paper explicitly admits an exceptional witness satisfying `SHA1(Sigma) = C_e`, then accounts for the relevant hash event in its security argument. Any future Script extraction theorem must preserve this branch. A statement that every accepted scalar check selects a scalar-list commitment would be too strong.

The `CurveData` object abstracts the group and coordinate fibers. The specialization receives the relevant secp256k1 facts as hypotheses. Its bounds do not assume discrete-log hardness, while the connection to the executable curve verifier still needs a concrete implementation relation.

The commitment theorem handles plain commitments. Pin tags and the Legacy auxiliary chains need a corresponding disclosure reduction. The generic construction theorem also expects a search simulator with its stated domination factor. The paper lists unfinished composition work for overlapping auxiliary subset searches.

The paper uses a fresh uniform 256-bit nonce carried in an `OP_RETURN` output. Espresso's pinned app searches sequence and locktime fields. The inherited PQSB-01 code adds `nonce_reference.py`, which commits the fresh nonce in transaction outputs. Sol should preserve that route while wiring the signer, together with the nonce-binding tests already in the branch.

The inherited audit already records the disagreement between older prose in `docs/security.md` and the available Lean artifacts. Source files, exact theorem types and the proof-scope receipt govern integration claims.

## Work needed for full Legacy extraction

The next Lean module should define stack entries with identity and byte contents. It needs the exact script fragment for each selector, a trace relation for `PICK` and `ROLL`, and an invariant that identifies the collected block and retained checked fields.

Once those objects exist, prove that fixed fetches preserve the collected block. Strict DER checks force each successful selector to add a nonempty signature. The retained fields then give the index and key guards used here. The remaining branch identifies a surviving auxiliary dummy and its adjacent commitment, allowing the proof to recover distinct selected entries.

The resulting extraction theorem must also recover which witness bytes reached each ECDSA call and which raw encodings `FindAndDelete` removed. A final composition step connects that trace to the mathematical relation and includes the auxiliary-commitment exception.

## Reproduce the new result

From the continuation bundle root:

```bash
python3 formal/legacy_boundary.py \
  --source /path/to/PQSB-at-944bc932 \
  --research /path/to/SatsHedgeZero/research/pqsb_01 \
  --lean /path/to/lean-4.36.0/bin/lean \
  --receipt results/formal_legacy_boundary.json

python3 -m unittest discover -s tests -p test_selection_model.py -v
```

The `--research` argument defaults to the parent research kit when the files live in `research/pqsb_01/extensions/formal`. The proof imports Lean's standard `Init` module and uses `omega`. Mathlib and VCVio are unnecessary for this arithmetic continuation. The runner fails if the compiler version differs, the compile reports a warning or error, an unexpected axiom appears, the expected four theorem reports are missing, or a finite check disagrees with its specification.
