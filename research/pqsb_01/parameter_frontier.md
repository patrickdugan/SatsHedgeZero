# PQSB-01E: SegWit parameter search and disclosure accounting

The independent calculator reproduces the paper's 80.09-, 88.09-, and 91.42-bit SegWit parameter choices. It also reproduces the current repository's levels named 87 and 95. Every probability is stored as an exact rational number. Logs and hardware times serve as display values.

This study uses EspressoSystems/PQSB commit [`944bc932151ea61bfd4774b6855a36a2b96b62bb`](https://github.com/EspressoSystems/PQSB/tree/944bc932151ea61bfd4774b6855a36a2b96b62bb). Its mathematical inputs come from [the paper's SegWit and relaxed-predicate sections](https://github.com/EspressoSystems/PQSB/blob/944bc932151ea61bfd4774b6855a36a2b96b62bb/Paper/introspection-pqsb.tex), with a separate comparison against [`predicate.py`](https://github.com/EspressoSystems/PQSB/blob/944bc932151ea61bfd4774b6855a36a2b96b62bb/pqai-btc-everything/implementation-app/qsb2/predicate.py) and [`p2wsh_pins.py`](https://github.com/EspressoSystems/PQSB/blob/944bc932151ea61bfd4774b6855a36a2b96b62bb/pqai-btc-everything/implementation-app/qsb2/p2wsh_pins.py).

## Reproduce the result

From this directory:

```sh
python3 -m unittest test_parameter_frontier -v
python3 parameter_frontier.py --upstream /path/to/PQSB-upstream --samples 5000
```

The second command checks the upstream commit before importing public parameter code. Omitting `--upstream` leaves the calculator independent of that checkout. The generated receipt then records that the source comparison was omitted. The program writes `receipts/parameter_frontier.json` and `receipts/parameter_frontier.csv`.

The checked run passed 16 tests. The finite pool tests enumerate every gate order for their declared small pools, compare the number of valid selections with the closed formula, and count all arrangements of each released selection. Additional checks cover strict DER partitions, resource limits, the effect of moving a length constraint between positions, and repeated disclosure. The upstream comparison checks 18 probability values, resources and work for eight parameter vectors, and 500 arrangement counts.

## Reproduced published parameters

Here `h` counts gate positions, `N` counts commitments, `c` counts pins, and `mu=(h-c)!` is the permitted number of arrangements. `f` is the fraction of signer's solutions that meet that arrangement limit. The first three rows use the paper's estimates for `f`; the final rows use the repository's `KEPT` values.

| Parameter source | N / h / c | Lengths of T | Classical target | log2 expected trials | f used | Script bytes |
|---|---|---|---:|---:|---:|---:|
| Paper 80 | 79 / 9 / 4 | 56, eight at 59 | 80.093109187 | 31.791042657 | 0.950 | 1,985 |
| Paper 88 | 79 / 9 / 4 | 55, eight at 59 | 88.093109136 | 39.791042657 | 0.950 | 1,985 |
| Paper 91 | 110 / 8 / 4 | 54, seven at 59 | 91.415037488 | 42.644007720 | 0.980 | 2,629 |
| Upstream 87 | 88 / 8 / 6 | 55, seven at 59 | 86.999999889 | 37.787733138 | 0.947 | 2,176 |
| Upstream 95 | 88 / 8 / 6 | 55, 58, six at 59 | 94.999972513 | 45.787733138 | 0.947 | 2,176 |

All rows consume 201 counted operations. The small deviations below 87 and 95 come from the additive exceptional-predicate term. A configuration that requires an exact integer threshold should compare the rational bound with `2^-target`; the level's rounded name loses that detail.

At the upstream reported RTX 5090 throughput of 4.05 billion nonce candidates per second, the rows project to 0.917 seconds, 234.9 seconds, 1,697 seconds, 58.6 seconds, and 14,998 seconds. These are throughput projections. This calculation provides no RTX 5080 measurement, and its JSON field for that rate is `null`. Transferring a candidate rate between layouts or nonce representations requires measurement.

The resource calculator reserves 73 bytes for the ordinary ECDSA signature and 60 for each committed opening. This gives a conservative witness-size upper bound. A uniform 32-byte nonce in an `OP_RETURN` output adds 43 transaction bytes, all in the base serialization, so it adds 43 vbytes. For the paper's 88-bit layout, a one-input, one-P2WPKH-output spend has an upper bound of 1,060 vbytes before that output and 1,103 afterward. The equivalent bounds for the 91-bit layout are 1,173 and 1,216 vbytes.

## What the search covers

The declared domain contains seven through ten positions, one through six pins, at most 127 commitments, and signature lengths from 54 through 59 bytes. The release cutoff stays at `(h-c)!`. The search includes every resource-feasible pool size in that domain and every nondecreasing length vector. It accounts for 2,927,980 canonical parameter points.

For fixed positions, pins, and lengths, increasing `N` increases every positive factor of the signer's selection count. The forger's stated bound has no `N` term. Under the optimistic assumption `f=1`, all smaller feasible values of `N` are dominated by the largest. Applying that exact observation leaves 42,504 evaluations and 204 Pareto points. The optimization compares exact fractions, so very close exceptional terms retain their order.

The output is an optimistic envelope. Empirical `f` varies with the pool layout. Some smaller pools could change their position after that fraction is measured. Every frontier row records its use of `f=1`, and the published rows retain their stated estimates. The search also leaves out other arrangement cutoffs, new pin mechanisms, signature lengths outside the declared range, and changes to Script.

Sorting lengths from shortest to longest preserves the signer's product. Its effect on the exceptional term can be checked by exchanging two adjacent lengths. After removing common factors, their contribution has the form

\[
\Delta_a+r p_a\Delta_b,
\]

where `r` is the number of remaining choices in the falling factorial. Here `a<=b`, both `p` and `Delta` increase with the length, and `r p_b<1` throughout the domain. Thus

\[
\Delta_a(1-rp_b)\le\Delta_b(1-rp_a),
\]

so the shortest-first order minimizes this bound. The tests check all pairs of lengths and each relevant `r`.

At strict thresholds of 80, 88, and 91 classical bits, the optimistic envelope selects the published 79/9/4, 79/9/4, and 110/8/4 layouts respectively. A threshold of exactly 87 rejects the level whose rounded name is 87, and reaches the 88.09-bit layout. This is a consequence of keeping the exceptional term in the comparison.

The maximum reported target in this domain is about 118.61 bits. A requested target of 124 therefore has `null` as its winner in the receipt. At such hard length settings the exceptional-predicate term controls the bound. Multiplying only the intended distance probabilities would substantially overstate the target.

## Additional candidates from the search

The layout with `N=99`, `h=8`, and `c=5` gives the largest optimistic selection ratio `W/mu` among the enumerated layouts:

\[
\log_2(W/\mu)=49.403271639.
\]

It has a 2,402-byte script with 201 counted operations. An independent sample of 5,000 valid assignments retained 4,813 at the minimum cutoff of six arrangements, giving `f=0.9626`. With the first signature at 55 bytes and the other seven at 59, its modeled target is 85.415037462 bits and expected work is `2^36.111930037` trials. Moving the first signature to 54 bytes raises those figures to 93.415037455 bits and `2^44.111930037` trials. At the borrowed 5090 rate, the projections are 18.34 seconds and 78.24 minutes.

This layout adds useful choices when the caller can choose a target between the published levels. The bit length of an ECDSA integer changes in whole bytes, so a larger selection ratio alone does not select the fastest layout for every requested target. The paper's 91.42-bit configuration continues to win the 91-bit threshold in this search.

There is also a small improvement to the named 95-bit vector. Replacing `(55,58,59,59,59,59,59,59)` with `(54,59,59,59,59,59,59,59)` preserves the exact honest probability and every counted resource. It tightens the model's target from 94.999972513 to 94.999999867 bits by reducing the exceptional term at the first position. Both values remain below exactly 95. The practical gain is small at this level; the calculation shows why length order and the first exceptional event deserve explicit treatment.

The repository contains these parameter candidates and their arithmetic comparisons. Real-length signing, operational integration, and a complete proof for each construction remain separate work.

## Independent estimates of the retained fraction

The sampler draws an ordered tuple of distinct gate identities uniformly, rejects a tuple when its pins cannot be supplied, and then counts the compatible arrangements. Every accepted tuple has the same probability under this procedure. In the paper's independent uniform challenge model, each tuple's challenge probability is also the same product of exact-length probabilities, which supports using this sample to estimate `f`.

| N / h / c | Minimum arrangements | Kept out of 5,000 | Estimated f | One-sided 99% Hoeffding lower bound |
|---|---:|---:|---:|---:|
| 79 / 9 / 4 | 120 | 4,765 | 0.9530 | 0.93154 |
| 110 / 8 / 4 | 24 | 4,899 | 0.9798 | 0.95834 |
| 88 / 8 / 6 | 2 | 4,720 | 0.9440 | 0.92254 |
| 99 / 8 / 5 | 6 | 4,813 | 0.9626 | 0.94114 |

The seed is 20261205. These intervals apply to one layout under the stated sampling model. The finite-sample estimate affects the expected signing time. The forgery expression uses the enforced release cutoff and remains independent of `f`. A signer that releases a candidate above that cutoff changes the bound it is entitled to report.

## Exact model implemented

With secp256k1 group order `q`, a signature of total length `D` has an intended window radius

\[
L_D=2^{8(D-28)-1}-1.
\]

The per-opening distance probability is `p_D=4L_D/q`. Honest signing requires an exact length, so its probability is `a_D=p_D-p_(D-1)`. The code counts every strict DER scalar payload length and computes the paper's correction exactly:

\[
\Delta_D=\frac{4L_{D-40}}q+
\frac{256(16K_D+48J_D)}{q^2}.
\]

Here `K_D` counts all nonzero scalar pairs whose payload lengths sum to at most `D-7`; `J_D` restricts the first scalar to the four-point range below `p_curve-q`. The first term's index uses the fixed 33-byte encoding of `q-r`. In this notation `L_b` denotes the radius `2^(8b-1)-1` for a payload of `b` bytes.

For pinned pools the number of ordered signer assignments is

\[
W=\prod_{i=1}^c(N-3i+2)\prod_{\ell=c+1}^h(N-c-\ell+1).
\]

The model uses

\[
\theta=fW\prod_{\ell=1}^h a_{D_\ell},
\qquad
Q_{\rm nonce}=1/\theta,
\]

and bounds the forgery trial by

\[
\alpha\le\mu\prod_{\ell=1}^hp_{D_\ell}
+\sum_{\ell=1}^h(h)_\ell
\left(\prod_{j<\ell}p_{D_j}\right)\Delta_{D_\ell}.
\]

The second term handles neighboring positions sharing transaction digests. The code retains it throughout the search. The resource count is `16h+6c+ceil((N-h-c)/2)` for a positive pin count. Pool sizes also pass the separation requirement for the largest window and the upstream key generator's requirement of at least `2^200` choices within each cell.

These calculations reproduce the paper's one-disclosure random-oracle model. Script conformance and the base commitment assumptions enter the overall security statement as premises. A calculator output alone supplies no quantum-access random-oracle reduction or proof of end-to-end Bitcoin authorization.

## Repeated disclosure and settlement choices

A second candidate transaction can expose extra openings before either transaction is broadcast. For a channel counterparty, a disclosed presignature is already available data. Tags computed from an unused revealed opening also become available for future pin positions. That extra capability must enter any reuse analysis.

The program exhaustively counts a finite example with `N=14`, `h=3`, and `c=2`. It releases five different valid assignments, each individually meeting the minimum cutoff `mu=1`. The union of revealed data admits the following numbers of gate orders:

| Released signatures | Known openings | Compatible gate orders |
|---:|---:|---:|
| 1 | 3 | 1 |
| 2 | 5 | 17 |
| 3 | 8 | 130 |
| 4 | 9 | 182 |
| 5 | 10 | 240 |

The receipt records the gate and tag identities for every release, so the count can be replayed. These are exact counts for the abstract finite pool rule. Extending the paper's cryptographic theorem to several released signatures would require a different game and analysis. The example already establishes why the single-release cutoff must be scoped to the complete disclosure history when designing CET alternatives, replacement transactions, cooperative exits, and fee changes.

## Meaning of the security bits

The reported target is `-log2(alpha)`, where `alpha` bounds a classical fresh forgery trial under the paper's model. Grover search supplies a separate way to estimate an idealized quantum query exponent around half that target. Its circuit cost, depth, parallelization behavior, coherent memory requirements, and attack window must be supplied before the estimate becomes an operational budget. The classical theorem and these generic query estimates establish different statements.

The paper's at-rest estimate comes from unrevealed hash commitments; its in-flight estimate applies after a released signature. Any application that gives a counterparty signed alternatives expands the relevant period to include those disclosures. This study carries that distinction into the finite exposure test and preserves the one-signature premise in every JSON result.

For an RTX 5080 follow-up, the useful comparison set is the published 79/9/4 layout, the paper's 110/8/4 layout, and both eight-position layouts with five or six pins. The host benchmark should report the exact nonce representation, rejected arrangements, completed trials, and full transaction validity alongside kernel throughput. The current data supports parameter selection and establishes the expected-work model that those measurements can check.
