# PQ-DLC-10: Minimum-weight Espresso introspection signatures

Status: MODEL_FRONTIER_ONLY. Stacked on PQ-DLC-09 commit c15221f4fee1c08d79b7a208db97466989384cbe; existing studies untouched. Root/research/new-folder AGENTS.md paths returned 404. Public Espresso reference pinned at 944bc932151ea61bfd4774b6855a36a2b96b62bb; arithmetic ported from research/pqsb_01/parameter_frontier.py and resource accounting from research/pq_dlc_05/oracle_tranche.py. No Rovik source or assumptions required.

## Results

Exact security gate alpha <= 2^-target including all exceptional-signature terms from the inherited model. Optimistic f=1, fixed hypothetical 500M candidates/s (not measured for these shapes); 28x is a sensitivity scenario only. Mean search time <=2h for one job, not p99, not total signing time. Each weight is an upper bound including a 32-byte nonce output, conservative witness item bounds, and one destination output. Standalone assumes P2WPKH destination; DLC P2WSH destination. Existing security model is conditional on one disclosure, honest setup, random-oracle and Script assumptions. Security bits are classical single-target forgery exponents, not quantum bits.

| Layout | Classical bits | Upper vB at 500M/s <=2h (n/h/c) | Upper vB at hypothetical 28x <=2h | Smallest upper vB regardless of work |
|---|---:|---:|---:|---:|
| standalone | 80 | 905 (42/9/4) | 808 (40/7/6) | 224 |
| standalone | 88 | 1050 (69/9/4) | 953 (51/9/4) | 224 |
| standalone | 96 | none | none | 224 |
| direct | 80 | 1166 (42/9/4) | 1049 (31/9/4) | 275 |
| direct | 88 | none | 1261 (51/9/4) | 275 |
| direct | 96 | none | none | 275 |
| direct_maturity | 80 | 1167 (42/9/4) | 1050 (31/9/4) | 276 |
| direct_maturity | 88 | none | 1263 (51/9/4) | 276 |
| direct_maturity | 96 | none | none | 276 |
| recovery | 80 | 1176 (42/9/4) | 1059 (31/9/4) | 285 |
| recovery | 88 | none | 1271 (51/9/4) | 285 |
| recovery | 96 | none | none | 285 |
| recovery_maturity | 80 | 1179 (42/9/4) | 1062 (31/9/4) | 288 |
| recovery_maturity | 88 | none | none | 288 |
| recovery_maturity | 96 | none | none | 288 |

72 assertions passed in the preparation runtime: baseline resource and security/work matches, strict frontier order and every retained point's exact security/resource/packing gates. 28614 monotone length profiles enumerated; 3021560 variant/profile/layout cases after pruning. See receipt for complete frontier and budget grid. Dominance within each target and modeled layout uses exact integer success probabilities, not rounded bits. Profiles sharing h,c,sum,max have the same signer numerator; keep the lowest alpha. Pruning is valid within the declared finite domain. No global optimum outside it. No f=0.95 assumption; retention must be estimated independently.

## Reproduce

```sh
node research/pq_dlc_10/frontier.mjs > /tmp/pq-dlc-10.json
diff -u research/pq_dlc_10/receipt.json /tmp/pq-dlc-10.json
```

Exact model/test function bodies executed in preparation runtime; standalone Node CLI/CI not run here. No Core, Lean, GPU, or transaction serialization performed in this pass.

## Next execution gate

Use isolated synthetic regtest with the prior pinned Espresso source; take budget-selected standalone and direct DLC candidates and matched baseline. Independently estimate retention with fresh IID assignments (20k per layout, confidence intervals) and recompute expected work; measure exact script bytes/ops, serialize actual witness and transaction, verify stock Core consensus and policy separately, test honest and mutated transactions and one-use custody. Report actual vB, setup, search, assembly, post-attestation time, censored jobs, and resource limits. Do not infer 28x from Rovik across layouts. Keep two-pool oracle and timeout paths, SIGHASH_ALL, and durable one-disclosure fence unchanged. Do not switch to shorter hashes, omit proof terms, or deploy. For hash-chain or shared-pool compression, require a distinct new construction and security review; this frontier only tunes inherited parameters. 
