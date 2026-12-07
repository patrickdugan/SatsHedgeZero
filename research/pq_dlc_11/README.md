# PQ-DLC-11: Commitment-pool compression feasibility

Status: **REJECT_OPENING_CHAIN_INHERITED_PROOF / BATCHING_MODEL_ONLY**. Parent PQ-DLC-10 b61ec757468e62b8a633581759e7559dd04ca953. Root, research, and new-folder AGENTS.md returned 404 on parent. No previous files modified. No live funds, no keys, no signer, no consensus experiments. Production disabled.

Source: [pinned Espresso p2wsh_pins.py](https://github.com/EspressoSystems/PQSB/blob/944bc932151ea61bfd4774b6855a36a2b96b62bb/pqai-btc-everything/implementation-app/qsb2/p2wsh_pins.py). The gate opens C_j=HASH160(Sigma_j), where Sigma_j is a structured DER opening; a pin opens the SHA256(Sigma_j) tag to RIPEMD160. Tag is not full opening. The source's arrangement bound and exceptional-signature model rely on the disclosure game.

## Opening-chain counterexample

Assume a proposed compression publishes a chain anchor and makes valid full openings forward-derivable from any disclosed opening. Number entries 0..n-1. A single honest disclosure of h openings makes the suffix from the smallest disclosed index computable. For a uniform h-subset, Pr[K=k] = choose(k-1,h-1)/choose(n,h) for h<=k<=n, E[K]=h(n+1)/(h+1), Pr[K=h]=1/choose(n,h). This is an exact counterexample to the original assumption of only h available openings, conditional on the proposed derivation. If raw chain links are not valid structured openings or cannot be transformed to them, this model does not apply; the construction must instead explain how the verifier checks membership and how the signer obtains the valid preimages. It does not establish a transaction forgery, new security bit estimate or impossibility theorem.

The finite model independently enumerates all subsets for n=2..12, then samples 2,000 accepted assignments per real parameter shape, with fixed chain order equal to the commitment pool order, in both directions. Proposal sampling is uniform ordered distinct entries; reject invalid pin choices and arrangements above (h-c)! using the pinned source's recursion. This is seeded PRNG experimentation, not cryptographic RNG or empirical signing success. The uniform-subset exact column corresponds to independently randomized chain order, not necessarily the pinned distribution.

| n/h/c | Uniform expected K | Pinned forward mean K | Pinned reverse mean K | Forward extra exposure | Reverse extra exposure |
|---|---:|---:|---:|---:|---:|
| 79/9/4 | 72.00 | 72.36 | 71.38 | 2000/2000 | 2000/2000 |
| 42/9/4 | 38.70 | 39.19 | 38.34 | 2000/2000 | 2000/2000 |
| 40/7/6 | 35.88 | 37.05 | 33.99 | 2000/2000 | 2000/2000 |
| 31/9/4 | 28.80 | 29.34 | 28.49 | 2000/2000 | 2000/2000 |
| 51/9/4 | 46.80 | 47.43 | 46.23 | 2000/2000 | 2000/2000 |

## Other compression candidates

- Chain full openings: reject inheritance of original bound, as shown above. A new proof must account for all derived openings and tags; do not deploy.
- Chain tags or commitments only: a public unary hash chain alone does not give the signer valid structured preimages for independently prescribed later hash targets. If the signer instead supplies independently generated openings, their tags generally have no prescribed hash-chain relation. This is a generic random-oracle design obstacle, not a proof against all linked commitment constructions.
- Serialize the whole vector and hash it once: binding a blob is possible, but current P2WSH Script has no general byte slicing or concatenation for checking a separately supplied member against that blob. Stock OP_CAT is disabled. A Merkle branch needs an authenticated two-child combination, unavailable via the ordinary unary hash opcodes alone. Moving the vector from script to witness without a membership check loses binding. ECDSA-authenticated membership is insufficient in a Shor-capable adversary model. These are restrictions of the proposed designs, not a general impossibility proof for all Script programs.
- Lossless packing: for n independent uniform 160-bit values, a fixed-length L-bit lossless encoding covers at most 2^L vectors, hence fraction <=2^(L-160n). At 16 bytes per commitment this is <=2^(-32n). This is an idealized entropy argument; structured correlated commitments, variable-length encodings, or a succinct computational commitment with new verification machinery are separate constructions.
- Independent opening pools under a new vector-commitment/proof system: keep as research, require exact Script verifier with no quantum-broken trust anchor and new reduction. No stock-Script realization was demonstrated here.

## Constructive alternative: amortized settlement

Use one existing PQSB input and one frozen SIGHASH_ALL transaction with several independent payout outputs to settle obligations simultaneously. The authorization binds the entire transaction; no second witness, no modification after disclosure. Each additional standard P2WPKH output adds 31 base bytes (8 amount + 1 length + 22 script); P2WSH adds 43. The inherited PQ-DLC-10 upper bounds already contain one payout and one nonce output. Output count remains below 253 for modeled rows. This is a size model only, not a proof of new contract semantics or measured signing throughput. One UTXO and one oracle event/policy must authorize all payouts; do not combine independent spending conditions by dropping their checks. Existing PQ-DLC-08 Policy.unsigned is explicitly one payout + nonce and cannot be reused unchanged. A new domain-separated batch policy binds ordered outputs, amounts, total input, fee, nonce, locktime, branch, event/transcript and backend ID; enforce exact serialization, dust/standardness and per-pool fence. If multiple independent PQ inputs are needed, each input incurs its own witness and this amortization does not apply. New digest prefix length may change rate; remeasure.

| Layout and classical bits | Hypothetical rate factor | Single payout upper vB | First modeled payout count below 500 vB/payout | vB/payout there | vB/payout at 8 |
|---|---:|---:|---:|---:|---:|
| standalone 80 | 1x | 905 | 2 | 468.0 | 140.3 |
| standalone 80 | 28x | 808 | 2 | 419.5 | 128.1 |
| direct 80 | 1x | 1166 | 3 | 417.3 | 183.4 |
| direct 80 | 28x | 1049 | 3 | 378.3 | 168.8 |
| direct 88 | 28x | 1261 | 3 | 449.0 | 195.3 |

## Replay and next gate

```sh
node research/pq_dlc_11/audit.mjs > /tmp/pq-dlc-11.json
diff -u research/pq_dlc_11/receipt.json /tmp/pq-dlc-11.json
```

10261 assertions passed executing the exact function body in preparation runtime. Standalone Node CLI/CI, GPU, Core, serialization and Lean not run here. Next: new isolated synthetic batch-template adapter, independent parser, exact one-output parity, output ordering/amount/fee/nonce mutations, candidate-private check, crash/restart/reorg fence and regtest policy/consensus. Run matched one/2/3/8-output arms and measure actual vB and search rates. Keep old modules and production untouched. No promotion until cryptographic assumptions, custody and consensus checks pass.
