# SHZ-PQ-PROVE-03: larger shapes and independent key derivation

Baseline: commit beeba4bb52861e8cfa3895f25c2b4e57508af8b5, [hosted run 47342138728](https://github.com/patrickdugan/SatsHedgeZero/actions/runs/47342138728). Both independently signed four-row leaves proved and replayed at a 3 GiB address-space cap. Proof-wrapper wall times were 24.0308 and 29.5964 seconds, with child RSS peaks 1,275,469,824 and 1,275,523,072 bytes. The eight-row monolithic diagnostic also produced validated persisted proof artifacts at a 6 GiB cap: 50.4306 seconds and 2,451,185,664 bytes RSS. These are wrapper wall times, excluding the separate shard replay, and different synthetic batches; do not treat them as controlled causal comparisons.

This revision adds four independent hosted CPU jobs:

| Case | Work | Address-space cap |
| --- | --- | --- |
| mono-8 | Derive key from separate eight-row fixture, prove target and replay | 6 GiB |
| mono-16 | Same procedure at 16 rows | 8 GiB |
| mono-32 | Same procedure at maximum native leaf size | 12 GiB |
| shards-64 | Sixteen independent four-row leaves with the existing baseline key pin and fresh replay | 3 GiB |

The native exporter validates all witnesses before constructing the retained plan. Monolithic jobs create two independently signed batches of equal shape. The key-only mode derives a candidate key from the second fixture before the target proof runs; it does not claim proof success. The target key must equal this candidate pin and the proof must verify in a separate process with a regenerated key. This is independent fixture/process reproducibility within one pinned implementation; it is not independent cryptographic review, a production trust root, or a numeric quantum security claim. The bounded key-artifact reader now supports up to 2 GiB for larger sparse matrices.

All jobs retain exact native inputs, receipts and logs on failure. The per-case memory values are Linux virtual-address-space bounds rather than measured RSS or VRAM. A failed job does not certify its target. Monolithic jobs report the key, proof and replay stages separately. Shard success requires every expected leaf; 64 rows are sixteen independently signed four-row batches, never a re-partition of an already authorized batch or a recursive aggregate.

The proof continues to cover the Nova v2 transcript/accounting relation, with signature and nullifier validation external. Nova remains the default. WARP/Arc accumulation, full in-circuit settlement semantics, GPU performance, license review, zero knowledge and concrete BitVM verification remain open. No production migration is enabled.
