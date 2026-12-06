# PQ-GPU-05: measured-cost optimization tournament

Base: PQ-GPU-03 local results e2ea27fc348501a88d1254bd9007082a9b61a62c. PQ-GPU-04 independent prep de55fb041a0773b7f1ace3d148e19794d8401cb0 is a sibling branch; fetch its source and receipts separately. Do not merge blindly or overwrite the completed baseline. Run on the same RTX 5080 Laptop (CUDA 12.8.93, native sm_120) with fresh synthetic keys and isolated regtest only. No production deployment or cloud spend.

## 1. Baseline audit

Read research/pq_gpu_03/report.md, raw_runs.jsonl, receipt.json, and exact source pins. Validate that timing classifications match raw records. In particular L88 had a 1,800-second aggregate campaign budget but the fifth run was censored at 115.14 s, not 1,800 s per attempt. Its n=4 completed-only median is 422.5 s; use a survival estimate with the censor time, report sample size, and avoid precise tail claims. Keep PQB full signing time a model projection; reduced-work rehearsal is only integration evidence. L95 rounded author level is slightly below 95 by the exact model. Do not confuse fixed-work candidate rates with full signing rates.

Measured Legacy L124 mean E2E 4.41 s, mean search 4.23 s and mean process overhead 2.61 s. If all that overhead disappeared with all else unchanged, the optimistic E2E ceiling is 4.41/(4.41-2.61)=2.45x. L132 mean E2E 68.07 s, search 67.55 s and overhead 31.69 s, yielding 1.87x ideal ceiling. These are counterfactual upper screens, not measured improvements. L140's censored 900.09 s included 399.80 s process overhead; use matched fixed-work windows instead of promising completion.

## 2. Experiment A: actual Legacy worker lifecycle

PQ-GPU-04 persistent_nonce.cu implements the SatsHedgeZero OP_RETURN/BIP143 candidate path; it is not the upstream Legacy mode 7 or 8 solver. Reuse its bounded transport and test design, not its timing as a Legacy benchmark.

Make an isolated upstream-derived variant with process reuse in modes 7/8 while preserving exact published parameter profiles, search domains, result selection, witness semantics and one-time custody. Maintain the baseline build as a separate executable. First compare repeated requests on identical public synthetic inputs and run the upstream known-answer, CPU/GPU parity and error cleanup tests. Verify each returned authorized spend with stock Core on regtest, including negative controls and fresh commitment pools. Never publish or reuse real keys. Measure both process and device timings separately; use native sm_120 as the initial baseline and keep explicit source/build hashes.

Run alternating paired fixed-work jobs under matched temperature and clock conditions, at least 15 complete pairs per mode where budget permits. Then run matched fresh-vault end-to-end L124 (target 20 per arm) and L132 (target 10 per arm) with the same independent fixture distribution and declared cap. Predeclare outcomes: primary end-to-end wall time, secondary GPU-active time, energy, VRAM, correctness and failure counts. Report warm session and cold full-lifecycle timing; amortization must include initial launch and final shutdown. Use identical fixed-work inputs where pairing is safe; never disclose two distinct spends from the same one-time pool. Keep candidate throughput and signing latency separate. Advance only after exact correctness and reproducible improvement; retain null results.

## 3. Experiment B: portable CPU dispatch

Use the existing AVX-512 and SHA-NI implementations, with a runtime feature check and explicit forced-backend override. Match workload and lane count where possible; the measured 7.7x comparison used different lane widths, so isolate ISA from batching. Test unsupported-ISA fallback and reference parity. No new cryptographic construction.

## 4. Experiment C: profiling and next design review

Hardware counters are unavailable under the observed WSL2 configuration (ERR_NVGPUCTRPERM). Use nsys, compiler resource reports and host timing. Do not claim actual occupancy or L2 residency from static estimates alone. Re-evaluate the proposed Gate-0 split and PQB SHA-schedule/register changes only after matched baseline timing; do not stack speculative speedups. Keep independent changes isolated and correctness checked; document expected benefit versus measured result. The user can choose further kernel experiments after these receipts.

For Fireblocks PQB, retain the measured 1.984/2.173/1.534 G predicate trials/s and live stage projection (23.92 h mean). The 48.4%/56.3% stage-cut estimates are diagnostic differences, not measured independent hardware stall fractions. Preserve fused path baseline; a table that fits nominal L2 capacity is not evidence it is fully resident. Recompute full-signing estimates only from verified measured rates and unchanged stage model.

## 5. Protocol frontier (separate from kernel speed)

Use PQ-GPU-04 frontier model with measured SegWit locktime rates, not the reported desktop 5090 rate or the OP_RETURN path. Announced multi-position pins remain unreproduced at the pinned upstream revision. At 1.335e9 trials/s and a fixed illustrative 51.27-bit signer advantage, a 60-second mean search budget permits about 87.49-bit classical query bound, and two hours about 94.40 bits. Reaching 128 bits requires roughly 40.51 or 33.60 additional advantage bits respectively. These conditional screens say nothing about existence of a construction, full security, or post-disclosure quantum cost. Keep the announced layout and released source separate. Any protocol change must carry its own threat model, proof obligations, Script policy and consensus checks before custody integration.

## 6. Budget and outputs

90 minutes cumulative GPU wall time, 12 GiB VRAM, no cloud costs, stop only experiment-owned processes. Capture thermal/power telemetry and budget failures. Prioritize A, then B; C is a review unless remaining time permits. Preserve original commits and benchmark artifacts. Put new sources, patch files, tests, raw JSONL, summary CSV, receipts, report and checksummed source/results bundle under research/pq_gpu_05/. Push a child results branch, return the exact commit, bundle URI and rerun command. No merge to main. 
