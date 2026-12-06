# PQ-GPU-05 baseline-driven optimization handoff

Baseline result commit: e2ea27fc348501a88d1254bd9007082a9b61a62c
CPU-preflight/worker commit: de55fb041a0773b7f1ace3d148e19794d8401cb0
The branch starts from the latter; fetch both commits and integrate the baseline experiment directory in a separate worktree (no force pushes). Use pinned upstream commits in PQ-GPU-04. No need to repeat the full PQ-GPU-03 tournament. Fresh synthetic regtest only, no production custody, third-party keys, or mainnet/testnet. Keep 12 GiB VRAM and 2 h shared GPU wall cap; respect existing jobs. Record temperature, power and throttling; pause if device approaches manufacturer thermal limits.

## Baseline audit
192 raw rows, 4 censored, 170 GPU records. Native sm_120 won on this local CUDA 12.8/driver 577.05; retain as baseline. Verify artifact hashes from receipt.json. From completed sm120 full_sign/full_sign_attempt rows, median(timing_s.e2e_wall_s), median(subprocess_overhead_s/e2e_wall_s), median(e2e_wall_s - subprocess_overhead_s):
- Legacy 124: n=30, 3.4763725 s, 0.607223, 1.3560555 s.
- Legacy 132: n=22, 54.1863815 s, 0.471078, 26.856405 s.
- SegWit 80: n=30, 4.0817235 s, 0.319130, 2.950713 s.
- SegWit 88: n=4, 422.529402 s, 0.066268, 393.582344 s.
Last column is optimistic subtraction of ALL recorded subprocess overhead, not measured worker latency; compare like-for-like across arms. SegWit88 run_idx=4 timeout_cap_s=114.657167725, wall_s=115.138086, not 1800 s. Nominal 1800 s was the per-attempt cap. Completed-only p50/p90 are descriptive, not population quantiles; report all censor durations and risk-set survival estimates only with sample caveats. Search wall and e2e wall are different fields. Reported peak temperatures reach 92 C; record thermal/power variation and do not run the machine hotter to improve numbers. Fireblocks projection 23.92 h is a model, not a full sign. Reduced-work rehearsal does not establish full-parameter signing.

## Stage 1 (priority; 60 min)
Reuse existing PQ-GPU-04 persistent OP_RETURN worker for its own parity and bounded matched benchmark; it is not the upstream Legacy Mode 7/8 worker. Implement and validate process reuse for actual upstream legacy search workload separately, preserving exact candidate ranges, solver termination behavior, deterministic fixture coverage, and full signature/witness construction. Compare original and modified paths on public synthetic job fixtures before timings. Run identical fixed-work inputs, then independent fresh locks for full-signing arms, randomized order. Aim for 15 completed L124 per arm and 8 L132 per arm subject to budget. Report cold-start and warm-session wall times separately; include all session startup costs for first signature and amortized costs per completed signature. Stock Core isolated regtest checks on completed spends; preserve one-disclosure fence and exact-byte replay. Record all interrupted attempts.

## Stage 2 (remaining GPU budget)
Fireblocks: compare existing native CUDA solver with a correctness-preserving implementation-only optimization selected from the profile. Keep security parameters, candidate distribution, and fusion unchanged. Require exact KAT hit-set agreement and independent reference checks for every build. Use identical fixed-work synthetic inputs, matched clocks/temperature; distinguish z-blocks from predicate trials. Evaluate one change at a time. Profile stage bottlenecks, report register count, actual spills, end-to-end throughput, and model projection separately. If hardware counters inaccessible, mark unavailable. Do not infer cache residency or achieved occupancy from static capacity/regs alone. Do not perform forgery or third-party searches.

## Stage 3 (CPU research, separate from performance)
Update fixed-gap projections with measured 5080 locktime rate 1.335 G/s (L80) or 1.102 G/s (L88) explicitly identified. Keep released single-position and announced multi-position layouts separate; rate transfer to new layout is hypothetical. For 128-bit classical target compute required selection advantage for 60 s and 7200 s, with no claim of achievable construction. Investigate protocol design only as a separate research note: formal threat model and Script resource budget, independent proof obligations, one-use binding. No deployment.

## Outputs
Write research/pq_gpu_05/ receipts, tests, report, source patch, source hashes, raw observations, baseline/modified comparisons and failures. A successful optimization requires parity, reproducibility, and actual matched measured speedup; estimated savings remain estimates. Use complete phase A baseline receipts without claiming new runs. Push on a child branch of research/pq-gpu-05-baseline-adapt with a scrubbed reproducible bundle, commit SHA, archive URI and rerun command. No merge or production enablement.
