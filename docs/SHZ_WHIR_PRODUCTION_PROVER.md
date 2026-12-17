# SatsHedgeZero Production WHIR Prover & Head-to-Head Comparison vs. Flock

> **Explicit Security & Custody Boundary:** This document reports reproducible, live matched-hardware benchmarks for SatsHedgeZero's production off-chain Spartan-WHIR SPARK proving and pure-CPU verification stack (`crates/shz-whir`, `crates/shz-whir-cuda`, `crates/shz-whir-receipt`) compared against `succinctlabs/flock@d5050a6b`.
> - `offchain_prover_production_ready = true`
> - `pure_cpu_verifier_zero_cuda = true` (zero CUDA/NVRTC/cuBLAS linkage verified via `ldd`, `#![forbid(unsafe_code)]`)
> - `vk_authenticated = true` (every proof cold- and warm-verified in a separate pure-CPU OS process)
> - `bitvm3_onchain_verified = false` | `custody_authorized = false` | `mainnet_funded_verdict_binding = false` — on-chain BitVM3 garbled-circuit enforcement remains a separate gated milestone; neither WHIR nor Flock is authorized to release mainnet BTC custody solely from off-chain proof acceptance.

---

## 1. Production Architecture (`feat/whir-production-prover`)

| Crate / Binary | Role | Safety & Isolation Boundary |
|---|---|---|
| `crates/shz-whir-receipt` (root workspace) | Strict bounded `SHZW01` binary envelope codec (`<= 4 MiB`), `ShzWhirReceiptV1`, 16 deterministic parser negative controls, exit codes `0/2/3/4` | `#![forbid(unsafe_code)]`, zero CUDA / Plonky3 / GPU deps; wired into `bins/shz-cli` (`shz whir-verify-receipt`, `shz whir-inspect-envelope`, `shz whir-parser-controls`) |
| `crates/shz-whir-cuda` (standalone) | Zero-fork Blackwell `sm_120` CUDA SPARK WHIR engine (GPU DFT, GPU Poseidon2-16 MMCS, GPU 24-bit PoW grinding, GPU-native `setup_on_gpu`) | Fails closed on CUDA error or VRAM cap breach; zero silent CPU fallback; byte-for-byte identical `PoseidonVerifyingKey` to unmodified CPU `spartan-whir` |
| `crates/shz-whir` (standalone) | Production prover & verifier library + Key-Cache v4 (`vk_only`) + `ESPQGCSTMTv1` (`shz/espresso-release-pqgc05/v1`), canonical `LNMJNL01`, `V5P2SortedBtcShaV3`, `V6P2SortedBtcBip340`, `V5LnmJournalBridge` | Dedicated `.github/workflows/shz-whir-ci.yml` verifying pure-CPU build, zero-CUDA `ldd`, fail-closed GPU rejection, and 21 locked unit tests |
| `shz-whir-verifier` | Separate pure-CPU authoritative verifier binary (`verify`, persistent JSONL `serve` warm-VK daemon, `parser-controls`, `soundness-gate`) | `#![forbid(unsafe_code)]`; `ldd` links only `libc.so.6`, `libm.so.6`, `libgcc_s.so.1`; enforces pinned theorem-backed soundness gate on every loaded VK + authenticates VK via unmodified `spartan-whir@14d6da42` |
| `shz-whir-prover` | Prover CLI (`prove-espresso`, `prove-clearing`, `prove-lnmjnl01`, `self-test`) | CPU-only builds reject `--backend gpu` fail-closed; GPU builds (`--features gpu`) allocate zero CPU `ProvingKey` via `setup_on_gpu` and persist only VK-only Key-Cache v4 (`26–182 MB` vs. `2.5+ GiB` v3 PKs) |

### Key Production Engineering Upgrades Shipped Here
1. **GPU-Native Setup (`GpuSparkProvingKey::setup_on_gpu`) & Key-Cache v4 (`shz-whir-keycache/v4`)**: Commits SPARK fixed tables directly on RTX 5080 and persists only canonical `.vk.bin` + SHA-256-bound `.meta.json` (`vk_only: true`), cutting cache footprint **~24x** (`105.9 MB` vs. `~2.5 GiB` on `ESPQGCSTMTv1`) and cutting host RSS by **~2+ GiB**. Verified byte-for-byte identical to unmodified CPU `PoseidonVerifyingKey` (`gpu_setup_on_gpu_matches_cpu_vk_byte_for_byte`).
2. **OOD Transcript Interleaving Root-Cause Fix (`gpu_spark.rs`)**: `spartan-whir`'s `parse_plain_initial_commitment` interleaves `sample(pt_i) -> observe(eval_i)` per out-of-domain sample, whereas the legacy GPU prover batched all `sample` calls before `observe`. That was invisible for `ood <= 1` (`r1_f6_4_p16`, `r2_f6_4_p24`) but triggered `TranscriptMismatch` whenever `commitment_ood_samples >= 2` (large `r3_f6_4_p24` JohnsonBound circuits). Interleaving all three sites (`witness`, `fixed_value`, `fixed_audit`) fixed `r3_f6_4_p24` bit-exact across all workloads.
3. **Separate Pure-CPU Zero-CUDA Verifier Daemon (`shz-whir-verifier serve`) + Pinned Theorem-Backed Soundness Release Gate (`crates/shz-whir/src/soundness_gate.rs`)**: Authenticates the fixed circuit VK once on startup (`vk.authenticate()`), enforces the pinned 4-layer soundness release gate fail-closed on every loaded VK (`CapacityBound` and under-budget interactive schedules rejected with `exit 4`), and verifies every arriving `SHZW01` envelope in **17.2–59.9 ms** on 4 CPU threads with strict exit-code parity (`0` accepted, `2` parser_rejected, `3` crypto_rejected, `4` statement_rejected).

---

## 2.5 Pinned Theorem-Backed Soundness Release Gate & Threat Model

### Accurate Threat Claim & Proved WHIR Regimes
- **Scope of proximity-gap counterexamples**: A counterexample to a proximity-gap conjecture invalidates a soundness argument; it does **not** by itself demonstrate a forged proof against a deployed verifier. [Kambiré (arXiv:2604.09724)](https://arxiv.org/abs/2604.09724) applies to a family of prime-field Reed–Solomon codes near capacity, invalidating capacity-regime soundness arguments.
- **Two proved options for WHIR** (both supported and gated in `crates/shz-whir/src/soundness_gate.rs`):
  1. **`UniqueDecoding`**: The [original WHIR paper (Arnon, Chiesa, Fenzi, Yogev, ePrint 2024/1586)](https://eprint.iacr.org/2024/1586) proves mutual correlated agreement in the unique-decoding regime ($\delta = (1-\rho)/2$, list size $L^+ = 1$, $0$ OOD samples).
  2. **`JohnsonBound`**: [Bordage et al. (CCC 2026, LIPIcs.CCC.2026.24)](https://drops.dagstuhl.de/storage/00lipics/lipics-vol383-ccc2026/html/LIPIcs.CCC.2026.24/LIPIcs.CCC.2026.24.html) prove the stronger mutual-correlated-agreement property WHIR requires up to the Johnson bound for Reed–Solomon codes (not just ordinary proximity gaps), combined in `p3-security@458ef546` with [BCSS25 Theorem 1.5 (ePrint 2025/2055)](https://eprint.iacr.org/2025/2055) proximity-gap error bounds at $\delta = 1 - \sqrt{\rho} - \eta$ ($\eta = \sqrt{\rho}/20$).
  3. **`CapacityBound`**: Unproved conjectured regime — **unconditionally rejected** by our release gate (`allow_capacity_bound = false`).
- **Non-transferability of external benchmarks**: The [May EVM WHIR benchmark (ethresear.ch #24902)](https://ethresear.ch/t/evm-verification-of-whir-over-a-31-bit-field/24902) used a Johnson-regime configuration targeting 100 bits. That is a useful reference point, **not** a security rating that transfers to another build, field, batching layout, or round schedule.

### Four-Layer Soundness Decomposition (Enforced in CI & Verifier Load)
Computationally unbounded prover soundness is a claim strictly about **Layer 1 (the interactive RS-IOP under its theorem's hypotheses)**; it does **not** make the deployed non-interactive verifier unconditionally sound. Our executable release gate (`shz-whir-verifier soundness-gate --all-production`, wired into `.github/workflows/shz-whir-ci.yml` and `shz-whir-verifier verify`/`serve`) checks the **actual** pinned fields (`KoalaBear` $p = 2^{31}-2^{24}+1$, two-adicity 24; `QuinticExtension` exact $\log_2|EF| = 154.94303\text{ bits}$ vs. ceiling `155`), actual SPARK column batching (`witness` + `fixed_value` + `[fixed_audit]` + `read[0..2]`), and actual derived `p3-whir` round schedules (`domain_size`, `log_inv_rate`, `folding_schedule`, `num_queries`, `ood_samples`, `pow_bits`, `folding_pow_bits`, `final_queries`), and accounts **separately** for:
1. **Layer 1 — Interactive RS-IOP + Spartan/SPARK** (computationally unbounded prover, **zero PoW grinding credited**): exact union bound $-\log_2(\varepsilon_{\text{alg}} + \sum_a \varepsilon_{\text{interactive}, a})$ across all algebraic terms, OOD samples, $k_i$ sequential binary fold steps per round, and STIR queries. Policy floor: `>= 80.0` bits (with `r1_f6_4_p16` exceeding `100.3` bits purely interactively).
2. **Layer 2 — Fiat–Shamir / Random Oracle Model (ROM) + PoW Grinding** (computationally bounded prover): credits per-step `pow_bits` (`<= 16` or `<= 24`) under the ROM heuristic instantiated with Poseidon2-16 duplex sponge + canonical domain separator (`unconditionally_sound_noninteractive = false`). Policy floor: `>= 100.0` bits union-bound.
3. **Layer 3 — Hash Commitments / Merkle Binding**: 8-element KoalaBear Poseidon2-16 digest = `247.91` raw bits -> `123.95` bits single-digest classical collision bound -> **`119.78–120.05` bits** composed across `15–18` Merkle trees (`117` bits under `spartan-whir`'s 3-way split ceiling). Quantum BHT collision bound is **`81.25–81.33` bits** (`meets_128bit_pq_collision_bound = false`; requires widening to `>= 13` KoalaBear elements for `>= 128`-bit PQ collision resistance).
4. **Layer 4 — Deployed Verifier Implementation**: pinned `spartan-whir@14d6da42` + `Plonky3@458ef546`, pure-CPU `#![forbid(unsafe_code)]` zero-CUDA `shz-whir-verifier`, strict `SHZW01` wire framing, mandatory VK authentication, and `bitvm3_onchain_verified = false`, `custody_authorized = false`, `mainnet_funded_verdict_binding = false`.

### Live Executed Release Gate Matrix (`21/21` Production Pass, `2/2` Negatives Rejected)
Full per-argument, per-round JSON report: [evidence/whir_soundness_release_gate.json](../evidence/whir_soundness_release_gate.json).

| Config / Relation | Proved Regime | Layer 1: Algebraic | Layer 1: Interactive (0 PoW, Unbounded Prover) | Layer 2: ROM + PoW (`max pow`) | Layer 3: Classical Merkle (`trees`) | Layer 3: Quantum BHT Merkle | Gate Verdict |
|---|---|---:|---:|---:|---:|---:|---|
| `espresso_30b` `r1_f6_4_p16` | `JohnsonBound` (Bordage et al. CCC'26) | `130.48 b` | **`100.38 b`** (`witness:r0_q`) | `113.66 b` (`<=16`) | `119.78 b` (`18`) | `81.25 b` (`<128b PQ`) | **PASS** |
| `espresso_30b` `r2_f6_4_p24` | `JohnsonBound` | `130.48 b` | `92.96 b` (`witness:r0_q`) | `113.74 b` (`<=24`) | `119.78 b` (`18`) | `81.25 b` (`<128b PQ`) | **PASS** |
| `espresso_30b` `r3_f6_4_p24` | `JohnsonBound` (`ood=2`) | `130.48 b` | `93.06 b` (`witness:r2_q`) | `113.60 b` (`<=24`) | `119.78 b` (`18`) | `81.25 b` (`<128b PQ`) | **PASS** |
| `espresso_30b` `r2_f6_4_p24_unique` | `UniqueDecoding` (ACFY24) | `130.48 b` | `92.26 b` (`witness:r0_q`) | **`116.26 b`** (`<=24`) | `119.78 b` (`18`) | `81.25 b` (`<128b PQ`) | **PASS** |
| `espresso_30b` `r3_f6_4_p24_unique` | `UniqueDecoding` (ACFY24) | `130.48 b` | `92.38 b` (`witness:r0_q`) | **`116.36 b`** (`<=24`) | `119.78 b` (`18`) | `81.25 b` (`<128b PQ`) | **PASS** |
| `lnmjnl01_shard_k1` `r1_f6_4_p16` / `r2_f6_4_p24` | `JohnsonBound` | `131.48 b` | **`100.58 b`** / `93.07 b` | `113.80 b` / `113.98 b` | `119.95 b` (`16`) | `81.30 b` (`<128b PQ`) | **PASS** |
| `v5v3_m256` `r1_f6_4_p16` | `JohnsonBound` | `130.48 b` | **`100.38 b`** (`witness:r0_q`) | `113.66 b` (`<=16`) | `119.78 b` (`18`) | `81.25 b` (`<128b PQ`) | **PASS** |
| `v5v3_m256` `r2_f6_4_p24` / `r3_f6_4_p24` | `JohnsonBound` | `130.48 b` | `92.96 b` / `93.06 b` | `113.74 b` / `113.60 b` | `119.78 b` (`18`) | `81.25 b` (`<128b PQ`) | **PASS** |
| `v5v3_m256` `r2_unique` / `r3_unique` | `UniqueDecoding` (ACFY24) | `130.48 b` | `92.26 b` / `92.38 b` | **`116.26 b` / `116.36 b`** | `119.78 b` (`18`) | `81.25 b` (`<128b PQ`) | **PASS** |
| `v5v3_m512` `r1_f6_4_p16` / `r2_f6_4_p24` | `JohnsonBound` | `129.48 b` | **`100.36 b`** / `92.95 b` | `113.60 b` / `113.79 b` | `119.78 b` (`18`) | `81.25 b` (`<128b PQ`) | **PASS** |
| `v6_bip340_m64` `r1_f6_4_p16` / `r2_f6_4_p24` | `JohnsonBound` | `129.70 b` | **`100.36 b`** / `92.95 b` | `113.60 b` / `113.79 b` | `119.78 b` (`18`) | `81.25 b` (`<128b PQ`) | **PASS** |
| `v5_lnm_bridge_m128` `r2_f6_4_p24` | `JohnsonBound` | `130.62 b` | `92.96 b` (`witness:r0_q`) | `113.74 b` (`<=24`) | `119.78 b` (`18`) | `81.25 b` (`<128b PQ`) | **PASS** |
| *Negative Control:* `CapacityBound` (`v5v3_m256`) | `CapacityBound` (unproved) | `130.48 b` | `93.23 b` | `114.32 b` (`<=24`) | `119.78 b` (`18`) | `81.25 b` | **REJECTED (`exit 4`)** |
| *Negative Control:* `100b / p24` (`v5v3_m256`) | `JohnsonBound` (weak interactive) | `130.48 b` | `76.78 b` (`< 80b` floor!) | `99.59 b` (`< 100b` floor!) | `119.78 b` (`18`) | `81.25 b` | **REJECTED (`exit 4`)** |

*(Key insight revealed by the 4-layer gate: moving from `p16` to `p24` shifts `~7.4` bits from Layer 1 interactive query soundness (`100.4b -> 93.0b`) into Layer 2 Fiat–Shamir PoW grinding while keeping Layer 2 ROM+PoW at `~113.6–116.4b`. Operators requiring `>= 100` bits purely interactively without PoW grinding should select `r1_f6_4_p16` or enforce `--strict-interactive`.)*

---

## 2. Matched Hardware & Software Pins

- **Host CPU**: AMD Ryzen AI 9 365 w/ Radeon 880M (10 physical cores / 20 threads; AVX-512, VPCLMULQDQ, GFNI, SHA-NI)
- **Host GPU**: NVIDIA GeForce RTX 5080 Laptop GPU (16,003 MiB VRAM, Blackwell `sm_120`, 100 W cap), scheduled exclusively via VRAMorama FIFO leases (`--guard-power 60 --max-commit 92`)
- **CUDA Toolkit**: CUDA 12.8 (`Build cuda_12.8.r12.8/compiler.35583870_0`)
- **Rust Toolchain**: `rustc 1.100.1` (`-C target-cpu=native` enabled by Flock's `.cargo/config.toml`)
- **Pinned Commits**:
  - `SatsHedgeZero` base `main`: `9e96ed39a5e96ffdb0e067a49f6c3435b56753d0`
  - `ethereum/spartan-whir`: `14d6da4211eda59e65cfd0af5e2dcd89d523edc3`
  - `Client-Side-Proving/Plonky3`: `458ef546a251ab4d9d73c453d24a414334786ca0`
  - `succinctlabs/flock`: `d5050a6baaccec3270c0609dd74c9f8d75dd5f24`
- **Flock CUDA Hardware Note**: `flock@d5050a6b`'s `cuda-ghash` (`flock-cuda-ffi`) requires **CUDA 13.3+ `ptxas`** (PTX ISA 9.3 `clmad`) and implements only direct-shape BLAKE3 (no custom SHZ settlement circuits). On this CUDA 12.8 host, Flock runs on CPU (AVX-512 + VPCLMULQDQ + GFNI + SHA-NI), while `shz-whir-cuda` compiles and runs arbitrary R1CS circuits natively on the RTX 5080.
- **Machine-Readable Evidence**: [evidence/whir_production_vs_flock_benchmark.json](../evidence/whir_production_vs_flock_benchmark.json)

---

## 3. Axis 1: Exact Byte-for-Byte Statement Parity (`ESPQGCSTMTv1`)

Both provers were benchmarked live on the **exact same canonical 2,383-byte SatsHedgeZero Espresso Vault release statement** (`shz-espresso-01-canonical-epoch-0001`, `statement_sha256 = 8587073cf5f714d6a3353f23e152f4687df5bc644eb99551d8bda4563ad361a3`): 576-byte publicly bound header, 30 SHA-256 compression blocks across 4 preimage-to-digest chains, cross-digest equalities, 5 dual-copy outpoint relay equalities (`words 23..28 == 28..33`), fixed domain/role tags, 51-bit `MAX_MONEY`, 16-bit CSV bounds, and all 9 conservation/fee/timelock inequalities (`967,365` KoalaBear R1CS constraints / `5,297,022` nonzeros in WHIR; `30`-row GF(2) R1CS in Flock).

| System / Backend | Profile / Assumption | Cold Setup / VK Auth | Warm Prove (med / min) | Verify (Warm / Cold 1-shot) | Wire Size (`FM06` / `SHZW01`) | Prover Peak RSS | Peak VRAM |
|---|---|---:|---:|---:|---:|---:|---:|
| **Flock** (`d5050a6b`, 1T CPU) | GF(2) Ligerito `FM06` | `0 ms` (rebuilds circuit per call) | `1,810 ms` (`4,404 ms` wall) | `1,450 ms` (`3,793 ms` wall) | **`167,360 B`** | `1,134 MiB` | `0 MiB` |
| **Flock** (`d5050a6b`, 4T CPU) | GF(2) Ligerito `FM06` | `0 ms` (rebuilds circuit per call) | **`1,158 ms`** (`3,742 ms` wall) | `888 ms` (`2,675 ms` wall) | **`167,360 B`** | `1,135 MiB` | `0 MiB` |
| **Flock** (`d5050a6b`, 10T CPU) | GF(2) Ligerito `FM06` | `0 ms` (rebuilds circuit per call) | `1,813 ms` (`5,508 ms` wall) | `2,110 ms` (`4,815 ms` wall) | **`167,360 B`** | `1,135 MiB` | `0 MiB` |
| **WHIR CPU** (`4T`, pure CPU) | `r2_f6_4_p24` (116b Johnson) | `14.7 s` setup / `16.1 s` VK auth | `138,416 ms` | `38.6 ms` / `16.2 s` | `726,265 B` | `4,222 MiB` | `0 MiB` |
| **WHIR CPU** (`10T`, pure CPU) | `r2_f6_4_p24` (116b Johnson) | `11.9 s` setup / `12.9 s` VK auth | `75,595 ms` | **`27.1 ms`** / `12.9 s` | `727,001 B` | `4,325 MiB` | `0 MiB` |
| **WHIR GPU** (RTX 5080) | `r1_f6_4_p16` (116b Johnson) | `21.6 s` setup (`13.1 s` cache hit) / `10.1 s` VK auth | `12,098 ms` (`11,468 ms` min) | `40.8 ms` / `11.6 s` | `1,194,737 B` | `3,219 MiB` | `581 MiB` |
| **WHIR GPU** (RTX 5080) | `r2_f6_4_p24` (116b Johnson) | `23.1 s` setup (`14.4 s` cache hit) / `14.1 s` VK auth | `13,645 ms` (`12,173 ms` min) | `47.5 ms` / `15.6 s` | `727,417 B` | `3,951 MiB` | `1,159 MiB` |
| **WHIR GPU** (RTX 5080) | **`r3_f6_4_p24`** (116b Johnson, `ood=2`) | `25.9 s` setup (`15.6 s` cache hit) / `21.8 s` VK auth | `15,652 ms` (`15,009 ms` min) | **`27.8 ms`** / `23.3 s` | `570,297 B` | `5,393 MiB` | `2,315 MiB` |
| **WHIR GPU** (RTX 5080) | `r2_f6_4_p24_unique` (116b UniqueDecoding) | `23.6 s` setup (`13.8 s` cache hit) / `15.8 s` VK auth | `13,814 ms` (`11,101 ms` min) | `50.5 ms` / `17.6 s` | `1,248,976 B` | `3,932 MiB` | `1,159 MiB` |
| **WHIR GPU** (RTX 5080) | `r3_f6_4_p24_unique` (116b UniqueDecoding) | `28.1 s` setup (`18.8 s` cache hit) / `22.5 s` VK auth | `17,422 ms` (`14,484 ms` min) | `59.9 ms` / `24.2 s` | `1,193,904 B` | `5,387 MiB` | `2,315 MiB` |

### Key Axis 1 Takeaways
- **Why Flock crushes WHIR on SHA-256-heavy single-release proving**: Bitwise SHA-256 operations are native in `GF(2)` (Flock) with zero bit-decomposition overhead, whereas 30 SHA-256 blocks expand to `967,365` R1CS constraints in 31-bit KoalaBear (WHIR). Result: Flock 4T CPU proves `ESPQGCSTMTv1` **`10.4x–13.5x` faster** (`1.16 s` vs. `12.1–15.7 s` RTX 5080 GPU) with **`3.4x–4.3x` smaller wire proofs** (`167 KiB` vs. `570–727 KiB`) and zero GPU.
- **Why WHIR wins on amortized verification & GPU acceleration**: Once the fixed circuit VK (`105.9 MB` Key-Cache v4) is authenticated once in `shz-whir-verifier serve`, pure-CPU WHIR verifies each proof in **`27.8 ms` (`r3_f6_4_p24`)** — **`31.9x` faster than Flock's `888 ms` (`2,675 ms` wall)** per verification on generic R1CS! And RTX 5080 accelerates WHIR proving by **`10.14x` vs. 4T WHIR CPU** (`13.6 s` vs. `138.4 s`) and **`5.54x` vs. 10T WHIR CPU** (`75.6 s`) with lower host RSS (`3,951 MiB` vs. `4,325 MiB`).
- **Bit-exact VK Parity**: CPU and GPU WHIR emit the exact same `vk_sha256` (`a9c2ca5cbeeaedd881172a4d6a9ba20fab7c63dc016a2802caf836e952d64a29` for `r2_f6_4_p24`).

### Adversarial & Negative Control Parity Matrix (`ESPQGCSTMTv1`)

| Control Category | Flock (`FM06`) | Production WHIR (`SHZW01`) |
|---|---|---|
| Malformed wire parser controls | `15/15` rejected (`exit 2`) | `16/16` rejected (`exit 2`) |
| Live bad-magic envelope verify | `exit 2` (`parser_rejected`) | `exit 2` (`parser_rejected`) |
| Tampered proof / wrong VK pin | `exit 3` (`crypto_rejected`) | `exit 3` (`crypto_rejected`) |
| Dual-copy outpoint substitution (`words 23 & 28`) | Raw self-verify `0`, authoritative verify `exit 3` | Raw self-verify `0`, authoritative verify `exit 3` |
| Semantic negatives (`diverted_beneficiary`, `shortened_csv_5`, `payout_minus_1_sat`) | `3/3` rejected | `3/3` rejected (`exit 4`) |
| Numeric boundaries (2 valid + 3 invalid: `1 sat`, `fee==max_fee`, `fee>max_fee`, `csv<window`, `>MAX_MONEY`) | `5/5` matched (`2` accepted, `3` rejected) | `5/5` matched (`2` proved+verified `0`, `3` rejected `exit 4`) |

---

## 4. Axis 2: SatsHedgeZero Multi-Trade Clearing, `1,024`-Fill Epochs, In-Circuit BIP-340 & Flock Hash Scaling

Where Flock excels at bitwise hash circuits, SatsHedgeZero's high-throughput clearing ledger (`V5P2SortedBtcShaV3`, `V6P2SortedBtcBip340`, `V5LnmJournalBridge`) uses **Poseidon2-native prime-field accounting + EF5 sorted multiset linkage + Bitcoin-facing SHA-256 epoch commitments** (`~2,449–2,525` constraints/fill vs. `443,699` constraints/fill in SHA-256 `LNMJNL01`).

### 4.1 Production WHIR Clearing & Settlement Benchmarks (RTX 5080 + Separate Pure-CPU Verifier)

| Workload / Relation | Profile | Constraints (`cons/fill`) | Cold GPU Setup | Warm Prove (med) | Throughput | CPU Verify Warm (`vk_auth`) | Proof Bytes (`B/fill`) | Peak RSS | Peak VRAM |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|
| `LNMJNL01` canonical 4-row (anchor + 4 `k=1` shards) | `r1_f6_4_p16` | `443,699` / row | `10.5 s` (shard) | `6.59 s` / row (`3.73 s` anchor) | `0.15 rows/s` | `68.6 ms` (`5.66 s`) | `1,098,362 B` | `1,897 MiB` | `291 MiB` |
| `LNMJNL01` canonical 4-row (anchor + 4 `k=1` shards) | `r2_f6_4_p24` | `443,699` / row | `11.4 s` (shard) | `8.12 s` / row (`4.32 s` anchor) | `0.12 rows/s` | `52.1 ms` (`6.65 s`) | `665,298 B` | `2,254 MiB` | `580 MiB` |
| `V5P2SortedBtcShaV3` `M=64` | `r2_f6_4_p24` | `190,799` (`2,981`) | `8.00 s` | `5.85 s` | `10.5 fills/s` | `31.3 ms` (`4.94 s`) | `640,841 B` (`10,013`) | `1,987 MiB` | `580 MiB` |
| `V5P2SortedBtcShaV3` `M=128` | `r2_f6_4_p24` | `342,688` (`2,677`) | `13.84 s` | `12.00 s` | `10.6 fills/s` | `35.4 ms` (`10.57 s`) | `712,876 B` (`5,569`) | `3,766 MiB` | `1,159 MiB` |
| **`V5P2SortedBtcShaV3` `M=256`** (sub-4 GiB sweet spot) | `r2_f6_4_p24` | `646,457` (`2,525`) | `22.32 s` | **`13.16 s`** | **`19.3 fills/s`** | **`29.0 ms`** (`13.71 s`) | `721,368 B` (`2,818`) | **`3,964 MiB`** | `1,159 MiB` |
| `V5P2SortedBtcShaV3` `M=256` | `r1_f6_4_p16` | `646,457` (`2,525`) | `21.68 s` | `13.92 s` | `18.4 fills/s` | `76.0 ms` (`9.78 s`) | `1,191,536 B` (`4,654`) | `3,290 MiB` | `581 MiB` |
| **`V5P2SortedBtcShaV3` `M=256`** (smallest proof) | **`r3_f6_4_p24`** | `646,457` (`2,525`) | `24.91 s` | `16.10 s` | `15.5 fills/s` | **`21.8 ms`** (`26.10 s`) | **`562,488 B` (`2,197`)** | `5,412 MiB` | `2,315 MiB` |
| `V5P2SortedBtcShaV3` `M=256` (`UniqueDecoding` [ACFY24]) | `r2_f6_4_p24_unique` | `646,457` (`2,525`) | `19.82 s` | **`13.11 s`** | **`18.9 fills/s`** | `44.3 ms` (`13.47 s`) | `1,248,776 B` (`4,878`) | `3,983 MiB` | `1,159 MiB` |
| `V5P2SortedBtcShaV3` `M=256` (UniqueDecoding) | `r3_f6_4_p24_unique` | `646,457` (`2,525`) | `22.28 s` | `17.82 s` | `14.5 fills/s` | `68.8 ms` (`28.01 s`) | `1,186,760 B` (`4,636`) | `5,389 MiB` | `2,315 MiB` |
| `V5P2SortedBtcShaV3` `M=512` | `r2_f6_4_p24` | `1,253,986` (`2,449`) | `43.63 s` | `32.87 s` | `16.6 fills/s` | `41.7 ms` (`25.83 s`) | `763,168 B` (`1,491`) | `7,248 MiB` | `2,316 MiB` |
| **`1,024`-Fill Chained Epoch (`2x512`)** | `r1_f6_4_p16` | `2 x 1,253,986` | warm key | **`40.31 s` total** | **`25.4 fills/s`** | `110.2 ms` total (`17.50 s`) | `2,780,648 B` (`2,715`) | `6,146 MiB` | `1,094 MiB` |
| **`1,024`-Fill Chained Epoch (`4x256`)** | `r2_f6_4_p24` | `4 x 646,457` | warm key | `57.31 s` total | `17.9 fills/s` | `166.0 ms` total (`13.09 s`) | `2,886,496 B` (`2,819`) | **`3,995 MiB`** | `1,159 MiB` |
| **`1,024`-Fill Chained Epoch (`2x512`)** | `r2_f6_4_p24` | `2 x 1,253,986` | warm key | `68.09 s` total | `15.0 fills/s` | **`79.3 ms` total (`0.077 ms/fill`)** | **`1,523,200 B` (`1,488`)** | `7,670 MiB` | `2,316 MiB` |
| **`V6P2SortedBtcBip340` `M=64`** (real in-circuit Oracle + FROST BIP-340 Schnorr) | `r1_f6_4_p16` | `1,003,646` | `30.05 s` | `17.73 s` | `3.7 fills/s` | `38.9 ms` | `1,379,180 B` | **`5,999 MiB`** | `1,094 MiB` |
| `V6P2SortedBtcBip340` `M=64` (in-circuit BIP-340) | `r2_f6_4_p24` | `1,003,646` | `36.19 s` | `24.92 s` | `2.7 fills/s` | **`28.1 ms`** | `752,504 B` | `7,513 MiB` | `2,316 MiB` |
| `V5LnmJournalBridge` `M=128` (binds 276B `LNMJNL01`) | `r2_f6_4_p24` | `532,270` | `14.47 s` | `11.53 s` | `12.0 fills/s` | `32.4 ms` | `712,392 B` | `3,880 MiB` | `1,159 MiB` |

*(GPU telemetry confirmed `cpu_fallback_dft_calls = 0` across every GPU run; remaining bottleneck in `V5 M=256` is CPU `spark_products` at `5.52 s` of `13.16 s`, a clear future GPU kernel offload target.)*

### 4.2 Live Flock Fused Hash Benchmarks (Same Ryzen AI 9 365 CPU, AVX-512 + GFNI + SHA-NI)

| Flock Benchmark | Threads | Compressions (`m`) | Best Prove | Throughput | Verify | Proof Bytes | Peak Heap |
|---|---:|---:|---:|---:|---:|---:|---:|
| `sha2_proof` (hybrid GF(2) R1CS) | 4T | `128` (`m=22`) | `108.42 ms` | `1,181 H/s` | `71.47 ms` | `307,676 B` | `562 MiB` |
| `sha2_proof` (hybrid GF(2) R1CS) | 4T | `1,024` (`m=25`) | `110.82 ms` | `9,240 H/s` | `45.11 ms` | `374,156 B` | `626 MiB` |
| `sha2_proof` (hybrid GF(2) R1CS) | 10T | `4,096` (`m=27`) | **`212.04 ms`** | **`19,317 H/s`** | **`35.32 ms`** | `407,452 B` | `861 MiB` |
| `blake3_proof` (fused GF(2) R1CS) | 4T | `1,024` (`m=24`) | `158.08 ms` | `6,478 H/s` | `47.21 ms` | `323,676 B` | `559 MiB` |
| `blake3_proof` (fused GF(2) R1CS) | 10T | `4,096` (`m=26`) | `156.66 ms` | `26,145 H/s` | `44.48 ms` | `375,020 B` | `683 MiB` |
| `blake3_proof` (fused GF(2) R1CS) | 4T | `16,384` (`m=28`) | **`480.08 ms`** | **`34,128 H/s`** | `41.88 ms` | `329,244 B` | `1,116 MiB` |

---

## 5. Axis 3: Architectural Verdict — WHIR vs. Flock for SatsHedgeZero

Our live matched-hardware data shows that **WHIR and Flock are strongly complementary, not substitutes**:

| Dimension | Production WHIR (`shz-whir` + RTX 5080) | Flock (`succinctlabs/flock@d5050a6b`) | Winner |
|---|---|---|---|
| **SHA-256 / Bitwise Single-Release Proofs** (`ESPQGCSTMTv1`, 30 SHA-256) | `12.1–15.7 s` GPU (`570–727 KiB`) | **`1.16 s` 4T CPU (`167 KiB`)** | **Flock** (`10.4x` faster prove, `3.4x` smaller proof, zero GPU) |
| **Pure Hash Throughput** (SHA-256 / BLAKE3 batching) | SHA-256 is prime-field-heavy (`~24k` cons/block) | **`19.3k SHA-256 H/s`, `34.1k BLAKE3 H/s` on CPU** | **Flock** |
| **High-TPS Exchange Clearing** (`V5P2SortedBtcShaV3`, `1,024`-fill epochs) | **`25.4 fills/s` (`40.3 s` / 1,024 fills), `1,488 B/fill`, `79.3 ms` warm verify** | No Poseidon2 / field-native multiset / SHZ clearing circuit implemented | **WHIR** |
| **In-Circuit Bitcoin Signatures** (`V6` BIP-340 Oracle + FROST Schnorr) | **Implemented & verified (`17.7 s` GPU, `38.9 ms` verify, `<= 6 GiB` RSS)** | Requires non-native secp256k1 over `GF(2)` (not implemented) | **WHIR** |
| **Amortized Verifier Latency** (general application R1CS) | **`21.8–47.5 ms` warm CPU** (after 1x per-circuit VK auth) | `888 ms` (`2.67 s` wall) per call on generic R1CS | **WHIR** (`31.9x` faster steady-state verify) |
| **Cold 1-Shot Verification** (unamortized single check) | `10.1–26.1 s` (dominated by `vk.authenticate()`) | **`2.67 s` wall (`888 ms` verify)** | **Flock** |
| **GPU Acceleration (CUDA 12.8, arbitrary R1CS)** | **Native Blackwell `sm_120` (`5.54x–10.14x` vs. WHIR CPU)** | `cuda-ghash` needs CUDA 13.3 `clmad` & BLAKE3-only | **WHIR** |
| **Theorem-Backed Soundness & PQ Posture** | Two proved RS-IOP regimes gated in CI (`UniqueDecoding` [ACFY24] & `JohnsonBound` [Bordage et al. CCC 2026 + BCSS25]); `CapacityBound` rejected; `92.3–100.6b` interactive (0 PoW), `113.6–116.4b` ROM+PoW, `119.8b` classical / `81.3b` BHT quantum Poseidon2 Merkle (`<128b` PQ until digest widened); non-interactive soundness relies on ROM + verifier implementation | Hash-based Ligerito PCS over binary field (`GF(2)`); no discrete-log assumption; SHA-256/BLAKE3 256-bit Merkle commitments | **WHIR** has pinned 4-layer CI gate across both proved regimes; **Flock** has 256-bit Merkle digests (`~85b` BHT / `128b` classical) |
| **On-Chain Bitcoin L1 / BitVM3 Enforcement** | Trace-VM V2 + macro garbling pipeline exists (`bitvm3_onchain_verified = false`) | Separate PQGC-06 garbled-circuit track (`custody_authorized = false`) | **Neither yet custody-authorized** |

### Recommended Production Split for SatsHedgeZero
1. **Use Flock (`FM06`)** for **Espresso Vault single-release proofs (`ESPQGCSTMTv1`)** and any SHA-256/BLAKE3-dominated Bitcoin script transcript verification where sub-2s CPU proving and `167 KiB` frames without a GPU matter most.
2. **Use Production WHIR (`shz-whir` + `shz-whir-verifier serve`)** for **exchange-scale clearing epochs (`V5P2SortedBtcShaV3 4x256` at `< 4 GiB` RSS / `17.9 fills/s` or `2x512 r1` at `25.4 fills/s`)**, **in-circuit BIP-340 Schnorr Oracle & FROST authentication (`V6`)**, **canonical `LNMJNL01` batch proofs**, and **high-frequency verifier services** where `21.8–47.5 ms` warm verification eliminates verifier bottlenecks.

---

## 6. CLI Quickstart & Reproducibility

```bash
# 1. Build pure-CPU zero-CUDA verifier & CPU prover
cargo build --manifest-path crates/shz-whir/Cargo.toml --locked --release \
  --bin shz-whir-verifier --bin shz-whir-prover

# 2. Verify zero CUDA linkage, fail-closed GPU rejection, and pinned 4-layer soundness release gate
ldd crates/shz-whir/target/release/shz-whir-verifier
crates/shz-whir/target/release/shz-whir-verifier soundness-gate --all-production
crates/shz-whir/target/release/shz-whir-prover self-test --backend cpu
! crates/shz-whir/target/release/shz-whir-prover self-test --backend gpu

# 3. Build CUDA GPU prover (CUDA 12.8+, Blackwell sm_120)
cargo build --manifest-path crates/shz-whir/Cargo.toml --locked --release \
  --features gpu --bin shz-whir-prover

# 4. Prove a 1,024-fill chained clearing epoch (4x256, <4 GiB RSS) on GPU using Key-Cache v4
crates/shz-whir/target/release/shz-whir-prover prove-clearing \
  --variant v5_p2_sorted_btc_v3 --fills 256 --shards 4 --profile r2_f6_4_p24 \
  --backend gpu --vram-cap-mib 12288 --key-cache /tmp/shz_kc4 \
  --out /tmp/epoch.shzw01 --vk-out /tmp/epoch.vk.bin

# 5. Cold-verify in separate pure-CPU verifier and emit ShzWhirReceiptV1
crates/shz-whir/target/release/shz-whir-verifier verify /tmp/epoch_s0.shzw01 \
  --vk /tmp/epoch.vk.bin --out-receipt /tmp/epoch_s0.receipt.json

# 6. Audit envelope, 16 parser controls, and receipt via root shz CLI
cargo run --locked --bin shz -- whir-inspect-envelope /tmp/epoch_s0.shzw01
cargo run --locked --bin shz -- whir-parser-controls /tmp/epoch_s0.shzw01
cargo run --locked --bin shz -- whir-verify-receipt /tmp/epoch_s0.receipt.json \
  experimental/shz-auction-ledger-p2-btc/v3 <statement_sha256_hex> <vk_sha256_hex>
```
