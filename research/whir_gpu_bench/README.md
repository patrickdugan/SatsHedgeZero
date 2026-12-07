# RTX 5080 (`sm_120`) GPU Benchmark for Plonky3 WHIR Proving

MIT-licensed standalone CUDA + Plonky3 benchmark evaluating GPU acceleration for transparent KoalaBear (`P = 2^31 - 2^24 + 1`) + QuinticTrinomial (`X^5 + X^2 - 1`) + Poseidon2-24/16 WHIR proving across SatsHedgeZero clearing and Lightninger PQ-05 scales (`2^16` through `2^25` variables).

## Architecture

- [`cuda/whir_gpu.cu`](cuda/whir_gpu.cu): Custom CUDA kernels targeting NVIDIA Blackwell (`sm_120`, CUDA `12.8.93`):
  - Multi-stage radix-2 KoalaBear NTT (`koalabear_dft_batch`) with precomputed twiddle tables in constant/global memory.
  - Poseidon2-KoalaBear width-24 leaf sponge + width-16 internal-node compression Merkle tree builder (`poseidon2_merkle_tree`) with pruned authentication-path extraction matching `p3_merkle_tree` bit-for-bit.
  - Fused zero-copy `DFT + Merkle` VRAM pipeline avoiding PCIe round-trips between polynomial evaluation and Merkle commitment.
  - Parallel `Poseidon2-16` Fiat-Shamir PoW grinder producing witnesses verified directly by `p3_challenger::DuplexChallenger::check_witness`.
- [`src/lib.rs`](src/lib.rs): Drop-in Plonky3 `TwoAdicSubgroupDft<KoalaBear>` (`CudaKoalaDft`) and `Mmcs<KoalaBear>` (`CudaPoseidon2Mmcs`) trait implementations plugging directly into upstream `p3_whir::WhirProver` (pinned `Client-Side-Proving/Plonky3@458ef546`).
- [`src/bin/whir_gpu_bench.rs`](src/bin/whir_gpu_bench.rs): Differential bit-exactness qualification harness + end-to-end / fused-commit / PoW benchmark runner emitting [`receipts/rtx5080_whir_benchmark.json`](receipts/rtx5080_whir_benchmark.json).

## Qualification

All four GPU kernels are qualified bit-for-bit against upstream Plonky3 CPU before timing:
1. `CudaKoalaDft::dft_batch` == `Radix2DitParallel::dft_batch` (exact `u32` match across all cosets/rows).
2. `CudaPoseidon2Mmcs::commit` & `open_batch` == CPU `MerkleTreeMmcs` (exact 8-word root digest and pruned sibling openings).
3. Fused zero-copy VRAM `DFT + Merkle` == CPU `DFT + Merkle` (exact 8-word root digest at `nvars = 18..25`).
4. GPU `Poseidon2-16` PoW witness accepted by Plonky3 `DuplexChallenger::check_witness` at `16`, `20`, and `22` bits.

## Measured Results (`NVIDIA GeForce RTX 5080 Laptop GPU`, `sm_120`, 60 SMs, CUDA 12.8.93 vs 4-thread CPU)

### 1. Fused Zero-Copy VRAM Commit (`NTT + Poseidon2-24/16 Merkle`)

| `nvars` | Elements | 4T CPU | RTX 5080 Wall | RTX 5080 Kernel | Wall Speedup | Kernel Speedup | Exact Root |
|---|---:|---:|---:|---:|---:|---:|:---:|
| `18` | 1,048,576 | 60.4 ms | **2.7 ms** | 1.0 ms | **22.46×** | **59.77×** | `true` |
| `20` (SHZ 1/2-row) | 4,194,304 | 187.1 ms | **5.6 ms** | 1.6 ms | **33.52×** | **116.48×** | `true` |
| `22` (SHZ 3-trade) | 16,777,216 | 864.8 ms | **43.7 ms** | 9.4 ms | **19.79×** | **92.09×** | `true` |
| `24` (SPARK fixed/read) | 33,554,432 | 1,230.6 ms | **46.2 ms** | 17.7 ms | **26.66×** | **69.41×** | `true` |
| `25` (PQ-05 SPARK) | 67,108,864 | 2,605.4 ms | **89.2 ms** | 38.5 ms | **29.20×** | **67.62×** | `true` |

### 2. End-to-End Drop-In `p3_whir::WhirProver` (116-bit `JohnsonBound`, Upstream `WhirVerifier` Accepted)

| `nvars` | Scale Role | 4T CPU Total | RTX 5080 Total | Commit Speedup | Total Speedup | GPU Kernel | Peak VRAM |
|---|---:|---:|---:|---:|---:|---:|---:|
| `16` | Control | 94.5 ms | **70.2 ms** | 3.64× | 1.35× | 2.3 ms | 6.0 MiB |
| `18` | Medium table | 279.9 ms | **119.4 ms** | 4.27× | 2.34× | 3.4 ms | 24.1 MiB |
| `20` | SHZ 1/2-row witness | 1,013.5 ms | **294.9 ms** | 5.62× | **3.44×** | 8.1 ms | 96.5 MiB |
| `22` | SHZ 3-trade / 4-row witness | 4,196.1 ms | **1,486.6 ms** | 3.59× | **2.82×** | 41.9 ms | 386.0 MiB |
| `24` | SPARK fixed/read | 8,097.3 ms | **3,513.7 ms** | 3.69× | **2.30×** | 103.1 ms | 706.0 MiB |
| `25` | PQ-05 full SPARK table | 22,497.4 ms | **13,970.1 ms** | 2.87× | 1.61× | 211.4 ms | 1,412.0 MiB |

### 3. `Poseidon2-16` PoW Grinding (`DuplexChallenger::check_witness` Verified)

| PoW Bits | 4T CPU | RTX 5080 Wall | RTX 5080 Kernel | Throughput | Speedup |
|---:|---:|---:|---:|---:|---:|
| `16` | 1.16 ms | 3.94 ms | 0.18 ms | 5,806.8 MH/s | 0.29× (launch overhead) |
| `20` | 188.31 ms | **5.63 ms** | 2.45 ms | 3,422.2 MH/s | **33.43×** |
| `22` | 151.15 ms | **11.41 ms** | 8.59 ms | 3,906.1 MH/s | **13.24×** |

## Engineering Takeaway

Pure GPU NTT + Poseidon2 Merkle runs **`60×–116×`** faster than 4-thread CPU (`38.5 ms` for `67.1M` KoalaBear elements, using `1,412 MiB` VRAM), and zero-copy VRAM commit reaches **`20×–33.5×`** wall speedup. Unmodified `p3_whir::WhirProver` reaches `1.6×–3.4×` total speedup because upstream `p3_whir` keeps sumcheck folding on CPU and copies evaluated codewords across PCIe between `TwoAdicSubgroupDft::dft_batch` and `Mmcs::commit`. Moving WHIR sumcheck folding onto device-resident buffers would unlock the full `20×+` end-to-end speedup for Spartan-WHIR SPARK proving.

## Reproducible Command (Linux / WSL2 with CUDA Toolkit)

```bash
RAYON_NUM_THREADS=4 cargo run --release --bin whir_gpu_bench -- --out receipts/whir_gpu01_kernels.json
```

## WHIR-GPU-01: Zero-Fork GPU SPARK Prover & Settlement Integration

`src/gpu_spark.rs` adds an experimental zero-fork `GpuSparkProvingKey` accelerating all 5 `spartan-whir@14d6da42` SPARK WHIR commitments/openings and batched Split-Eq MLE evaluations on RTX 5080 (`sm_120`) under a hard 12 GiB VRAM cap (`whir_gpu_set_vram_cap`), wired into `research/whir_batch_settlement` behind optional `--features gpu` (`--backend gpu --vram-cap-mib 12288`) while keeping the default CPU build pure safe Rust with zero CUDA dependencies and keeping verification strictly CPU-only.

- Receipts: [`receipts/whir_gpu01_kernels.json`](receipts/whir_gpu01_kernels.json), [`receipts/whir_gpu01_settlement_1_8_32_128.json`](receipts/whir_gpu01_settlement_1_8_32_128.json), [`receipts/whir_gpu01_pcs_boundary_and_failures.json`](receipts/whir_gpu01_pcs_boundary_and_failures.json), [`receipts/WHIR_GPU01_STATUS.json`](receipts/WHIR_GPU01_STATUS.json).
- Status: **Experimental only (`production_ready: false`)** — all 202/202 generated GPU proofs across 1, 8, 32, and 128-row settlement workloads were independently verified by the unmodified pure-CPU verifier with identical `vk_sha256` (`718d6ab0...` anchor, `2c63be2e...` `k=1` shard).

