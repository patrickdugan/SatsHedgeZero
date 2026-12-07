//! Paired CPU vs NVIDIA Blackwell RTX 5080 (sm_120) GPU Benchmark for Plonky3 WHIR Proving
//! over KoalaBear quintic extension (`X^5 + X^2 - 1`) and Poseidon2 (`w24` leaf / `w16` compress).

use std::{fs, path::PathBuf, time::Instant};

use p3_challenger::{CanObserve, DuplexChallenger, GrindingChallenger};
use p3_commit::{Mmcs, MultilinearPcs};
use p3_dft::{Radix2DFTSmallBatch, TwoAdicSubgroupDft};
use p3_field::{PrimeCharacteristicRing, PrimeField32, TwoAdicField};
use p3_koala_bear::{KoalaBear as KB, default_koalabear_poseidon2_16};
use p3_matrix::{Matrix, dense::RowMajorMatrix};
use p3_sumcheck::{
    OpeningBatch, OpeningProtocol, TableShape, TableSpec,
    layout::{Layout, PrefixProver, Table},
};
use p3_whir::{
    fiat_shamir::domain_separator::DomainSeparator,
    parameters::{FoldingFactor, ProtocolParameters, SecurityAssumption, WhirConfig},
    pcs::prover::WhirProver,
};
use serde_json::json;
use shz_whir_gpu_bench::{
    CpuPoseidonMmcs, CudaKoalaDft, CudaPoseidon2Mmcs, free_gpu_scratch, gpu_fused_dft_and_merkle,
    gpu_poseidon2_grind, query_gpu_info,
};
use spartan_whir::{
    PoseidonChallenger, QuinticExtension as EF, poseidon_challenger, poseidon_merkle_compress,
    poseidon_merkle_hash,
};

type CpuWhirPcs = WhirProver<
    EF,
    KB,
    Radix2DFTSmallBatch<KB>,
    CpuPoseidonMmcs,
    PoseidonChallenger,
    PrefixProver<KB, EF>,
>;

type GpuWhirPcs = WhirProver<
    EF,
    KB,
    CudaKoalaDft,
    CudaPoseidon2Mmcs,
    PoseidonChallenger,
    PrefixProver<KB, EF>,
>;

fn det_poly(len: usize, seed: u64) -> Vec<KB> {
    let mut x = seed ^ 0x9e37_79b9_7f4a_7c15;
    let mut out = Vec::with_capacity(len);
    for _ in 0..len {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        out.push(KB::from_u32((x as u32) % 2130706433));
    }
    out
}

fn qualify_gpu_bit_exact(dft_gpu: &CudaKoalaDft, mmcs_gpu: &CudaPoseidon2Mmcs) {
    println!("=== 1. BIT-EXACT GPU VS PLONKY3 CPU QUALIFICATION ===");
    let dft_cpu = Radix2DFTSmallBatch::<KB>::default();
    let mmcs_cpu = CpuPoseidonMmcs::new(poseidon_merkle_hash(), poseidon_merkle_compress(), 0);

    // 1a. Base-field DFT bit-exactness
    for &(h, w) in &[(64usize, 16usize), (1024, 32), (4096, 80)] {
        let vals = det_poly(h * w, (h * 1000 + w) as u64);
        let m_cpu = dft_cpu.dft_batch(RowMajorMatrix::new(vals.clone(), w)).to_row_major_matrix();
        let m_gpu = dft_gpu.dft_batch(RowMajorMatrix::new(vals, w)).to_row_major_matrix();
        assert_eq!(m_cpu.values, m_gpu.values, "DFT mismatch for {h}x{w}");
    }
    println!("  [OK] CudaKoalaDft::dft_batch matches Radix2DFTSmallBatch BIT-FOR-BIT (base + ext width 80)");

    // 1b. Poseidon2-24/16 Merkle tree + pruned multi-opening bit-exactness
    for &(h, w) in &[(64usize, 16usize), (512, 64), (2048, 80)] {
        let vals = det_poly(h * w, (h * 777 + w) as u64);
        let (cap_cpu, pd_cpu) = mmcs_cpu.commit_matrix(RowMajorMatrix::new(vals.clone(), w));
        let (cap_gpu, pd_gpu) = mmcs_gpu.commit_matrix(RowMajorMatrix::new(vals, w));
        assert_eq!(cap_cpu.roots(), cap_gpu.roots(), "Merkle root mismatch for {h}x{w}");

        let indices = vec![0, 1, 5, 17, h / 2, h - 1];
        let (ov_cpu, mp_cpu) = mmcs_cpu.open_multi_batch(&indices, &pd_cpu);
        let (ov_gpu, mp_gpu) = mmcs_gpu.open_multi_batch(&indices, &pd_gpu);
        assert_eq!(ov_cpu, ov_gpu);
        assert_eq!(mp_cpu.sibling_hashes, mp_gpu.sibling_hashes, "PrunedMerklePaths mismatch");
        mmcs_cpu
            .verify_multi_batch(&cap_gpu, &[p3_matrix::Dimensions { width: w, height: h }], &indices, &ov_gpu, &mp_gpu)
            .expect("CPU verifier must accept GPU Merkle multiproof");
    }
    println!("  [OK] CudaPoseidon2Mmcs matches MerkleTreeMmcs BIT-FOR-BIT (cap root + PrunedMerklePaths)");

    // 1c. Fused zero-copy DFT + Merkle bit-exactness
    {
        let (h, w) = (1024usize, 32usize);
        let vals = det_poly(h * w, 0xF05E_D001);
        let dft_cpu_out = dft_cpu.dft_batch(RowMajorMatrix::new(vals.clone(), w)).to_row_major_matrix();
        let (cap_cpu, _) = mmcs_cpu.commit_matrix(dft_cpu_out);
        let h_in: Vec<u32> = vals.iter().map(|x| x.as_canonical_u32()).collect();
        let omega = KB::two_adic_generator(h.ilog2() as usize).as_canonical_u32();
        let (_, layers, _) = gpu_fused_dft_and_merkle(&h_in, h, w, omega, false).unwrap();
        let gpu_root: [KB; 8] = std::array::from_fn(|i| KB::from_u32(layers[layers.len() - 8 + i]));
        assert_eq!(cap_cpu.roots()[0], gpu_root, "fused DFT+Merkle root mismatch");
    }
    println!("  [OK] Fused GPU DFT+Poseidon2-Merkle matches CPU root BIT-FOR-BIT");

    // 1d. Poseidon2-16 DuplexChallenger PoW Grinder bit-exactness
    {
        let mut ch = DuplexChallenger::<KB, _, 16, 8>::new(default_koalabear_poseidon2_16());
        ch.observe(KB::from_u32(1234567));
        ch.observe(KB::from_u32(7654321));
        // Input buffer currently has 2 elements; flush via sample_bits? No, let's test fresh post-duplex state
        // by observing 8 elements so input_buffer is empty and sponge_state is exact!
        for k in 0u32..6 {
            ch.observe(KB::from_u32(k + 10));
        }
        // Derive exact 16-word state using independent permutation of the 8 observed inputs (length tag 8 at lane 8)
        let mut st = [KB::ZERO; 16];
        st[0] = KB::from_u32(1234567);
        st[1] = KB::from_u32(7654321);
        for k in 0..6 {
            st[2 + k] = KB::from_u32(k as u32 + 10);
        }
        st[8] = KB::from_u32(8);
        use p3_symmetric::Permutation;
        default_koalabear_poseidon2_16().permute_mut(&mut st);
        let base_u32: [u32; 16] = std::array::from_fn(|i| st[i].as_canonical_u32());
        let (wit_opt, _) = gpu_poseidon2_grind(&base_u32, 0, 16, 0, 1 << 20).unwrap();
        let wit = wit_opt.expect("GPU must find 16-bit PoW witness in 2^20 candidates");
        let mut ch_check = ch.clone();
        assert!(
            ch_check.check_witness(16, KB::from_u32(wit)),
            "GPU PoW witness MUST pass Plonky3 DuplexChallenger::check_witness!"
        );
        println!("  [OK] GPU Poseidon2-16 PoW grinder witness={wit} passed Plonky3 check_witness(16)");
    }
}

fn build_round_rates(num_variables: usize, fold: &FoldingFactor, start_lir: usize) -> Vec<usize> {
    let sched = fold.compute_folding_schedule(num_variables).expect("folding schedule");
    let num_rounds = sched.len().saturating_sub(1);
    let mut rates = Vec::with_capacity(num_rounds);
    let mut rate = start_lir;
    for &f in sched.iter().take(num_rounds) {
        rate += f.saturating_sub(1);
        rates.push(rate);
    }
    rates
}

fn main() {
    let gpu_info = query_gpu_info().expect("CUDA GPU required");
    println!("=== RTX 5080 BLACKWELL WHIR GPU PROVER BENCHMARK ===");
    println!(
        "Device: {} | {} | {} SMs | VRAM: {:.0} MiB free / {:.0} MiB total\n",
        gpu_info.name,
        gpu_info.compute_capability,
        gpu_info.sm_count,
        gpu_info.free_vram_mib,
        gpu_info.total_vram_mib
    );

    let dft_gpu = CudaKoalaDft::default();
    let mmcs_gpu = CudaPoseidon2Mmcs::new();
    qualify_gpu_bit_exact(&dft_gpu, &mmcs_gpu);

    // -----------------------------------------------------------------------
    // 2. Paired End-to-End WHIR Prover Benchmark (CPU parallel vs RTX 5080 GPU)
    //    Exact 116-bit classical JohnsonBound quintic KoalaBear configs matching
    //    SatsHedgeZero / PQ-05 witness and SPARK table sizes!
    // -----------------------------------------------------------------------
    println!("\n=== 2. END-TO-END WHIR PROVING: CPU (PARALLEL) VS RTX 5080 (sm_120) GPU ===");
    let cases: &[(usize, usize, usize, usize, &str)] = &[
        (16, 4, 2, 16, "control-scale (2^16)"),
        (18, 4, 2, 16, "medium-table (2^18)"),
        (20, 4, 2, 16, "SHZ 1-row/2-row witness (2^20)"),
        (22, 4, 2, 16, "SHZ 3-trade/4-row witness & audit (2^22)"),
        (24, 6, 1, 18, "SHZ SPARK fixed/read scale (2^24)"),
        (25, 6, 1, 22, "SHZ PQ-05 full SPARK table (2^25)"),
    ];

    let mut whir_results = Vec::new();
    let dft_cpu = Radix2DFTSmallBatch::<KB>::default();
    let mmcs_cpu = CpuPoseidonMmcs::new(poseidon_merkle_hash(), poseidon_merkle_compress(), 0);

    for &(nvars, fold0, start_lir, pow_bits, desc) in cases {
        let folding_factor = FoldingFactor::ConstantFromSecondRound(fold0, 4);
        let params = ProtocolParameters {
            security_level: 116,
            pow_bits,
            round_log_inv_rates: build_round_rates(nvars, &folding_factor, start_lir),
            folding_factor,
            soundness_type: SecurityAssumption::JohnsonBound,
            starting_log_inv_rate: start_lir,
        };
        let config = WhirConfig::<EF, KB, PoseidonChallenger>::new(nvars, params)
            .unwrap_or_else(|e| panic!("WhirConfig failed for nvars={nvars}: {e:?}"));

        let poly_vals = det_poly(1usize << nvars, 0x5748_4952_0000 + nvars as u64);
        let spec = TableSpec::new(
            TableShape::new(nvars, 1),
            vec![OpeningBatch::new(vec![0], vec![])],
        );
        let protocol = OpeningProtocol::new(vec![spec]).pad_to_min_num_variables(fold0);

        let cpu_pcs = CpuWhirPcs::new(config.clone(), dft_cpu.clone(), mmcs_cpu.clone());
        let gpu_pcs = GpuWhirPcs::new(config.clone(), dft_gpu.clone(), mmcs_gpu.clone());

        // --- CPU Run ---
        let witness_cpu = <PrefixProver<KB, EF> as Layout<KB, EF>>::new_witness(
            vec![Table::new(RowMajorMatrix::new_row(poly_vals.clone()))],
            fold0,
        );
        let mut ch_cpu = poseidon_challenger();
        let mut ds_cpu = DomainSeparator::new(vec![]);
        cpu_pcs.add_domain_separator::<8>(&mut ds_cpu);
        ds_cpu.observe_domain_separator(&mut ch_cpu);

        let t_cpu_c = Instant::now();
        let (cap_cpu, pd_cpu) =
            <CpuWhirPcs as MultilinearPcs<EF, PoseidonChallenger>>::commit(&cpu_pcs, witness_cpu, &mut ch_cpu);
        let cpu_commit_ms = t_cpu_c.elapsed().as_secs_f64() * 1000.0;

        let t_cpu_o = Instant::now();
        let proof_cpu = <CpuWhirPcs as MultilinearPcs<EF, PoseidonChallenger>>::open(
            &cpu_pcs,
            pd_cpu,
            protocol.clone(),
            &mut ch_cpu,
        );
        let cpu_open_ms = t_cpu_o.elapsed().as_secs_f64() * 1000.0;
        let cpu_total_ms = cpu_commit_ms + cpu_open_ms;

        // --- GPU Run ---
        dft_gpu.reset_stats();
        mmcs_gpu.reset_stats();
        let witness_gpu = <PrefixProver<KB, EF> as Layout<KB, EF>>::new_witness(
            vec![Table::new(RowMajorMatrix::new_row(poly_vals))],
            fold0,
        );
        let mut ch_gpu = poseidon_challenger();
        let mut ds_gpu = DomainSeparator::new(vec![]);
        gpu_pcs.add_domain_separator::<8>(&mut ds_gpu);
        ds_gpu.observe_domain_separator(&mut ch_gpu);

        let t_gpu_c = Instant::now();
        let (cap_gpu, pd_gpu) =
            <GpuWhirPcs as MultilinearPcs<EF, PoseidonChallenger>>::commit(&gpu_pcs, witness_gpu, &mut ch_gpu);
        let gpu_commit_ms = t_gpu_c.elapsed().as_secs_f64() * 1000.0;
        let commit_dft_stats = dft_gpu.snapshot_stats();
        let commit_mmcs_stats = mmcs_gpu.snapshot_stats();

        let t_gpu_o = Instant::now();
        let proof_gpu = <GpuWhirPcs as MultilinearPcs<EF, PoseidonChallenger>>::open(
            &gpu_pcs,
            pd_gpu,
            protocol.clone(),
            &mut ch_gpu,
        );
        let gpu_open_ms = t_gpu_o.elapsed().as_secs_f64() * 1000.0;
        let gpu_total_ms = gpu_commit_ms + gpu_open_ms;
        let total_dft_stats = dft_gpu.snapshot_stats();
        let total_mmcs_stats = mmcs_gpu.snapshot_stats();

        // Bit-for-bit equality check & upstream CPU verification of GPU proof!
        assert_eq!(cap_cpu.roots(), cap_gpu.roots(), "Merkle cap root mismatch for nvars={nvars}");
        let proof_cpu_bytes = bincode::serialize(&proof_cpu).unwrap();
        let proof_gpu_bytes = bincode::serialize(&proof_gpu).unwrap();

        let t_ver = Instant::now();
        let mut ch_v = poseidon_challenger();
        let mut ds_v = DomainSeparator::new(vec![]);
        gpu_pcs.add_domain_separator::<8>(&mut ds_v);
        ds_v.observe_domain_separator(&mut ch_v);
        <GpuWhirPcs as MultilinearPcs<EF, PoseidonChallenger>>::verify(
            &gpu_pcs,
            &cap_gpu,
            &proof_gpu,
            &mut ch_v,
            protocol,
        )
        .expect("Upstream WhirVerifier MUST accept RTX 5080 GPU proof!");
        let verify_ms = t_ver.elapsed().as_secs_f64() * 1000.0;

        let commit_speedup = cpu_commit_ms / gpu_commit_ms;
        let total_speedup = cpu_total_ms / gpu_total_ms;
        let peak_vram_mib = total_dft_stats
            .peak_vram_bytes
            .max(total_mmcs_stats.peak_vram_bytes) as f64
            / (1024.0 * 1024.0);

        println!(
            "  nvars={nvars:2} ({desc:38}): CPU={cpu_total_ms:8.1} ms (commit={cpu_commit_ms:7.1}) | \
             GPU={gpu_total_ms:7.1} ms (commit={gpu_commit_ms:6.1}, kern={:.1}ms, pcie={:.1}ms) | \
             commit={commit_speedup:.2}x total={total_speedup:.2}x | ver={verify_ms:.2}ms | VRAM={peak_vram_mib:.0}MiB | root_eq=true proof_bytes={}",
            total_dft_stats.total_kernel_ms + total_mmcs_stats.total_kernel_ms,
            total_dft_stats.total_h2d_ms
                + total_dft_stats.total_d2h_ms
                + total_mmcs_stats.total_h2d_ms
                + total_mmcs_stats.total_d2h_ms,
            proof_gpu_bytes.len()
        );

        whir_results.push(json!({
            "nvars": nvars,
            "description": desc,
            "folding_factor": fold0,
            "starting_log_inv_rate": start_lir,
            "pow_bits": pow_bits,
            "security_bits": 116,
            "soundness": "JohnsonBound",
            "merkle_root_bit_exact_match": true,
            "proof_bytes_exact_match": proof_cpu_bytes == proof_gpu_bytes,
            "upstream_verifier_accepted": true,
            "proof_bytes": proof_gpu_bytes.len(),
            "cpu_commit_ms": (cpu_commit_ms * 100.0).round() / 100.0,
            "cpu_open_ms": (cpu_open_ms * 100.0).round() / 100.0,
            "cpu_total_ms": (cpu_total_ms * 100.0).round() / 100.0,
            "gpu_commit_ms": (gpu_commit_ms * 100.0).round() / 100.0,
            "gpu_open_ms": (gpu_open_ms * 100.0).round() / 100.0,
            "gpu_total_ms": (gpu_total_ms * 100.0).round() / 100.0,
            "gpu_commit_dft_kernel_ms": (commit_dft_stats.total_kernel_ms * 100.0).round() / 100.0,
            "gpu_commit_merkle_kernel_ms": (commit_mmcs_stats.total_kernel_ms * 100.0).round() / 100.0,
            "gpu_total_kernel_ms": ((total_dft_stats.total_kernel_ms + total_mmcs_stats.total_kernel_ms) * 100.0).round() / 100.0,
            "gpu_total_pcie_ms": ((total_dft_stats.total_h2d_ms + total_dft_stats.total_d2h_ms + total_mmcs_stats.total_h2d_ms + total_mmcs_stats.total_d2h_ms) * 100.0).round() / 100.0,
            "verify_ms": (verify_ms * 100.0).round() / 100.0,
            "commit_speedup_x": (commit_speedup * 100.0).round() / 100.0,
            "total_speedup_x": (total_speedup * 100.0).round() / 100.0,
            "peak_vram_mib": (peak_vram_mib * 10.0).round() / 10.0,
        }));
    }

    // -----------------------------------------------------------------------
    // 3. Fused Zero-Copy GPU Commit (DFT + Poseidon2 Merkle in VRAM, no PCIe bounce)
    // -----------------------------------------------------------------------
    println!("\n=== 3. FUSED ZERO-COPY GPU COMMIT (NTT + POSEIDON2 MERKLE IN VRAM) VS CPU ===");
    let mut fused_results = Vec::new();
    for &(nvars, fold0, lir) in &[(18usize, 4usize, 2usize), (20, 4, 2), (22, 4, 2), (24, 6, 1), (25, 6, 1)] {
        let h = 1usize << (nvars + lir - fold0);
        let w = 1usize << fold0;
        let vals = det_poly(h * w, 0xAA55_0000 + nvars as u64);
        let h_in: Vec<u32> = vals.iter().map(|x| x.as_canonical_u32()).collect();
        let omega = KB::two_adic_generator(h.ilog2() as usize).as_canonical_u32();

        let t_cpu = Instant::now();
        let dft_out = dft_cpu.dft_batch(RowMajorMatrix::new(vals, w)).to_row_major_matrix();
        let (cap_cpu, _) = mmcs_cpu.commit_matrix(dft_out);
        let cpu_ms = t_cpu.elapsed().as_secs_f64() * 1000.0;

        let t_gpu = Instant::now();
        let (_, layers, gt) = gpu_fused_dft_and_merkle(&h_in, h, w, omega, false).unwrap();
        let gpu_wall_ms = t_gpu.elapsed().as_secs_f64() * 1000.0;
        let gpu_root: [KB; 8] = std::array::from_fn(|i| KB::from_u32(layers[layers.len() - 8 + i]));
        assert_eq!(cap_cpu.roots()[0], gpu_root);

        let speedup = cpu_ms / gpu_wall_ms;
        let pure_kernel_speedup = cpu_ms / gt.kernel_ms;
        println!(
            "  nvars={nvars:2} ({h:6} x {w:2} = {:8} elems): CPU={cpu_ms:7.1} ms | \
             GPU_fused={gpu_wall_ms:6.1} ms (kern={:5.1}ms, h2d={:4.1}ms, d2h={:4.1}ms) | \
             wall={speedup:5.2}x kernel={pure_kernel_speedup:6.2}x | VRAM={:.0}MiB",
            h * w,
            gt.kernel_ms,
            gt.h2d_ms,
            gt.d2h_ms,
            gt.peak_vram_bytes as f64 / (1024.0 * 1024.0)
        );
        fused_results.push(json!({
            "nvars": nvars,
            "matrix_height": h,
            "matrix_width": w,
            "total_elements": h * w,
            "cpu_dft_plus_merkle_ms": (cpu_ms * 100.0).round() / 100.0,
            "gpu_fused_wall_ms": (gpu_wall_ms * 100.0).round() / 100.0,
            "gpu_kernel_ms": (gt.kernel_ms * 100.0).round() / 100.0,
            "gpu_h2d_ms": (gt.h2d_ms * 100.0).round() / 100.0,
            "gpu_d2h_ms": (gt.d2h_ms * 100.0).round() / 100.0,
            "wall_speedup_x": (speedup * 100.0).round() / 100.0,
            "pure_kernel_speedup_x": (pure_kernel_speedup * 100.0).round() / 100.0,
            "peak_vram_mib": (gt.peak_vram_bytes as f64 / (1024.0 * 1024.0) * 10.0).round() / 10.0,
            "root_bit_exact_match": true,
        }));
    }

    // -----------------------------------------------------------------------
    // 4. RTX 5080 sm_120 Poseidon2-16 PoW Grinding Benchmark (16, 20, 22 bits)
    // -----------------------------------------------------------------------
    println!("\n=== 4. POSEIDON2-16 POW GRINDING: CPU (PARALLEL) VS RTX 5080 (sm_120) GPU ===");
    let mut grind_results = Vec::new();
    for &(bits, sweep) in &[(16u32, 1u64 << 20), (20u32, 1u64 << 23), (22u32, 1u64 << 25)] {
        let mut ch = DuplexChallenger::<KB, _, 16, 8>::new(default_koalabear_poseidon2_16());
        let mut st = [KB::ZERO; 16];
        for k in 0..8 {
            let v = KB::from_u32(1000 + bits * 17 + k as u32);
            ch.observe(v);
            st[k] = v;
        }
        st[8] = KB::from_u32(8);
        use p3_symmetric::Permutation;
        default_koalabear_poseidon2_16().permute_mut(&mut st);
        let base_u32: [u32; 16] = std::array::from_fn(|i| st[i].as_canonical_u32());

        let mut ch_cpu = ch.clone();
        let t_cpu = Instant::now();
        let cpu_wit = ch_cpu.grind(bits as usize);
        let cpu_ms = t_cpu.elapsed().as_secs_f64() * 1000.0;
        assert!(ch.clone().check_witness(bits as usize, cpu_wit));

        let t_gpu = Instant::now();
        let (gpu_wit_opt, gt) = gpu_poseidon2_grind(&base_u32, 0, bits, 0, sweep).unwrap();
        let gpu_wall_ms = t_gpu.elapsed().as_secs_f64() * 1000.0;
        let gpu_wit = gpu_wit_opt.expect("GPU must find PoW witness");
        assert!(ch.clone().check_witness(bits as usize, KB::from_u32(gpu_wit)));

        let speedup = cpu_ms / gpu_wall_ms;
        let mhash_s = (sweep as f64) / (gt.kernel_ms * 1000.0);
        println!(
            "  PoW {bits:2}-bit: CPU={cpu_ms:7.2} ms | GPU={gpu_wall_ms:6.2} ms (kern={:5.2}ms) | \
             speedup={speedup:6.2}x | witness={gpu_wit} verified=true",
            gt.kernel_ms
        );
        grind_results.push(json!({
            "pow_bits": bits,
            "gpu_sweep_candidates": sweep,
            "cpu_grind_ms": (cpu_ms * 100.0).round() / 100.0,
            "gpu_grind_wall_ms": (gpu_wall_ms * 100.0).round() / 100.0,
            "gpu_kernel_ms": (gt.kernel_ms * 100.0).round() / 100.0,
            "speedup_x": (speedup * 100.0).round() / 100.0,
            "gpu_sweep_mhash_per_s": (mhash_s * 10.0).round() / 10.0,
            "gpu_witness": gpu_wit,
            "plonky3_check_witness_passed": true,
        }));
    }

    free_gpu_scratch();

    let receipt = json!({
        "schema": "whir-bitvm-01/rtx5080-gpu-benchmark/v1",
        "gpu": gpu_info,
        "cuda_toolkit": "12.8.93",
        "cuda_arch": "sm_120",
        "field": "KoalaBear (P = 2^31 - 2^24 + 1)",
        "extension": "QuinticTrinomial (X^5 + X^2 - 1)",
        "hash": "Plonky3 Poseidon2KoalaBear<24> leaf + Poseidon2KoalaBear<16> compress/challenger",
        "end_to_end_whir_proving": whir_results,
        "fused_zero_copy_commit": fused_results,
        "pow_grinding": grind_results,
    });

    let out_path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("receipts")
        .join("rtx5080_whir_benchmark.json");
    fs::create_dir_all(out_path.parent().unwrap()).unwrap();
    fs::write(&out_path, serde_json::to_string_pretty(&receipt).unwrap()).unwrap();
    println!("\nWrote GPU benchmark receipt to {}", out_path.display());
}
