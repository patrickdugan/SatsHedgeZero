//! WHIR-GPU-01: Paired CPU vs NVIDIA Blackwell RTX 5080 (sm_120) CUDA Kernel & Plonky3 WHIR Benchmark.
//!
//! Qualifies bit-exactness against pinned CPU Plonky3@458ef546 + spartan-whir@14d6da42 across:
//!   1. Zero-copy KoalaBear Montgomery layout & DeviceCodewordBridge (zero-H2D DFT->Merkle handoff)
//!   2. Hard 12 GiB VRAM cap enforcement (positive & negative out-of-cap rejection test)
//!   3. Cold vs warm CUDA context/scratch pool latency
//!   4. End-to-end Plonky3 WhirProver (116-bit JohnsonBound, nvars=16..25, CPU-verified)
//!   5. Fused zero-copy Montgomery VRAM Commit (NTT + Poseidon2-24/16 Merkle, nvars=18..25)
//!   6. Deterministic `atomicMin` Poseidon2-16 PoW Grinding (16, 20, 22, 24 bits)
//!   7. Batched Base-Field Split-Eq MLE Evaluation (1, 2, 10 claims at nvars=22 & 24)
//!   8. Negative/PCIe-wall experiment: single-pass QuinticExtension fold across PCIe vs 4T CPU

use std::{env, fs, path::PathBuf, time::Instant};

use p3_challenger::{CanObserve, DuplexChallenger, GrindingChallenger};
use p3_commit::{Mmcs, MultilinearPcs};
use p3_dft::{Radix2DFTSmallBatch, TwoAdicSubgroupDft};
use p3_field::{BasedVectorSpace, PrimeCharacteristicRing, PrimeField32, TwoAdicField};
use p3_koala_bear::{KoalaBear as KB, default_koalabear_poseidon2_16};
use p3_matrix::{Matrix, dense::RowMajorMatrix};
use p3_maybe_rayon::prelude::*;
use p3_multilinear_util::{point::Point, poly::Poly};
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
    CpuPoseidonMmcs, CudaKoalaDft, CudaPoseidon2Mmcs, DEFAULT_VRAM_CAP_BYTES, free_gpu_scratch,
    gpu_eval_base_mle_batched, gpu_fold_quintic, gpu_fused_dft_and_merkle_kb, gpu_poseidon2_grind,
    make_bridged_cuda_pcs_parts, query_gpu_info, query_vram_stats, reset_peak_vram,
    set_vram_cap_bytes, verify_koalabear_monty_layout,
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

fn det_ef(seed: u64) -> EF {
    let c = det_poly(5, seed);
    EF::from_basis_coefficients_slice(&c).unwrap()
}

fn build_round_rates(num_variables: usize, fold: &FoldingFactor, start_lir: usize) -> Vec<usize> {
    let sched = fold
        .compute_folding_schedule(num_variables)
        .expect("folding schedule");
    let num_rounds = sched.len().saturating_sub(1);
    let mut rates = Vec::with_capacity(num_rounds);
    let mut rate = start_lir;
    for &f in sched.iter().take(num_rounds) {
        rate += f.saturating_sub(1);
        rates.push(rate);
    }
    rates
}

fn qualify_all_kernels(dft_gpu: &CudaKoalaDft, mmcs_gpu: &CudaPoseidon2Mmcs) -> serde_json::Value {
    println!("=== 1. BIT-EXACT GPU VS PINNED PLONKY3 CPU QUALIFICATION ===");
    assert!(
        verify_koalabear_monty_layout(),
        "KoalaBear zero-copy Montgomery layout verification failed!"
    );
    println!("  [OK] KoalaBear/QuinticExtension #[repr(transparent)] Montgomery layout verified");

    // 1a. Negative VRAM cap enforcement test (temporarily set cap = 1 MiB, request 64 MiB -> MUST fail rc=-10!)
    free_gpu_scratch();
    set_vram_cap_bytes(1 << 20);
    let big = det_poly(1 << 20, 0xCA9_7E57);
    let omega_cap = KB::two_adic_generator(16).as_canonical_u32();
    let cap_err = gpu_fused_dft_and_merkle_kb(&big, 1 << 16, 16, omega_cap, false).unwrap_err();
    assert!(
        cap_err.contains("VRAM cap exceeded"),
        "expected VRAM cap rejection, got: {cap_err}"
    );
    set_vram_cap_bytes(DEFAULT_VRAM_CAP_BYTES);
    println!("  [OK] Hard VRAM budget cap enforcer rejected over-budget allocation ({cap_err}) and restored 12 GiB cap");

    let dft_cpu = Radix2DFTSmallBatch::<KB>::default();
    let mmcs_cpu = CpuPoseidonMmcs::new(poseidon_merkle_hash(), poseidon_merkle_compress(), 0);

    // 1b. Bridged zero-copy DFT -> Resident Merkle bit-exactness
    dft_gpu.reset_stats();
    mmcs_gpu.reset_stats();
    for &(h, w) in &[(1024usize, 32usize), (4096, 80)] {
        let vals = det_poly(h * w, (h * 1000 + w) as u64);
        let m_cpu = dft_cpu
            .dft_batch(RowMajorMatrix::new(vals.clone(), w))
            .to_row_major_matrix();
        let (cap_cpu, pd_cpu) = mmcs_cpu.commit_matrix(m_cpu.clone());

        let m_gpu = dft_gpu
            .dft_batch(RowMajorMatrix::new(vals, w))
            .to_row_major_matrix();
        assert_eq!(m_cpu.values, m_gpu.values, "DFT mismatch for {h}x{w}");
        let (cap_gpu, pd_gpu) = mmcs_gpu.commit_matrix(m_gpu);
        assert_eq!(cap_cpu.roots(), cap_gpu.roots(), "Bridged Merkle root mismatch for {h}x{w}");

        let indices = vec![0, 1, 5, 17, h / 2, h - 1];
        let (ov_cpu, mp_cpu) = mmcs_cpu.open_multi_batch(&indices, &pd_cpu);
        let (ov_gpu, mp_gpu) = mmcs_gpu.open_multi_batch(&indices, &pd_gpu);
        assert_eq!(ov_cpu, ov_gpu);
        assert_eq!(mp_cpu.sibling_hashes, mp_gpu.sibling_hashes);
        mmcs_cpu
            .verify_multi_batch(
                &cap_gpu,
                &[p3_matrix::Dimensions { width: w, height: h }],
                &indices,
                &ov_gpu,
                &mp_gpu,
            )
            .expect("CPU verifier must accept GPU Merkle multiproof");
    }
    let m_stats = mmcs_gpu.snapshot_stats();
    assert_eq!(
        m_stats.resident_handoff_hits, 2,
        "both bridged commits MUST hit zero-H2D device-resident handoff!"
    );
    assert_eq!(m_stats.total_h2d_bytes, 0, "bridged Merkle commits must transfer 0 H2D bytes!");
    println!(
        "  [OK] CudaKoalaDft + CudaPoseidon2Mmcs bridged bit-exact (resident_hits={}, merkle_h2d_bytes={})",
        m_stats.resident_handoff_hits, m_stats.total_h2d_bytes
    );

    // 1c. Deterministic atomicMin PoW Grinder vs CPU sequential search
    let mut ch = DuplexChallenger::<KB, _, 16, 8>::new(default_koalabear_poseidon2_16());
    let mut st = [KB::ZERO; 16];
    for k in 0..8 {
        let v = KB::from_u32(12345 + k as u32);
        ch.observe(v);
        st[k] = v;
    }
    st[8] = KB::from_u32(8);
    use p3_symmetric::Permutation;
    default_koalabear_poseidon2_16().permute_mut(&mut st);
    let base_u32: [u32; 16] = std::array::from_fn(|i| st[i].as_canonical_u32());
    let (wit_opt, _) = gpu_poseidon2_grind(&base_u32, 0, 16, 0, 1 << 20).unwrap();
    let wit = wit_opt.expect("GPU must find 16-bit witness");
    assert!(ch.clone().check_witness(16, KB::from_u32(wit)));
    // Verify it is the STRICT minimum witness (no smaller witness valid!)
    for smaller in 0..wit {
        assert!(
            !ch.clone().check_witness(16, KB::from_u32(smaller)),
            "GPU atomicMin witness {wit} was not minimal (found {smaller})!"
        );
    }
    println!("  [OK] Deterministic atomicMin GPU PoW witness={wit} is strictly minimal & Plonky3-verified");

    // 1d. Batched Split-Eq Base-Field MLE Evaluation bit-exactness
    let poly14 = det_poly(1 << 14, 0xE1A1_0014);
    let pts: Vec<Vec<EF>> = (0..4)
        .map(|c| (0..14).map(|i| det_ef(500 + c * 100 + i as u64)).collect())
        .collect();
    let pt_refs: Vec<&[EF]> = pts.iter().map(|v| v.as_slice()).collect();
    let (gpu_evals, _) = gpu_eval_base_mle_batched(&poly14, &pt_refs).unwrap();
    let p_cpu = Poly::new(poly14);
    for (c, pt) in pts.iter().enumerate() {
        let cpu_ev = p_cpu.eval_base(&Point::new(pt.clone()));
        assert_eq!(cpu_ev, gpu_evals[c], "GPU Split-Eq MLE mismatch on claim {c}");
    }
    println!("  [OK] GPU Split-Eq batched base-field MLE eval matches Plonky3 Poly::eval_base BIT-FOR-BIT");

    // 1e. QuinticExtension fold bit-exactness
    let ef_in: Vec<EF> = (0..4096).map(|i| det_ef(9000 + i)).collect();
    let r = det_ef(0xF01D);
    let (gpu_folded, _) = gpu_fold_quintic(&ef_in, r).unwrap();
    let half = ef_in.len() / 2;
    for i in 0..half {
        let exp = ef_in[i] + r * (ef_in[i + half] - ef_in[i]);
        assert_eq!(exp, gpu_folded[i], "GPU quintic fold mismatch at {i}");
    }
    println!("  [OK] GPU QuinticTrinomial fold matches CPU BIT-FOR-BIT");

    json!({
        "koalabear_monty_zero_copy_layout_verified": true,
        "vram_cap_enforcement_negative_test_passed": true,
        "bridged_dft_merkle_bit_exact": true,
        "bridged_merkle_zero_h2d_verified": true,
        "pow_grinder_strict_minimum_verified": true,
        "split_eq_mle_eval_bit_exact": true,
        "quintic_fold_bit_exact": true,
    })
}

fn main() {
    let args: Vec<String> = env::args().skip(1).collect();
    let out_path = args
        .iter()
        .position(|a| a == "--out")
        .and_then(|i| args.get(i + 1))
        .map(PathBuf::from)
        .unwrap_or_else(|| {
            PathBuf::from(env!("CARGO_MANIFEST_DIR"))
                .join("receipts")
                .join("whir_gpu01_kernels.json")
        });

    set_vram_cap_bytes(DEFAULT_VRAM_CAP_BYTES);
    let gpu_info = query_gpu_info().expect("CUDA GPU required");
    println!("=== WHIR-GPU-01: RTX 5080 BLACKWELL (sm_120) CUDA KERNEL BENCHMARK ===");
    println!(
        "Device: {} | {} | {} SMs | VRAM: {:.0} MiB free / {:.0} MiB total | Hard Cap: 12288 MiB\n",
        gpu_info.name,
        gpu_info.compute_capability,
        gpu_info.sm_count,
        gpu_info.free_vram_mib,
        gpu_info.total_vram_mib
    );

    let (dft_gpu, mmcs_gpu) = make_bridged_cuda_pcs_parts();
    let qual = qualify_all_kernels(&dft_gpu, &mmcs_gpu);

    // -----------------------------------------------------------------------
    // 2. Cold vs Warm GPU Commit Scratch Allocation Benchmark (nvars=24)
    // -----------------------------------------------------------------------
    println!("\n=== 2. COLD VS WARM CUDA SCRATCH POOL (nvars=24, 33.55M elems) ===");
    free_gpu_scratch();
    reset_peak_vram();
    let vals24 = det_poly(1 << 25, 0xC01D_0024);
    let omega19 = KB::two_adic_generator(19).as_canonical_u32();
    let t_cold = Instant::now();
    let (_, _, gt_cold) = gpu_fused_dft_and_merkle_kb(&vals24, 1 << 19, 64, omega19, false).unwrap();
    let cold_ms = t_cold.elapsed().as_secs_f64() * 1000.0;
    let t_warm = Instant::now();
    let (_, _, gt_warm) = gpu_fused_dft_and_merkle_kb(&vals24, 1 << 19, 64, omega19, false).unwrap();
    let warm_ms = t_warm.elapsed().as_secs_f64() * 1000.0;
    println!(
        "  nvars=24 fused zero-copy: cold={cold_ms:.2} ms (h2d={:.2}, kern={:.2}, d2h={:.2}) | warm={warm_ms:.2} ms (h2d={:.2}, kern={:.2}, d2h={:.2})",
        gt_cold.h2d_ms, gt_cold.kernel_ms, gt_cold.d2h_ms, gt_warm.h2d_ms, gt_warm.kernel_ms, gt_warm.d2h_ms
    );
    drop(vals24);

    // -----------------------------------------------------------------------
    // 3. End-to-End Drop-In Plonky3 WhirProver (Bridged Zero-Copy GPU vs 4T CPU)
    // -----------------------------------------------------------------------
    println!("\n=== 3. END-TO-END WHIR PROVING (BRIDGED ZERO-COPY GPU VS 4T CPU, 116-BIT JB) ===");
    let cases: &[(usize, usize, usize, usize, &str)] = &[
        (16, 4, 2, 16, "control-scale (2^16)"),
        (18, 4, 2, 16, "medium-table (2^18)"),
        (20, 4, 2, 16, "SHZ 1-row/2-row witness (2^20)"),
        (22, 4, 2, 16, "SHZ 3-trade/4-row witness (2^22)"),
        (24, 6, 1, 20, "SHZ k=1 SPARK fixed/read (2^24, p=20)"),
        (25, 6, 1, 22, "SHZ k=1/PQ-05 SPARK table (2^25, p=22)"),
    ];
    let dft_cpu = Radix2DFTSmallBatch::<KB>::default();
    let mmcs_cpu = CpuPoseidonMmcs::new(poseidon_merkle_hash(), poseidon_merkle_compress(), 0);
    let mut whir_results = Vec::new();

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
        let config = WhirConfig::<EF, KB, PoseidonChallenger>::new(nvars, params).unwrap();
        let poly_vals = det_poly(1usize << nvars, 0x5748_4952_0000 + nvars as u64);
        let spec = TableSpec::new(TableShape::new(nvars, 1), vec![OpeningBatch::new(vec![0], vec![])]);
        let protocol = OpeningProtocol::new(vec![spec]).pad_to_min_num_variables(fold0);

        let cpu_pcs = CpuWhirPcs::new(config.clone(), dft_cpu.clone(), mmcs_cpu.clone());
        let gpu_pcs = GpuWhirPcs::new(config.clone(), dft_gpu.clone(), mmcs_gpu.clone());

        // CPU
        let witness_cpu = <PrefixProver<KB, EF> as Layout<KB, EF>>::new_witness(
            vec![Table::new(RowMajorMatrix::new_row(poly_vals.clone()))],
            fold0,
        );
        let mut ch_cpu = poseidon_challenger();
        let mut ds_cpu = DomainSeparator::new(vec![]);
        cpu_pcs.add_domain_separator::<8>(&mut ds_cpu);
        ds_cpu.observe_domain_separator(&mut ch_cpu);
        let t_cc = Instant::now();
        let (cap_cpu, pd_cpu) =
            <CpuWhirPcs as MultilinearPcs<EF, PoseidonChallenger>>::commit(&cpu_pcs, witness_cpu, &mut ch_cpu);
        let cpu_commit_ms = t_cc.elapsed().as_secs_f64() * 1000.0;
        let t_co = Instant::now();
        let _proof_cpu = <CpuWhirPcs as MultilinearPcs<EF, PoseidonChallenger>>::open(
            &cpu_pcs, pd_cpu, protocol.clone(), &mut ch_cpu,
        );
        let cpu_open_ms = t_co.elapsed().as_secs_f64() * 1000.0;
        let cpu_total_ms = cpu_commit_ms + cpu_open_ms;

        // GPU (Bridged Zero-Copy Montgomery + Device-Resident Merkle Handoff)
        dft_gpu.reset_stats();
        mmcs_gpu.reset_stats();
        reset_peak_vram();
        let witness_gpu = <PrefixProver<KB, EF> as Layout<KB, EF>>::new_witness(
            vec![Table::new(RowMajorMatrix::new_row(poly_vals))],
            fold0,
        );
        let mut ch_gpu = poseidon_challenger();
        let mut ds_gpu = DomainSeparator::new(vec![]);
        gpu_pcs.add_domain_separator::<8>(&mut ds_gpu);
        ds_gpu.observe_domain_separator(&mut ch_gpu);
        let t_gc = Instant::now();
        let (cap_gpu, pd_gpu) =
            <GpuWhirPcs as MultilinearPcs<EF, PoseidonChallenger>>::commit(&gpu_pcs, witness_gpu, &mut ch_gpu);
        let gpu_commit_ms = t_gc.elapsed().as_secs_f64() * 1000.0;
        let t_go = Instant::now();
        let proof_gpu = <GpuWhirPcs as MultilinearPcs<EF, PoseidonChallenger>>::open(
            &gpu_pcs, pd_gpu, protocol.clone(), &mut ch_gpu,
        );
        let gpu_open_ms = t_go.elapsed().as_secs_f64() * 1000.0;
        let gpu_total_ms = gpu_commit_ms + gpu_open_ms;

        let d_st = dft_gpu.snapshot_stats();
        let m_st = mmcs_gpu.snapshot_stats();
        let vram = query_vram_stats().unwrap();

        assert_eq!(cap_cpu.roots(), cap_gpu.roots());
        let proof_gpu_bytes = bincode::serialize(&proof_gpu).expect("serialize gpu whir proof");
        let proof_for_cpu: <CpuWhirPcs as MultilinearPcs<EF, PoseidonChallenger>>::Proof =
            bincode::deserialize(&proof_gpu_bytes).expect("deserialize gpu proof for cpu verifier");
        // Independent CPU verification (CpuWhirPcs::verify) — Note: CPU Rayon PoW `grind` uses
        // non-deterministic `find_any`, so wire bytes differ by PoW witness while roots match bit-for-bit.
        let t_ver = Instant::now();
        let mut ch_v = poseidon_challenger();
        let mut ds_v = DomainSeparator::new(vec![]);
        cpu_pcs.add_domain_separator::<8>(&mut ds_v);
        ds_v.observe_domain_separator(&mut ch_v);
        <CpuWhirPcs as MultilinearPcs<EF, PoseidonChallenger>>::verify(
            &cpu_pcs, &cap_gpu, &proof_for_cpu, &mut ch_v, protocol,
        )
        .expect("Independent pinned CPU WhirVerifier MUST accept GPU proof!");
        let verify_ms = t_ver.elapsed().as_secs_f64() * 1000.0;

        let pcie_ms = d_st.total_h2d_ms + d_st.total_d2h_ms + m_st.total_h2d_ms + m_st.total_d2h_ms;
        let kern_ms = d_st.total_kernel_ms + m_st.total_kernel_ms;
        let h2d_mib = (d_st.total_h2d_bytes + m_st.total_h2d_bytes) as f64 / (1024.0 * 1024.0);
        let d2h_mib = (d_st.total_d2h_bytes + m_st.total_d2h_bytes) as f64 / (1024.0 * 1024.0);
        let peak_vram_mib = vram.peak_pool_bytes as f64 / (1024.0 * 1024.0);
        println!(
            "  nvars={nvars:2} ({desc:38}): CPU={cpu_total_ms:8.1}ms (c={cpu_commit_ms:6.1}) | \
             GPU={gpu_total_ms:7.1}ms (c={gpu_commit_ms:5.1}, kern={kern_ms:5.1}ms, pcie={pcie_ms:5.1}ms, hits={}) | \
             commit={:.2}x total={:.2}x | H2D={h2d_mib:.1}MiB D2H={d2h_mib:.1}MiB | VRAM={peak_vram_mib:.0}MiB | cpu_ver={verify_ms:.2}ms",
            m_st.resident_handoff_hits,
            cpu_commit_ms / gpu_commit_ms,
            cpu_total_ms / gpu_total_ms,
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
            "independent_cpu_verifier_accepted": true,
            "proof_bytes": bincode::serialize(&proof_gpu).unwrap().len(),
            "cpu_commit_ms": (cpu_commit_ms * 100.0).round() / 100.0,
            "cpu_open_ms": (cpu_open_ms * 100.0).round() / 100.0,
            "cpu_total_ms": (cpu_total_ms * 100.0).round() / 100.0,
            "gpu_commit_ms": (gpu_commit_ms * 100.0).round() / 100.0,
            "gpu_open_ms": (gpu_open_ms * 100.0).round() / 100.0,
            "gpu_total_ms": (gpu_total_ms * 100.0).round() / 100.0,
            "gpu_total_kernel_ms": (kern_ms * 100.0).round() / 100.0,
            "gpu_total_pcie_ms": (pcie_ms * 100.0).round() / 100.0,
            "gpu_h2d_mib": (h2d_mib * 100.0).round() / 100.0,
            "gpu_d2h_mib": (d2h_mib * 100.0).round() / 100.0,
            "resident_handoff_hits": m_st.resident_handoff_hits,
            "commit_speedup_x": ((cpu_commit_ms / gpu_commit_ms) * 100.0).round() / 100.0,
            "total_speedup_x": ((cpu_total_ms / gpu_total_ms) * 100.0).round() / 100.0,
            "peak_vram_mib": (peak_vram_mib * 10.0).round() / 10.0,
            "cpu_verify_ms": (verify_ms * 100.0).round() / 100.0,
        }));
    }

    // -----------------------------------------------------------------------
    // 4. Fused Zero-Copy Montgomery VRAM Commit (NTT + Poseidon2 Merkle)
    // -----------------------------------------------------------------------
    println!("\n=== 4. FUSED ZERO-COPY MONTGOMERY VRAM COMMIT (NTT + MERKLE) VS 4T CPU ===");
    let mut fused_results = Vec::new();
    for &(nvars, fold0, lir) in &[(18usize, 4usize, 2usize), (20, 4, 2), (22, 4, 2), (24, 6, 1), (25, 6, 1)] {
        let h = 1usize << (nvars + lir - fold0);
        let w = 1usize << fold0;
        let vals = det_poly(h * w, 0xAA55_0000 + nvars as u64);
        let omega = KB::two_adic_generator(h.ilog2() as usize).as_canonical_u32();

        let t_cpu = Instant::now();
        let dft_out = dft_cpu.dft_batch(RowMajorMatrix::new(vals.clone(), w)).to_row_major_matrix();
        let (cap_cpu, _) = mmcs_cpu.commit_matrix(dft_out);
        let cpu_ms = t_cpu.elapsed().as_secs_f64() * 1000.0;

        let t_gpu = Instant::now();
        let (_, layers_kb, gt) = gpu_fused_dft_and_merkle_kb(&vals, h, w, omega, false).unwrap();
        let gpu_wall_ms = t_gpu.elapsed().as_secs_f64() * 1000.0;
        let mut gpu_root = [KB::ZERO; 8];
        gpu_root.copy_from_slice(&layers_kb[layers_kb.len() - 8..]);
        assert_eq!(cap_cpu.roots()[0], gpu_root);

        println!(
            "  nvars={nvars:2} ({h:6} x {w:2}): CPU={cpu_ms:7.1}ms | GPU_fused_monty={gpu_wall_ms:5.2}ms (kern={:5.2}ms h2d={:4.2}ms d2h={:4.2}ms) | wall={:5.2}x kern={:6.2}x",
            gt.kernel_ms, gt.h2d_ms, gt.d2h_ms, cpu_ms / gpu_wall_ms, cpu_ms / gt.kernel_ms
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
            "gpu_h2d_mib": ((gt.h2d_bytes as f64 / (1024.0 * 1024.0)) * 100.0).round() / 100.0,
            "gpu_d2h_mib": ((gt.d2h_bytes as f64 / (1024.0 * 1024.0)) * 100.0).round() / 100.0,
            "wall_speedup_x": ((cpu_ms / gpu_wall_ms) * 100.0).round() / 100.0,
            "pure_kernel_speedup_x": ((cpu_ms / gt.kernel_ms) * 100.0).round() / 100.0,
            "peak_vram_mib": ((gt.peak_vram_bytes as f64 / (1024.0 * 1024.0)) * 10.0).round() / 10.0,
            "root_bit_exact_match": true,
        }));
    }

    // -----------------------------------------------------------------------
    // 5. Deterministic atomicMin Poseidon2-16 PoW Grinding (16, 20, 22, 24 bits)
    // -----------------------------------------------------------------------
    println!("\n=== 5. DETERMINISTIC POSEIDON2-16 POW GRINDING (16, 20, 22, 24 BITS) ===");
    let mut grind_results = Vec::new();
    for &(bits, sweep) in &[(16u32, 1u64 << 20), (20u32, 1u64 << 23), (22u32, 1u64 << 25), (24u32, 1u64 << 27)] {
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
        println!(
            "  PoW {bits:2}-bit: CPU={cpu_ms:8.2}ms | GPU={gpu_wall_ms:6.2}ms (kern={:5.2}ms) | speedup={:6.2}x | wit={gpu_wit}",
            gt.kernel_ms, cpu_ms / gpu_wall_ms
        );
        grind_results.push(json!({
            "pow_bits": bits,
            "gpu_sweep_candidates": sweep,
            "cpu_grind_ms": (cpu_ms * 100.0).round() / 100.0,
            "gpu_grind_wall_ms": (gpu_wall_ms * 100.0).round() / 100.0,
            "gpu_kernel_ms": (gt.kernel_ms * 100.0).round() / 100.0,
            "speedup_x": ((cpu_ms / gpu_wall_ms) * 100.0).round() / 100.0,
            "gpu_sweep_mhash_per_s": (((sweep as f64) / (gt.kernel_ms * 1000.0)) * 10.0).round() / 10.0,
            "gpu_witness": gpu_wit,
            "plonky3_check_witness_passed": true,
            "recommended_use_gpu": bits >= 18,
        }));
    }

    // -----------------------------------------------------------------------
    // 6. Batched Split-Eq Base-Field MLE Evaluation (OOD / SPARK Fixed Claims)
    // -----------------------------------------------------------------------
    println!("\n=== 6. BATCHED SPLIT-EQ BASE-FIELD MLE EVAL (GPU VS 4T CPU) ===");
    let mut mle_results = Vec::new();
    for &(nvars, num_claims) in &[(22usize, 2usize), (22, 10), (24, 2), (24, 10)] {
        let poly = det_poly(1 << nvars, 0x5917_0000 + nvars as u64);
        let pts: Vec<Vec<EF>> = (0..num_claims)
            .map(|c| (0..nvars).map(|i| det_ef(10_000 + (c * 97 + i) as u64)).collect())
            .collect();
        let pt_refs: Vec<&[EF]> = pts.iter().map(|v| v.as_slice()).collect();

        let p_cpu = Poly::new(poly.clone());
        let t_cpu = Instant::now();
        let cpu_evals: Vec<EF> = pts.iter().map(|pt| p_cpu.eval_base(&Point::new(pt.clone()))).collect();
        let cpu_ms = t_cpu.elapsed().as_secs_f64() * 1000.0;

        let t_gpu = Instant::now();
        let (gpu_evals, gt) = gpu_eval_base_mle_batched(&poly, &pt_refs).unwrap();
        let gpu_wall_ms = t_gpu.elapsed().as_secs_f64() * 1000.0;
        assert_eq!(cpu_evals, gpu_evals);

        println!(
            "  nvars={nvars:2} claims={num_claims:2}: CPU={cpu_ms:7.1}ms | GPU={gpu_wall_ms:6.2}ms (h2d={:5.2}ms kern={:5.2}ms) | wall={:5.2}x kern={:6.2}x",
            gt.h2d_ms, gt.kernel_ms, cpu_ms / gpu_wall_ms, cpu_ms / gt.kernel_ms
        );
        mle_results.push(json!({
            "nvars": nvars,
            "num_claims": num_claims,
            "cpu_ms": (cpu_ms * 100.0).round() / 100.0,
            "gpu_wall_ms": (gpu_wall_ms * 100.0).round() / 100.0,
            "gpu_h2d_ms": (gt.h2d_ms * 100.0).round() / 100.0,
            "gpu_kernel_ms": (gt.kernel_ms * 100.0).round() / 100.0,
            "gpu_d2h_ms": (gt.d2h_ms * 100.0).round() / 100.0,
            "wall_speedup_x": ((cpu_ms / gpu_wall_ms) * 100.0).round() / 100.0,
            "pure_kernel_speedup_x": ((cpu_ms / gt.kernel_ms) * 100.0).round() / 100.0,
            "bit_exact_match": true,
        }));
    }

    // -----------------------------------------------------------------------
    // 7. Negative / PCIe-Wall Experiment: Single-Pass Quintic Fold across PCIe
    // -----------------------------------------------------------------------
    println!("\n=== 7. NEGATIVE / PCIE-WALL EXPERIMENT: SINGLE-PASS QUINTIC FOLD ===");
    let mut fold_results = Vec::new();
    for &log_len in &[18usize, 20, 22] {
        let len = 1usize << log_len;
        let half = len / 2;
        let ef_in: Vec<EF> = (0..len).map(|i| det_ef(50_000 + i as u64)).collect();
        let r = det_ef(0xF01D_5080);

        let t_cpu = Instant::now();
        let cpu_folded: Vec<EF> = (0..half)
            .into_par_iter()
            .map(|i| ef_in[i] + r * (ef_in[i + half] - ef_in[i]))
            .collect();
        let cpu_ms = t_cpu.elapsed().as_secs_f64() * 1000.0;

        let t_gpu = Instant::now();
        let (gpu_folded, gt) = gpu_fold_quintic(&ef_in, r).unwrap();
        let gpu_wall_ms = t_gpu.elapsed().as_secs_f64() * 1000.0;
        assert_eq!(cpu_folded, gpu_folded);
        println!(
            "  fold 2^{log_len}: CPU={cpu_ms:6.2}ms | GPU_pcie={gpu_wall_ms:6.2}ms (h2d={:5.2}ms kern={:4.2}ms d2h={:4.2}ms) | wall={:.2}x kern={:.2}x",
            gt.h2d_ms, gt.kernel_ms, gt.d2h_ms, cpu_ms / gpu_wall_ms, cpu_ms / gt.kernel_ms
        );
        fold_results.push(json!({
            "log_len": log_len,
            "elements": len,
            "cpu_ms": (cpu_ms * 100.0).round() / 100.0,
            "gpu_wall_ms": (gpu_wall_ms * 100.0).round() / 100.0,
            "gpu_h2d_ms": (gt.h2d_ms * 100.0).round() / 100.0,
            "gpu_kernel_ms": (gt.kernel_ms * 100.0).round() / 100.0,
            "gpu_d2h_ms": (gt.d2h_ms * 100.0).round() / 100.0,
            "wall_speedup_x": ((cpu_ms / gpu_wall_ms) * 100.0).round() / 100.0,
            "pure_kernel_speedup_x": ((cpu_ms / gt.kernel_ms) * 100.0).round() / 100.0,
            "bit_exact_match": true,
            "finding": if cpu_ms / gpu_wall_ms < 1.0 {
                "PCIe-bound negative result: pure kernel is faster than CPU, but copying 20 B/elem H2D+D2H for a single O(N) fold pass makes round-trip GPU slower than 4T CPU unless sumcheck state stays device-resident."
            } else {
                "Net speedup even across PCIe"
            },
        }));
    }

    let final_vram = query_vram_stats().unwrap();
    free_gpu_scratch();

    let receipt = json!({
        "schema": "whir-gpu-01/rtx5080-cuda-kernels/v1",
        "gpu": gpu_info,
        "vram_cap_mib": DEFAULT_VRAM_CAP_BYTES / (1024 * 1024),
        "peak_pool_vram_mib": ((final_vram.peak_pool_bytes as f64 / (1024.0 * 1024.0)) * 10.0).round() / 10.0,
        "cuda_toolkit": "12.8.93",
        "cuda_arch": "sm_120",
        "field": "KoalaBear (P = 2^31 - 2^24 + 1, Montgomery zero-copy)",
        "extension": "QuinticTrinomial (X^5 + X^2 - 1)",
        "hash": "Plonky3 Poseidon2KoalaBear<24> leaf + Poseidon2KoalaBear<16> compress/challenger",
        "qualification": qual,
        "cold_vs_warm_nvars24_fused": {
            "cold_wall_ms": (cold_ms * 100.0).round() / 100.0,
            "warm_wall_ms": (warm_ms * 100.0).round() / 100.0,
            "cold_alloc_overhead_ms": ((cold_ms - warm_ms) * 100.0).round() / 100.0,
        },
        "end_to_end_whir_proving": whir_results,
        "fused_zero_copy_commit": fused_results,
        "pow_grinding": grind_results,
        "batched_split_eq_mle_eval": mle_results,
        "quintic_fold_pcie_wall_experiment": fold_results,
        "capabilities": {
            "experimental_gpu_kernels": true,
            "native_cpu_verifier_accepted": true,
            "production_ready": false,
        },
    });

    if let Some(p) = out_path.parent() {
        fs::create_dir_all(p).unwrap();
    }
    fs::write(&out_path, serde_json::to_string_pretty(&receipt).unwrap() + "\n").unwrap();
    println!("\nWrote WHIR-GPU-01 kernel benchmark receipt to {}", out_path.display());
}
