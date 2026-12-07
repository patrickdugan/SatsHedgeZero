//! Bit-exact NVIDIA Blackwell (sm_120) CUDA WHIR Prover Backend (`CudaKoalaDft`,
//! `CudaPoseidon2Mmcs`, and `CudaPoWGrinder`) plugging directly into Plonky3 `WhirProver`.

use std::{
    ffi::CStr,
    os::raw::{c_char, c_int},
    sync::{Arc, Mutex},
};

use p3_commit::{BatchOpening, BatchOpeningRef, Mmcs};
use p3_dft::TwoAdicSubgroupDft;
use p3_field::{Field, PrimeCharacteristicRing, PrimeField32, TwoAdicField};
use p3_koala_bear::KoalaBear as KB;
use p3_matrix::{
    Dimensions, Matrix,
    dense::RowMajorMatrix,
};
use p3_maybe_rayon::prelude::*;
use p3_merkle_tree::{MerkleCap, MerkleTreeError, MerkleTreeMmcs, PrunedMerklePaths};
use serde::{Deserialize, Serialize};
use spartan_whir::{PoseidonFieldHash, PoseidonNodeCompress, poseidon_merkle_compress, poseidon_merkle_hash};

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Serialize, Deserialize)]
pub struct WhirGpuTimings {
    pub h2d_ms: f64,
    pub kernel_ms: f64,
    pub d2h_ms: f64,
    pub peak_vram_bytes: usize,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct GpuDeviceInfo {
    pub name: String,
    pub sm_count: i32,
    pub compute_capability: String,
    pub total_vram_mib: f64,
    pub free_vram_mib: f64,
}

unsafe extern "C" {
    fn whir_gpu_device_info(
        name_buf: *mut c_char,
        buf_len: c_int,
        total_vram: *mut usize,
        free_vram: *mut usize,
        sm_count: *mut c_int,
        cc_major: *mut c_int,
        cc_minor: *mut c_int,
    ) -> c_int;
    fn whir_gpu_free_scratch();
    fn whir_gpu_dft_batch(
        h_in: *const u32,
        h_out: *mut u32,
        h: u32,
        w: u32,
        omega_canon: u32,
        timings: *mut WhirGpuTimings,
    ) -> c_int;
    fn whir_gpu_poseidon2_merkle(
        h_mat: *const u32,
        h: u32,
        w: u32,
        h_layers_out: *mut u32,
        timings: *mut WhirGpuTimings,
    ) -> c_int;
    fn whir_gpu_fused_dft_and_merkle(
        h_in: *const u32,
        h_dft_out: *mut u32,
        h_layers_out: *mut u32,
        h: u32,
        w: u32,
        omega_canon: u32,
        timings: *mut WhirGpuTimings,
    ) -> c_int;
    fn whir_gpu_poseidon2_grind(
        h_base_state16: *const u32,
        input_pos: u32,
        pow_bits: u32,
        start_witness: u64,
        num_candidates: u64,
        out_witness: *mut u32,
        out_found: *mut c_int,
        timings: *mut WhirGpuTimings,
    ) -> c_int;
}

pub fn query_gpu_info() -> Result<GpuDeviceInfo, String> {
    let mut buf = [0i8; 256];
    let mut total_vram = 0usize;
    let mut free_vram = 0usize;
    let mut sm_count = 0i32;
    let mut cc_major = 0i32;
    let mut cc_minor = 0i32;
    let rc = unsafe {
        whir_gpu_device_info(
            buf.as_mut_ptr(),
            buf.len() as c_int,
            &mut total_vram,
            &mut free_vram,
            &mut sm_count,
            &mut cc_major,
            &mut cc_minor,
        )
    };
    if rc != 0 {
        return Err(format!("whir_gpu_device_info failed with rc={rc}"));
    }
    let name = unsafe { CStr::from_ptr(buf.as_ptr()) }
        .to_string_lossy()
        .into_owned();
    Ok(GpuDeviceInfo {
        name,
        sm_count,
        compute_capability: format!("sm_{cc_major}{cc_minor}"),
        total_vram_mib: total_vram as f64 / (1024.0 * 1024.0),
        free_vram_mib: free_vram as f64 / (1024.0 * 1024.0),
    })
}

pub fn free_gpu_scratch() {
    unsafe { whir_gpu_free_scratch() };
}

pub fn gpu_fused_dft_and_merkle(
    h_in: &[u32],
    h: usize,
    w: usize,
    omega_canon: u32,
    return_dft: bool,
) -> Result<(Option<Vec<u32>>, Vec<u32>, WhirGpuTimings), String> {
    assert_eq!(h_in.len(), h * w);
    let mut dft_out = if return_dft { vec![0u32; h * w] } else { Vec::new() };
    let mut layers_out = vec![0u32; (2 * h - 1) * 8];
    let mut timings = WhirGpuTimings::default();
    let rc = unsafe {
        whir_gpu_fused_dft_and_merkle(
            h_in.as_ptr(),
            if return_dft { dft_out.as_mut_ptr() } else { std::ptr::null_mut() },
            layers_out.as_mut_ptr(),
            h as u32,
            w as u32,
            omega_canon,
            &mut timings,
        )
    };
    if rc != 0 {
        return Err(format!("whir_gpu_fused_dft_and_merkle failed rc={rc}"));
    }
    Ok((if return_dft { Some(dft_out) } else { None }, layers_out, timings))
}

pub fn gpu_poseidon2_grind(
    base_state16: &[u32; 16],
    input_pos: u32,
    pow_bits: u32,
    start_witness: u64,
    num_candidates: u64,
) -> Result<(Option<u32>, WhirGpuTimings), String> {
    let mut wit = 0u32;
    let mut found = 0i32;
    let mut timings = WhirGpuTimings::default();
    let rc = unsafe {
        whir_gpu_poseidon2_grind(
            base_state16.as_ptr(),
            input_pos,
            pow_bits,
            start_witness,
            num_candidates,
            &mut wit,
            &mut found,
            &mut timings,
        )
    };
    if rc != 0 {
        return Err(format!("whir_gpu_poseidon2_grind failed rc={rc}"));
    }
    Ok((if found != 0 { Some(wit) } else { None }, timings))
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct AccumulatedGpuStats {
    pub calls: usize,
    pub total_h2d_ms: f64,
    pub total_kernel_ms: f64,
    pub total_d2h_ms: f64,
    pub total_wall_ms: f64,
    pub peak_vram_bytes: usize,
}

impl AccumulatedGpuStats {
    pub fn record(&mut self, t: WhirGpuTimings, wall_ms: f64) {
        self.calls += 1;
        self.total_h2d_ms += t.h2d_ms;
        self.total_kernel_ms += t.kernel_ms;
        self.total_d2h_ms += t.d2h_ms;
        self.total_wall_ms += wall_ms;
        if t.peak_vram_bytes > self.peak_vram_bytes {
            self.peak_vram_bytes = t.peak_vram_bytes;
        }
    }
}

// ---------------------------------------------------------------------------
// CudaKoalaDft: Plonky3 TwoAdicSubgroupDft<KoalaBear> on RTX 5080 sm_120
// ---------------------------------------------------------------------------

#[derive(Clone, Default)]
pub struct CudaKoalaDft {
    pub stats: Arc<Mutex<AccumulatedGpuStats>>,
}

impl CudaKoalaDft {
    pub fn reset_stats(&self) {
        *self.stats.lock().unwrap() = AccumulatedGpuStats::default();
    }
    pub fn snapshot_stats(&self) -> AccumulatedGpuStats {
        self.stats.lock().unwrap().clone()
    }
}

impl TwoAdicSubgroupDft<KB> for CudaKoalaDft {
    type Evaluations = RowMajorMatrix<KB>;

    fn dft_batch(&self, mat: RowMajorMatrix<KB>) -> Self::Evaluations {
        let h = mat.height();
        let w = mat.width();
        if h <= 1 || w == 0 {
            return mat;
        }
        assert!(h.is_power_of_two(), "DFT height must be power of two");
        let log_h = h.ilog2() as usize;
        let omega = KB::two_adic_generator(log_h).as_canonical_u32();

        let t0 = std::time::Instant::now();
        let h_in: Vec<u32> = mat.values.par_iter().map(|x| x.as_canonical_u32()).collect();
        let mut h_out = vec![0u32; h * w];
        let mut timings = WhirGpuTimings::default();
        let rc = unsafe {
            whir_gpu_dft_batch(
                h_in.as_ptr(),
                h_out.as_mut_ptr(),
                h as u32,
                w as u32,
                omega,
                &mut timings,
            )
        };
        assert_eq!(rc, 0, "whir_gpu_dft_batch failed with rc={rc}");
        let out_vals: Vec<KB> = h_out.into_par_iter().map(KB::from_u32).collect();
        self.stats
            .lock()
            .unwrap()
            .record(timings, t0.elapsed().as_secs_f64() * 1000.0);
        RowMajorMatrix::new(out_vals, w)
    }
}

// ---------------------------------------------------------------------------
// CudaPoseidon2Mmcs: Plonky3 Mmcs<KoalaBear> on RTX 5080 sm_120
// ---------------------------------------------------------------------------

pub type CpuPoseidonMmcs = MerkleTreeMmcs<
    <KB as Field>::Packing,
    <KB as Field>::Packing,
    PoseidonFieldHash,
    PoseidonNodeCompress,
    2,
    8,
>;

#[derive(Clone)]
pub struct CudaPoseidon2Mmcs {
    cpu_verifier: CpuPoseidonMmcs,
    pub stats: Arc<Mutex<AccumulatedGpuStats>>,
}

impl Default for CudaPoseidon2Mmcs {
    fn default() -> Self {
        Self::new()
    }
}

impl CudaPoseidon2Mmcs {
    pub fn new() -> Self {
        let cpu_verifier = CpuPoseidonMmcs::new(poseidon_merkle_hash(), poseidon_merkle_compress(), 0);
        Self {
            cpu_verifier,
            stats: Arc::new(Mutex::new(AccumulatedGpuStats::default())),
        }
    }

    pub fn reset_stats(&self) {
        *self.stats.lock().unwrap() = AccumulatedGpuStats::default();
    }

    pub fn snapshot_stats(&self) -> AccumulatedGpuStats {
        self.stats.lock().unwrap().clone()
    }
}

pub struct CudaMerkleProverData<M> {
    pub leaves: Vec<M>,
    /// Layers bottom-up: `digest_layers[0]` has `H` leaf digests, ..., `digest_layers.last()` has `[root]`.
    pub digest_layers: Vec<Vec<[KB; 8]>>,
}

impl Mmcs<KB> for CudaPoseidon2Mmcs {
    type ProverData<M> = CudaMerkleProverData<M>;
    type Commitment = MerkleCap<KB, [KB; 8]>;
    type Proof = Vec<[KB; 8]>;
    type MultiProof = PrunedMerklePaths<KB, 8>;
    type Error = MerkleTreeError;

    fn commit<M: Matrix<KB>>(&self, inputs: Vec<M>) -> (Self::Commitment, Self::ProverData<M>) {
        assert_eq!(inputs.len(), 1, "CudaPoseidon2Mmcs expects single WHIR matrix");
        let mat = &inputs[0];
        let h = mat.height();
        let w = mat.width();
        assert!(h.is_power_of_two() && h >= 1, "height must be power of two");

        let t0 = std::time::Instant::now();
        // Flatten matrix rows to contiguous canonical u32s
        let mut flat = Vec::with_capacity(h * w);
        for row_idx in 0..h {
            for val in mat.row_slice(row_idx).unwrap().as_ref() {
                flat.push(val.as_canonical_u32());
            }
        }
        let mut layers_flat = vec![0u32; (2 * h - 1) * 8];
        let mut timings = WhirGpuTimings::default();
        let rc = unsafe {
            whir_gpu_poseidon2_merkle(
                flat.as_ptr(),
                h as u32,
                w as u32,
                layers_flat.as_mut_ptr(),
                &mut timings,
            )
        };
        assert_eq!(rc, 0, "whir_gpu_poseidon2_merkle failed rc={rc}");

        // Slice flat layers into digest_layers bottom-up
        let mut digest_layers = Vec::with_capacity(h.ilog2() as usize + 1);
        let mut off = 0usize;
        let mut cur_len = h;
        loop {
            let mut layer = Vec::with_capacity(cur_len);
            for i in 0..cur_len {
                let base = off + i * 8;
                layer.push(std::array::from_fn(|k| KB::from_u32(layers_flat[base + k])));
            }
            digest_layers.push(layer);
            off += cur_len * 8;
            if cur_len == 1 {
                break;
            }
            cur_len >>= 1;
        }

        let root = digest_layers.last().unwrap()[0];
        let cap = MerkleCap::new(vec![root]);
        self.stats
            .lock()
            .unwrap()
            .record(timings, t0.elapsed().as_secs_f64() * 1000.0);

        (
            cap,
            CudaMerkleProverData {
                leaves: inputs,
                digest_layers,
            },
        )
    }

    fn open_batch<M: Matrix<KB>>(
        &self,
        index: usize,
        prover_data: &Self::ProverData<M>,
    ) -> BatchOpening<KB, Self> {
        let row = prover_data.leaves[0]
            .row_slice(index)
            .unwrap()
            .as_ref()
            .to_vec();
        let depth = prover_data.digest_layers.len() - 1;
        let mut proof = Vec::with_capacity(depth);
        let mut idx = index;
        for layer in &prover_data.digest_layers[..depth] {
            proof.push(layer[idx ^ 1]);
            idx >>= 1;
        }
        BatchOpening::new(vec![row], proof)
    }

    fn get_matrices<'a, M: Matrix<KB>>(&self, prover_data: &'a Self::ProverData<M>) -> Vec<&'a M> {
        prover_data.leaves.iter().collect()
    }

    fn verify_batch(
        &self,
        commit: &Self::Commitment,
        dimensions: &[Dimensions],
        index: usize,
        batch_opening: BatchOpeningRef<'_, KB, Self>,
    ) -> Result<(), Self::Error> {
        self.cpu_verifier.verify_batch(
            commit,
            dimensions,
            index,
            BatchOpeningRef::new(batch_opening.opened_values, batch_opening.opening_proof),
        )
    }

    fn open_multi_batch<M: Matrix<KB>>(
        &self,
        indices: &[usize],
        prover_data: &Self::ProverData<M>,
    ) -> (Vec<Vec<Vec<KB>>>, Self::MultiProof) {
        let opened_values: Vec<Vec<Vec<KB>>> = indices
            .iter()
            .map(|&idx| {
                vec![
                    prover_data.leaves[0]
                        .row_slice(idx)
                        .unwrap()
                        .as_ref()
                        .to_vec(),
                ]
            })
            .collect();

        // Exact Plonky3 frontier pruning for binary Merkle trees
        let depth = prover_data.digest_layers.len() - 1;
        let mut frontier: Vec<usize> = indices.to_vec();
        frontier.sort_unstable();
        frontier.dedup();

        let mut sibling_hashes = Vec::new();
        for level in 0..depth {
            let layer = &prover_data.digest_layers[level];
            let mut next_frontier = Vec::with_capacity(frontier.len());
            let mut i = 0;
            while i < frontier.len() {
                let node = frontier[i];
                let sib = node ^ 1;
                if i + 1 < frontier.len() && frontier[i + 1] == sib {
                    // Both children present in frontier -> parent recomputable, emit no sibling
                    next_frontier.push(node >> 1);
                    i += 2;
                } else {
                    sibling_hashes.push(layer[sib]);
                    next_frontier.push(node >> 1);
                    i += 1;
                }
            }
            frontier = next_frontier;
        }
        (opened_values, PrunedMerklePaths { sibling_hashes })
    }

    fn verify_multi_batch<R: AsRef<[KB]> + PartialEq>(
        &self,
        commit: &Self::Commitment,
        dimensions: &[Dimensions],
        indices: &[usize],
        opened_values: &[Vec<R>],
        proof: &Self::MultiProof,
    ) -> Result<(), Self::Error> {
        self.cpu_verifier
            .verify_multi_batch(commit, dimensions, indices, opened_values, proof)
    }
}
