//! Bit-exact NVIDIA Blackwell (sm_120) CUDA WHIR Prover Backend (`WHIR-GPU-01`).
//!
//! Provides:
//! - Hard VRAM budget enforcement (`DEFAULT_VRAM_CAP_BYTES = 12 GiB`, `set_vram_cap_bytes`)
//! - Runtime-verified zero-copy Montgomery transfer (`KoalaBear` `#[repr(transparent)]` `u32`)
//! - `DeviceCodewordBridge` handing NTT outputs directly in VRAM to `CudaPoseidon2Mmcs` (`0` H2D bounce!)
//! - Drop-in Plonky3 `TwoAdicSubgroupDft<KoalaBear>` (`CudaKoalaDft`) & `Mmcs<KoalaBear>` (`CudaPoseidon2Mmcs`)
//! - Deterministic `atomicMin` Poseidon2-16 PoW grinder (`gpu_poseidon2_grind`)
//! - Batched base-field Split-Eq MLE evaluation (`gpu_eval_base_mle_batched`) & Quintic fold (`gpu_fold_quintic`)

pub mod gpu_spark;

use std::{
    ffi::CStr,
    os::raw::{c_char, c_int},
    sync::{Arc, Mutex, OnceLock},
};

use p3_commit::{BatchOpening, BatchOpeningRef, Mmcs};
use p3_dft::{Radix2DFTSmallBatch, TwoAdicSubgroupDft};
use p3_field::{BasedVectorSpace, Field, PrimeCharacteristicRing, PrimeField32, TwoAdicField};
use p3_koala_bear::KoalaBear as KB;
use p3_matrix::{Dimensions, Matrix, dense::RowMajorMatrix};
use p3_merkle_tree::{MerkleCap, MerkleTreeError, MerkleTreeMmcs, PrunedMerklePaths};
use serde::{Deserialize, Serialize};
use spartan_whir::{
    PoseidonFieldHash, PoseidonNodeCompress, QuinticExtension as EF, poseidon_merkle_compress,
    poseidon_merkle_hash,
};

pub const KB_P: u32 = 0x7f00_0001;
pub const KB_R: u32 = 0x01ff_fffe; // 2^32 mod P
pub const DEFAULT_VRAM_CAP_BYTES: usize = 12 * 1024 * 1024 * 1024; // 12 GiB
pub const ERR_VRAM_CAP_EXCEEDED: c_int = -10;

/// Global mutex serializing access to the persistent CUDA `ScratchPool` across Rayon threads.
static CUDA_LOCK: OnceLock<Mutex<()>> = OnceLock::new();

fn cuda_lock() -> std::sync::MutexGuard<'static, ()> {
    CUDA_LOCK
        .get_or_init(|| Mutex::new(()))
        .lock()
        .unwrap_or_else(|e| e.into_inner())
}

/// Runtime-verified check that `p3_koala_bear::KoalaBear` stores Montgomery `u32` directly (`#[repr(transparent)]`).
pub fn verify_koalabear_monty_layout() -> bool {
    static VERIFIED: OnceLock<bool> = OnceLock::new();
    *VERIFIED.get_or_init(|| {
        if std::mem::size_of::<KB>() != 4 || std::mem::align_of::<KB>() != 4 {
            return false;
        }
        if std::mem::size_of::<EF>() != 20 || std::mem::align_of::<EF>() != 4 {
            return false;
        }
        for &v in &[0u32, 1, 2, 7, 42, 1_000_003, KB_P - 2, KB_P - 1] {
            let kb = KB::from_u32(v);
            let raw: u32 = unsafe { *(&kb as *const KB as *const u32) };
            let exp: u32 = ((v as u64 * KB_R as u64) % KB_P as u64) as u32;
            if raw != exp {
                return false;
            }
        }
        true
    })
}

#[inline]
fn kb_slice_as_monty_u32(slice: &[KB]) -> &[u32] {
    debug_assert!(verify_koalabear_monty_layout());
    unsafe { std::slice::from_raw_parts(slice.as_ptr() as *const u32, slice.len()) }
}

#[inline]
fn kb_slice_as_monty_u32_mut(slice: &mut [KB]) -> &mut [u32] {
    debug_assert!(verify_koalabear_monty_layout());
    unsafe { std::slice::from_raw_parts_mut(slice.as_mut_ptr() as *mut u32, slice.len()) }
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Serialize, Deserialize)]
pub struct WhirGpuTimings {
    pub h2d_ms: f64,
    pub kernel_ms: f64,
    pub d2h_ms: f64,
    pub h2d_bytes: usize,
    pub d2h_bytes: usize,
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

#[derive(Clone, Copy, Debug, Default, Serialize, Deserialize)]
pub struct GpuVramStats {
    pub cur_pool_bytes: usize,
    pub peak_pool_bytes: usize,
    pub cap_bytes: usize,
    pub free_dev_bytes: usize,
    pub total_dev_bytes: usize,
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
    fn whir_gpu_set_vram_cap(cap_bytes: usize);
    fn whir_gpu_reset_peak_vram();
    fn whir_gpu_query_vram_stats(
        cur_pool_bytes: *mut usize,
        peak_pool_bytes: *mut usize,
        cap_bytes: *mut usize,
        free_dev_bytes: *mut usize,
        total_dev_bytes: *mut usize,
    ) -> c_int;
    fn whir_gpu_free_scratch();
    #[allow(dead_code)]
    fn whir_gpu_dft_batch(
        h_in: *const u32,
        h_out: *mut u32,
        h: u32,
        w: u32,
        omega_canon: u32,
        timings: *mut WhirGpuTimings,
    ) -> c_int;
    fn whir_gpu_dft_batch_monty(
        h_in_monty: *const u32,
        h_out_monty: *mut u32,
        h: u32,
        w: u32,
        omega_canon: u32,
        keep_resident: c_int,
        timings: *mut WhirGpuTimings,
    ) -> c_int;
    fn whir_gpu_poseidon2_merkle(
        h_mat: *const u32,
        h: u32,
        w: u32,
        h_layers_out: *mut u32,
        timings: *mut WhirGpuTimings,
    ) -> c_int;
    fn whir_gpu_poseidon2_merkle_monty(
        h_mat_monty: *const u32,
        h: u32,
        w: u32,
        h_layers_out_monty: *mut u32,
        timings: *mut WhirGpuTimings,
    ) -> c_int;
    fn whir_gpu_poseidon2_merkle_from_resident(
        h: u32,
        w: u32,
        h_layers_out_monty: *mut u32,
        timings: *mut WhirGpuTimings,
    ) -> c_int;
    fn whir_gpu_fused_dft_and_merkle_ex(
        h_in: *const u32,
        h_dft_out: *mut u32,
        h_layers_out: *mut u32,
        h: u32,
        w: u32,
        omega_canon: u32,
        io_is_monty: c_int,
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
    fn whir_gpu_eval_base_mle_batched(
        h_poly_monty: *const u32,
        hi_len: u32,
        lo_len: u32,
        num_claims: u32,
        h_eq_hi_monty: *const u32,
        h_eq_lo_monty: *const u32,
        h_out_evals_monty: *mut u32,
        timings: *mut WhirGpuTimings,
    ) -> c_int;
    fn whir_gpu_fold_quintic(
        h_in_monty: *const u32,
        h_out_monty: *mut u32,
        half_len: u32,
        h_r_monty: *const u32,
        timings: *mut WhirGpuTimings,
    ) -> c_int;
}

pub fn query_gpu_info() -> Result<GpuDeviceInfo, String> {
    let _g = cuda_lock();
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

pub fn set_vram_cap_bytes(cap_bytes: usize) {
    let _g = cuda_lock();
    unsafe { whir_gpu_set_vram_cap(cap_bytes) };
}

pub fn reset_peak_vram() {
    let _g = cuda_lock();
    unsafe { whir_gpu_reset_peak_vram() };
}

pub fn query_vram_stats() -> Result<GpuVramStats, String> {
    let _g = cuda_lock();
    let mut st = GpuVramStats::default();
    let rc = unsafe {
        whir_gpu_query_vram_stats(
            &mut st.cur_pool_bytes,
            &mut st.peak_pool_bytes,
            &mut st.cap_bytes,
            &mut st.free_dev_bytes,
            &mut st.total_dev_bytes,
        )
    };
    if rc != 0 {
        return Err(format!("whir_gpu_query_vram_stats failed rc={rc}"));
    }
    Ok(st)
}

pub fn free_gpu_scratch() {
    let _g = cuda_lock();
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
    let _g = cuda_lock();
    let mut dft_out = if return_dft { vec![0u32; h * w] } else { Vec::new() };
    let mut layers_out = vec![0u32; (2 * h - 1) * 8];
    let mut timings = WhirGpuTimings::default();
    let rc = unsafe {
        whir_gpu_fused_dft_and_merkle_ex(
            h_in.as_ptr(),
            if return_dft { dft_out.as_mut_ptr() } else { std::ptr::null_mut() },
            layers_out.as_mut_ptr(),
            h as u32,
            w as u32,
            omega_canon,
            0,
            &mut timings,
        )
    };
    if rc != 0 {
        return Err(format!("whir_gpu_fused_dft_and_merkle failed rc={rc}"));
    }
    Ok((if return_dft { Some(dft_out) } else { None }, layers_out, timings))
}

/// Zero-copy Montgomery fused DFT + Poseidon2-24/16 Merkle directly over `KoalaBear` slices!
pub fn gpu_fused_dft_and_merkle_kb(
    h_in: &[KB],
    h: usize,
    w: usize,
    omega_canon: u32,
    return_dft: bool,
) -> Result<(Option<Vec<KB>>, Vec<KB>, WhirGpuTimings), String> {
    assert_eq!(h_in.len(), h * w);
    assert!(verify_koalabear_monty_layout(), "KoalaBear Montgomery layout check failed");
    let _g = cuda_lock();
    let mut dft_out = if return_dft {
        vec![KB::ZERO; h * w]
    } else {
        Vec::new()
    };
    let mut layers_out = vec![KB::ZERO; (2 * h - 1) * 8];
    let mut timings = WhirGpuTimings::default();
    let rc = unsafe {
        whir_gpu_fused_dft_and_merkle_ex(
            kb_slice_as_monty_u32(h_in).as_ptr(),
            if return_dft {
                kb_slice_as_monty_u32_mut(&mut dft_out).as_mut_ptr()
            } else {
                std::ptr::null_mut()
            },
            kb_slice_as_monty_u32_mut(&mut layers_out).as_mut_ptr(),
            h as u32,
            w as u32,
            omega_canon,
            1,
            &mut timings,
        )
    };
    if rc == ERR_VRAM_CAP_EXCEEDED {
        return Err("VRAM cap exceeded (rc=-10)".to_owned());
    }
    if rc != 0 {
        return Err(format!("whir_gpu_fused_dft_and_merkle_kb failed rc={rc}"));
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
    let _g = cuda_lock();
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

fn eq_evals_ef(point: &[EF]) -> Vec<EF> {
    let mut evals = vec![EF::ONE];
    for &r in point {
        let mut next = Vec::with_capacity(evals.len() * 2);
        let one_minus_r = EF::ONE - r;
        for &v in &evals {
            next.push(v * one_minus_r);
            next.push(v * r);
        }
        evals = next;
    }
    evals
}

/// Evaluate `points.len()` multilinear points over a single base-field polynomial on RTX 5080 GPU
/// using split-eq decomposition (`hi_bits = n/2`, `lo_bits = n - hi_bits`).
pub fn gpu_eval_base_mle_batched(
    poly: &[KB],
    points: &[&[EF]],
) -> Result<(Vec<EF>, WhirGpuTimings), String> {
    assert!(poly.len().is_power_of_two() && poly.len() >= 4);
    assert!(!points.is_empty());
    assert!(verify_koalabear_monty_layout());
    let nvars = poly.len().ilog2() as usize;
    let hi_bits = nvars / 2;
    let lo_bits = nvars - hi_bits;
    let hi_len = 1usize << hi_bits;
    let lo_len = 1usize << lo_bits;
    let num_claims = points.len();

    let mut eq_hi_flat: Vec<KB> = Vec::with_capacity(num_claims * hi_len * 5);
    let mut eq_lo_flat: Vec<KB> = Vec::with_capacity(num_claims * lo_len * 5);
    for pt in points {
        assert_eq!(pt.len(), nvars);
        let hi_tbl = eq_evals_ef(&pt[..hi_bits]);
        let lo_tbl = eq_evals_ef(&pt[hi_bits..]);
        for e in &hi_tbl {
            eq_hi_flat.extend_from_slice(e.as_basis_coefficients_slice());
        }
        for e in &lo_tbl {
            eq_lo_flat.extend_from_slice(e.as_basis_coefficients_slice());
        }
    }

    let mut out_kb = vec![KB::ZERO; num_claims * 5];
    let mut timings = WhirGpuTimings::default();
    let _g = cuda_lock();
    let rc = unsafe {
        whir_gpu_eval_base_mle_batched(
            kb_slice_as_monty_u32(poly).as_ptr(),
            hi_len as u32,
            lo_len as u32,
            num_claims as u32,
            kb_slice_as_monty_u32(&eq_hi_flat).as_ptr(),
            kb_slice_as_monty_u32(&eq_lo_flat).as_ptr(),
            kb_slice_as_monty_u32_mut(&mut out_kb).as_mut_ptr(),
            &mut timings,
        )
    };
    if rc == ERR_VRAM_CAP_EXCEEDED {
        return Err("VRAM cap exceeded (rc=-10)".to_owned());
    }
    if rc != 0 {
        return Err(format!("whir_gpu_eval_base_mle_batched failed rc={rc}"));
    }

    let evals = (0..num_claims)
        .map(|c| EF::from_basis_coefficients_slice(&out_kb[c * 5..(c + 1) * 5]).unwrap())
        .collect();
    Ok((evals, timings))
}

/// Single-pass QuinticExtension fold on RTX 5080 (`out[i] = lo[i] + r * (hi[i] - lo[i])`).
pub fn gpu_fold_quintic(evals: &[EF], r: EF) -> Result<(Vec<EF>, WhirGpuTimings), String> {
    assert!(evals.len() >= 2 && evals.len() % 2 == 0);
    assert!(verify_koalabear_monty_layout());
    let half = evals.len() / 2;
    let in_kb = unsafe { std::slice::from_raw_parts(evals.as_ptr() as *const KB, evals.len() * 5) };
    let mut out = vec![EF::ZERO; half];
    let out_kb = unsafe { std::slice::from_raw_parts_mut(out.as_mut_ptr() as *mut KB, half * 5) };
    let r_kb = r.as_basis_coefficients_slice();

    let mut timings = WhirGpuTimings::default();
    let _g = cuda_lock();
    let rc = unsafe {
        whir_gpu_fold_quintic(
            kb_slice_as_monty_u32(in_kb).as_ptr(),
            kb_slice_as_monty_u32_mut(out_kb).as_mut_ptr(),
            half as u32,
            kb_slice_as_monty_u32(r_kb).as_ptr(),
            &mut timings,
        )
    };
    if rc != 0 {
        return Err(format!("whir_gpu_fold_quintic failed rc={rc}"));
    }
    Ok((out, timings))
}

// ---------------------------------------------------------------------------
// Shared Telemetry & Device-Resident Codeword Bridge (Zero-Bounce DFT -> MMCS)
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct AccumulatedGpuStats {
    pub calls: usize,
    pub cpu_fallback_calls: usize,
    pub resident_handoff_hits: usize,
    pub total_h2d_ms: f64,
    pub total_kernel_ms: f64,
    pub total_d2h_ms: f64,
    pub total_h2d_bytes: usize,
    pub total_d2h_bytes: usize,
    pub total_wall_ms: f64,
    pub peak_vram_bytes: usize,
}

impl AccumulatedGpuStats {
    pub fn record(&mut self, t: WhirGpuTimings, wall_ms: f64, resident_hit: bool) {
        self.calls += 1;
        if resident_hit {
            self.resident_handoff_hits += 1;
        }
        self.total_h2d_ms += t.h2d_ms;
        self.total_kernel_ms += t.kernel_ms;
        self.total_d2h_ms += t.d2h_ms;
        self.total_h2d_bytes += t.h2d_bytes;
        self.total_d2h_bytes += t.d2h_bytes;
        self.total_wall_ms += wall_ms;
        if t.peak_vram_bytes > self.peak_vram_bytes {
            self.peak_vram_bytes = t.peak_vram_bytes;
        }
    }

    pub fn merge_from(&mut self, other: &Self) {
        self.calls += other.calls;
        self.cpu_fallback_calls += other.cpu_fallback_calls;
        self.resident_handoff_hits += other.resident_handoff_hits;
        self.total_h2d_ms += other.total_h2d_ms;
        self.total_kernel_ms += other.total_kernel_ms;
        self.total_d2h_ms += other.total_d2h_ms;
        self.total_h2d_bytes += other.total_h2d_bytes;
        self.total_d2h_bytes += other.total_d2h_bytes;
        self.total_wall_ms += other.total_wall_ms;
        self.peak_vram_bytes = self.peak_vram_bytes.max(other.peak_vram_bytes);
    }
}

#[derive(Clone, Copy, Debug, Default)]
struct ResidentTag {
    host_ptr: usize,
    len: usize,
    h: usize,
    w: usize,
}

#[derive(Clone, Default)]
pub struct DeviceCodewordBridge {
    last_dft: Arc<Mutex<Option<ResidentTag>>>,
}

impl DeviceCodewordBridge {
    pub fn new() -> Self {
        Self::default()
    }
    fn set(&self, tag: ResidentTag) {
        *self.last_dft.lock().unwrap() = Some(tag);
    }
    fn clear(&self) {
        *self.last_dft.lock().unwrap() = None;
    }
    fn take_if_matches(&self, host_ptr: usize, len: usize, h: usize, w: usize) -> bool {
        let mut guard = self.last_dft.lock().unwrap();
        if let Some(t) = *guard {
            if t.host_ptr == host_ptr && t.len == len && t.h == h && t.w == w {
                *guard = None;
                return true;
            }
        }
        false
    }
}

// ---------------------------------------------------------------------------
// CudaKoalaDft: Plonky3 TwoAdicSubgroupDft<KoalaBear> on RTX 5080 sm_120
// ---------------------------------------------------------------------------

#[derive(Clone)]
pub struct CudaKoalaDft {
    pub stats: Arc<Mutex<AccumulatedGpuStats>>,
    pub bridge: DeviceCodewordBridge,
    cpu_fallback: Radix2DFTSmallBatch<KB>,
    /// Minimum `h * w` elements to offload to GPU (below this, CPU beats PCIe launch overhead).
    pub min_gpu_elems: usize,
}

impl Default for CudaKoalaDft {
    fn default() -> Self {
        Self::with_bridge(DeviceCodewordBridge::new())
    }
}

impl CudaKoalaDft {
    pub fn with_bridge(bridge: DeviceCodewordBridge) -> Self {
        Self {
            stats: Arc::new(Mutex::new(AccumulatedGpuStats::default())),
            bridge,
            cpu_fallback: Radix2DFTSmallBatch::default(),
            min_gpu_elems: 16_384,
        }
    }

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
        if h * w < self.min_gpu_elems || !verify_koalabear_monty_layout() {
            self.bridge.clear();
            self.stats.lock().unwrap().cpu_fallback_calls += 1;
            return self.cpu_fallback.dft_batch(mat).to_row_major_matrix();
        }
        let log_h = h.ilog2() as usize;
        let omega = KB::two_adic_generator(log_h).as_canonical_u32();

        let t0 = std::time::Instant::now();
        let mut out_vals = vec![KB::ZERO; h * w];
        let mut timings = WhirGpuTimings::default();
        let rc = {
            let _g = cuda_lock();
            unsafe {
                whir_gpu_dft_batch_monty(
                    kb_slice_as_monty_u32(&mat.values).as_ptr(),
                    kb_slice_as_monty_u32_mut(&mut out_vals).as_mut_ptr(),
                    h as u32,
                    w as u32,
                    omega,
                    1, // keep resident in d_buf_b for immediate zero-H2D CudaPoseidon2Mmcs::commit!
                    &mut timings,
                )
            }
        };
        assert_eq!(rc, 0, "whir_gpu_dft_batch_monty failed with rc={rc}");
        let host_ptr = out_vals.as_ptr() as usize;
        self.bridge.set(ResidentTag {
            host_ptr,
            len: out_vals.len(),
            h,
            w,
        });
        self.stats
            .lock()
            .unwrap()
            .record(timings, t0.elapsed().as_secs_f64() * 1000.0, false);
        RowMajorMatrix::new(out_vals, w)
    }

    fn dft_algebra_batch<V: BasedVectorSpace<KB> + Clone + Send + Sync>(
        &self,
        mat: RowMajorMatrix<V>,
    ) -> RowMajorMatrix<V> {
        let h = mat.height();
        let init_width = mat.width();
        let w_base = init_width * V::DIMENSION;
        let base_mat = RowMajorMatrix::new(V::flatten_to_base(mat.values), w_base);
        let base_dft_output = self.dft_batch(base_mat);
        let was_resident = self.bridge.take_if_matches(
            base_dft_output.values.as_ptr() as usize,
            base_dft_output.values.len(),
            h,
            w_base,
        );
        let out_v = RowMajorMatrix::new(
            V::reconstitute_from_base(base_dft_output.values),
            init_width,
        );
        if was_resident
            && std::mem::size_of::<V>() == V::DIMENSION * std::mem::size_of::<KB>()
            && std::mem::align_of::<V>() == std::mem::align_of::<KB>()
        {
            // Re-tag the resident VRAM codeword with the reconstituted Vec<V> pointer so
            // ExtensionMmcs -> FlatMatrixView -> CudaPoseidon2Mmcs::commit hits with 0 H2D bytes!
            self.bridge.set(ResidentTag {
                host_ptr: out_v.values.as_ptr() as usize,
                len: h * w_base,
                h,
                w: w_base,
            });
        }
        out_v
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
    pub bridge: DeviceCodewordBridge,
    pub min_gpu_rows: usize,
}

impl Default for CudaPoseidon2Mmcs {
    fn default() -> Self {
        Self::new()
    }
}

impl CudaPoseidon2Mmcs {
    pub fn new() -> Self {
        Self::with_bridge(DeviceCodewordBridge::new())
    }

    pub fn with_bridge(bridge: DeviceCodewordBridge) -> Self {
        let cpu_verifier =
            CpuPoseidonMmcs::new(poseidon_merkle_hash(), poseidon_merkle_compress(), 0);
        Self {
            cpu_verifier,
            stats: Arc::new(Mutex::new(AccumulatedGpuStats::default())),
            bridge,
            min_gpu_rows: 256,
        }
    }

    pub fn reset_stats(&self) {
        *self.stats.lock().unwrap() = AccumulatedGpuStats::default();
    }

    pub fn snapshot_stats(&self) -> AccumulatedGpuStats {
        self.stats.lock().unwrap().clone()
    }

    /// Build `CudaMerkleProverData` directly from a pre-computed flat Montgomery layer buffer.
    pub fn prover_data_from_flat_layers<M>(
        leaves: Vec<M>,
        h: usize,
        layers_kb: &[KB],
    ) -> (MerkleCap<KB, [KB; 8]>, CudaMerkleProverData<M>) {
        let mut digest_layers = Vec::with_capacity(h.ilog2() as usize + 1);
        let mut off = 0usize;
        let mut cur_len = h;
        loop {
            let mut layer = Vec::with_capacity(cur_len);
            for i in 0..cur_len {
                let base = off + i * 8;
                let mut d = [KB::ZERO; 8];
                d.copy_from_slice(&layers_kb[base..base + 8]);
                layer.push(d);
            }
            digest_layers.push(layer);
            off += cur_len * 8;
            if cur_len == 1 {
                break;
            }
            cur_len >>= 1;
        }
        let root = digest_layers.last().unwrap()[0];
        (
            MerkleCap::new(vec![root]),
            CudaMerkleProverData {
                leaves,
                digest_layers,
            },
        )
    }
}

#[derive(Clone)]
pub struct CudaMerkleProverData<M> {
    pub leaves: Vec<M>,
    /// Layers bottom-up: `digest_layers[0]` has `H` leaf digests, ..., `digest_layers.last()` has `[root]`.
    pub digest_layers: Vec<Vec<[KB; 8]>>,
}

impl Mmcs<KB> for CudaPoseidon2Mmcs {
    type ProverData<M> = Arc<CudaMerkleProverData<M>>;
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
        let row0_ptr = mat
            .row_slice(0)
            .map(|r| r.as_ref().as_ptr() as usize)
            .unwrap_or(0);

        let use_monty = verify_koalabear_monty_layout();
        let mut layers_kb = vec![KB::ZERO; (2 * h - 1) * 8];
        let mut timings = WhirGpuTimings::default();
        let mut resident_hit = false;

        if use_monty && h >= self.min_gpu_rows && self.bridge.take_if_matches(row0_ptr, h * w, h, w) {
            let rc = {
                let _g = cuda_lock();
                unsafe {
                    whir_gpu_poseidon2_merkle_from_resident(
                        h as u32,
                        w as u32,
                        kb_slice_as_monty_u32_mut(&mut layers_kb).as_mut_ptr(),
                        &mut timings,
                    )
                }
            };
            if rc == 0 {
                resident_hit = true;
            }
        }

        if !resident_hit {
            if use_monty {
                // Zero-copy if contiguous row-major (standard for Plonky3 RowMajorMatrix / DenseMatrix), else flatten in KB directly
                let is_contiguous = h <= 1
                    || (mat
                        .row_slice(h - 1)
                        .map(|r| r.as_ref().as_ptr() as usize)
                        .unwrap_or(0)
                        == row0_ptr + (h - 1) * w * std::mem::size_of::<KB>());
                let owned_flat: Vec<KB>;
                let mat_slice: &[KB] = if is_contiguous && row0_ptr != 0 {
                    unsafe { std::slice::from_raw_parts(row0_ptr as *const KB, h * w) }
                } else {
                    owned_flat = (0..h)
                        .flat_map(|r| mat.row_slice(r).unwrap().as_ref().to_vec())
                        .collect();
                    &owned_flat
                };
                let rc = {
                    let _g = cuda_lock();
                    unsafe {
                        whir_gpu_poseidon2_merkle_monty(
                            kb_slice_as_monty_u32(mat_slice).as_ptr(),
                            h as u32,
                            w as u32,
                            kb_slice_as_monty_u32_mut(&mut layers_kb).as_mut_ptr(),
                            &mut timings,
                        )
                    }
                };
                assert_eq!(rc, 0, "whir_gpu_poseidon2_merkle_monty failed rc={rc}");
            } else {
                let mut flat = Vec::with_capacity(h * w);
                for row_idx in 0..h {
                    for val in mat.row_slice(row_idx).unwrap().as_ref() {
                        flat.push(val.as_canonical_u32());
                    }
                }
                let mut layers_flat = vec![0u32; (2 * h - 1) * 8];
                let rc = {
                    let _g = cuda_lock();
                    unsafe {
                        whir_gpu_poseidon2_merkle(
                            flat.as_ptr(),
                            h as u32,
                            w as u32,
                            layers_flat.as_mut_ptr(),
                            &mut timings,
                        )
                    }
                };
                assert_eq!(rc, 0, "whir_gpu_poseidon2_merkle failed rc={rc}");
                for (dst, &src) in layers_kb.iter_mut().zip(layers_flat.iter()) {
                    *dst = KB::from_u32(src);
                }
            }
        }

        let (cap, pd) = Self::prover_data_from_flat_layers(inputs, h, &layers_kb);
        self.stats.lock().unwrap().record(
            timings,
            t0.elapsed().as_secs_f64() * 1000.0,
            resident_hit,
        );
        (cap, Arc::new(pd))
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

/// Pair of `(CudaKoalaDft, CudaPoseidon2Mmcs)` sharing a `DeviceCodewordBridge` so `dft -> commit`
/// runs zero-bounce in VRAM!
pub fn make_bridged_cuda_pcs_parts() -> (CudaKoalaDft, CudaPoseidon2Mmcs) {
    let bridge = DeviceCodewordBridge::new();
    (
        CudaKoalaDft::with_bridge(bridge.clone()),
        CudaPoseidon2Mmcs::with_bridge(bridge),
    )
}
