//! Batched Spartan-WHIR R1CS circuit for `tl/qproof-channel-batch-whir/v1/k{K}`
//! (`TL-QPROOF-WHIR-04`).
//!
//! Groups `m` (`1 <= m <= K`, for fixed circuit capacity `K in {1, 2, 4, 8, 16}`) chained
//! authorized TradeLayer channel transitions into ONE Spartan-WHIR SPARK proof with:
//! - ONE shared domain/chain/authority root (`domain_root`),
//! - ONE batch prior state commitment (`batch_prior_state_commitment`),
//! - ONE batch resulting state commitment (`batch_resulting_state_commitment`),
//! - ONE exact per-transition chained SHA-256 accumulator (`batch_transitions_commitment`),
//! - ONE batch authorization metadata commitment (`batch_auth_commitment`),
//! - Full support for bounded-window partial batches (`active_count = m <= K`) with
//!   algebraically zero-drift inactive padding slots (`i >= m`).
//!
//! # Public Inputs (`160` bytes = `5 x 32 B`, exact same width as single-tx `TL-QPROOF-WHIR-03`)
//! 1. `[0..32]`   `chain_genesis_hash`
//! 2. `[32..64]`  `batch_prior_state_commitment`
//! 3. `[64..96]`  `batch_resulting_state_commitment`
//! 4. `[96..128]` `batch_transitions_commitment`
//! 5. `[128..160]` `batch_auth_commitment`

use p3_field::PrimeCharacteristicRing;
use sha2::{Digest, Sha256};
use spartan_whir::{R1csShape, R1csWitness, engine::F};

use crate::r1cs::{Bit, Builder, Byte, bind_equal_bits, constrain_bound, le_bits};
use crate::tl_qproof_channel::{compute_domain_root, compute_state_commitment};

pub const TL_QPROOF_CHANNEL_BATCH_WHIR_VERSION: u32 = 1;
pub const TL_QPROOF_CHANNEL_BATCH_PUBLIC_BYTES: usize = 160;
pub const SUPPORTED_BATCH_CAPACITIES: [usize; 5] = [1, 2, 4, 8, 16];
pub const TL_QPROOF_CHANNEL_MAX_ATOMS: u64 = 1u64 << 51;

const DOMAIN_TAG_DM: &[u8; 8] = b"TLQPW3DM";
const DOMAIN_TAG_ST: &[u8; 8] = b"TLQPW3ST";
const DOMAIN_TAG_B0: &[u8; 8] = b"TLQPW4B0";
const DOMAIN_TAG_BT: &[u8; 8] = b"TLQPW4BT";

pub fn is_supported_batch_capacity(k: usize) -> bool {
    SUPPORTED_BATCH_CAPACITIES.contains(&k)
}

pub fn batch_relation_id(capacity: usize) -> String {
    format!("tl/qproof-channel-batch-whir/v1/k{capacity}")
}

fn sha256_32(data: &[u8]) -> [u8; 32] {
    let d = Sha256::digest(data);
    let mut out = [0u8; 32];
    out.copy_from_slice(&d);
    out
}

/// Initial accumulator: `SHA256("TLQPW4B0" || batch_prior_state_commitment[32])` (40 B = 1 block).
pub fn compute_batch_acc_init(batch_prior_state_commitment: &[u8; 32]) -> [u8; 32] {
    let mut buf = [0u8; 40];
    buf[0..8].copy_from_slice(DOMAIN_TAG_B0);
    buf[8..40].copy_from_slice(batch_prior_state_commitment);
    sha256_32(&buf)
}

/// Per-transition chained accumulator fold (exact `119 B` = 2 SHA-256 blocks!):
/// `SHA256(acc_prev[32] || qproof_td[32] || next_spk_hash[32] || bal_a_after_le7 || bal_b_after_le7 || fee_atoms_le7 || slot_a_u8 || slot_b_u8)`.
#[allow(clippy::too_many_arguments)]
pub fn compute_batch_step_acc(
    acc_prev: &[u8; 32],
    qproof_transition_digest: &[u8; 32],
    next_spk_hash: &[u8; 32],
    bal_a_after: u64,
    bal_b_after: u64,
    fee_atoms: u64,
    lms_slot_a: u32,
    lms_slot_b: u32,
) -> [u8; 32] {
    let mut buf = [0u8; 119];
    buf[0..32].copy_from_slice(acc_prev);
    buf[32..64].copy_from_slice(qproof_transition_digest);
    buf[64..96].copy_from_slice(next_spk_hash);
    buf[96..103].copy_from_slice(&bal_a_after.to_le_bytes()[..7]);
    buf[103..110].copy_from_slice(&bal_b_after.to_le_bytes()[..7]);
    buf[110..117].copy_from_slice(&fee_atoms.to_le_bytes()[..7]);
    buf[117] = lms_slot_a as u8;
    buf[118] = lms_slot_b as u8;
    sha256_32(&buf)
}

/// Final batch authorization & cardinality commitment (`112 B` = 2 SHA-256 blocks):
/// `SHA256("TLQPW4BT" || prior[32] || resulting[32] || transitions_acc[32] || active_count_le4 || capacity_le4)`.
pub fn compute_batch_auth_commitment(
    batch_prior_state_commitment: &[u8; 32],
    batch_resulting_state_commitment: &[u8; 32],
    batch_transitions_commitment: &[u8; 32],
    active_count: u32,
    capacity: u32,
) -> [u8; 32] {
    let mut buf = [0u8; 112];
    buf[0..8].copy_from_slice(DOMAIN_TAG_BT);
    buf[8..40].copy_from_slice(batch_prior_state_commitment);
    buf[40..72].copy_from_slice(batch_resulting_state_commitment);
    buf[72..104].copy_from_slice(batch_transitions_commitment);
    buf[104..108].copy_from_slice(&active_count.to_le_bytes());
    buf[108..112].copy_from_slice(&capacity.to_le_bytes());
    sha256_32(&buf)
}

/// One transition slot inside a batched WHIR channel witness.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TlQproofChannelBatchStepV1 {
    pub active: bool,
    pub next_spk_hash: [u8; 32],
    pub bal_a_after: u64,
    pub bal_b_after: u64,
    pub fee_atoms: u64,
    pub qproof_transition_digest: [u8; 32],
    pub lms_slot_a: u32,
    pub lms_slot_b: u32,
}

/// Complete witness for a batched WHIR channel proof of fixed capacity `K`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TlQproofChannelBatchWitnessV1 {
    pub capacity: usize,
    pub chain_genesis_hash: [u8; 32],
    pub auth_policy_hash: [u8; 32],
    pub lms_pubkeys_hash: [u8; 32],
    pub initial_spk_hash: [u8; 32],
    pub initial_bal_a: u64,
    pub initial_bal_b: u64,
    pub initial_fee_sink: u64,
    pub initial_seq: u64,
    pub steps: Vec<TlQproofChannelBatchStepV1>,
}

/// Canonical `160`-byte (`5 x 32 B`) public inputs for `tl/qproof-channel-batch-whir/v1/k{K}`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TlQproofChannelBatchPublicV1 {
    pub chain_genesis_hash: [u8; 32],
    pub batch_prior_state_commitment: [u8; 32],
    pub batch_resulting_state_commitment: [u8; 32],
    pub batch_transitions_commitment: [u8; 32],
    pub batch_auth_commitment: [u8; 32],
}

impl TlQproofChannelBatchPublicV1 {
    pub fn to_bytes(&self) -> [u8; TL_QPROOF_CHANNEL_BATCH_PUBLIC_BYTES] {
        let mut out = [0u8; TL_QPROOF_CHANNEL_BATCH_PUBLIC_BYTES];
        out[0..32].copy_from_slice(&self.chain_genesis_hash);
        out[32..64].copy_from_slice(&self.batch_prior_state_commitment);
        out[64..96].copy_from_slice(&self.batch_resulting_state_commitment);
        out[96..128].copy_from_slice(&self.batch_transitions_commitment);
        out[128..160].copy_from_slice(&self.batch_auth_commitment);
        out
    }

    pub fn from_bytes(raw: &[u8]) -> Result<Self, String> {
        if raw.len() != TL_QPROOF_CHANNEL_BATCH_PUBLIC_BYTES {
            return Err(format!(
                "expected {} public bytes, got {}",
                TL_QPROOF_CHANNEL_BATCH_PUBLIC_BYTES,
                raw.len()
            ));
        }
        Ok(Self {
            chain_genesis_hash: raw[0..32].try_into().unwrap(),
            batch_prior_state_commitment: raw[32..64].try_into().unwrap(),
            batch_resulting_state_commitment: raw[64..96].try_into().unwrap(),
            batch_transitions_commitment: raw[96..128].try_into().unwrap(),
            batch_auth_commitment: raw[128..160].try_into().unwrap(),
        })
    }

    pub fn to_field_elements(&self) -> Vec<F> {
        self.to_bytes().iter().map(|&b| F::from_u8(b)).collect()
    }

    pub fn statement_sha256(&self, capacity: usize) -> [u8; 32] {
        let mut h = Sha256::new();
        h.update(batch_relation_id(capacity).as_bytes());
        h.update(b"|");
        h.update(self.to_bytes());
        let d = h.finalize();
        let mut out = [0u8; 32];
        out.copy_from_slice(&d);
        out
    }
}

impl TlQproofChannelBatchWitnessV1 {
    /// Pads an active slice of `1..=capacity` transitions out to fixed circuit capacity `capacity`.
    #[allow(clippy::too_many_arguments)]
    pub fn from_active_steps(
        capacity: usize,
        chain_genesis_hash: [u8; 32],
        auth_policy_hash: [u8; 32],
        lms_pubkeys_hash: [u8; 32],
        initial_spk_hash: [u8; 32],
        initial_bal_a: u64,
        initial_bal_b: u64,
        initial_fee_sink: u64,
        initial_seq: u64,
        active_steps: Vec<TlQproofChannelBatchStepV1>,
    ) -> Result<Self, String> {
        if !is_supported_batch_capacity(capacity) {
            return Err(format!("unsupported batch capacity {capacity}"));
        }
        if active_steps.is_empty() || active_steps.len() > capacity {
            return Err(format!(
                "active step count {} must be in 1..={capacity}",
                active_steps.len()
            ));
        }
        let mut steps = active_steps;
        let last_spk = steps.last().unwrap().next_spk_hash;
        let last_a = steps.last().unwrap().bal_a_after;
        let last_b = steps.last().unwrap().bal_b_after;
        while steps.len() < capacity {
            steps.push(TlQproofChannelBatchStepV1 {
                active: false,
                next_spk_hash: last_spk,
                bal_a_after: last_a,
                bal_b_after: last_b,
                fee_atoms: 0,
                qproof_transition_digest: [0u8; 32],
                lms_slot_a: 0,
                lms_slot_b: 0,
            });
        }
        Ok(Self {
            capacity,
            chain_genesis_hash,
            auth_policy_hash,
            lms_pubkeys_hash,
            initial_spk_hash,
            initial_bal_a,
            initial_bal_b,
            initial_fee_sink,
            initial_seq,
            steps,
        })
    }

    pub fn validate_semantics(&self) -> Result<u32, String> {
        if !is_supported_batch_capacity(self.capacity) {
            return Err(format!("unsupported batch capacity {}", self.capacity));
        }
        if self.steps.len() != self.capacity {
            return Err(format!(
                "steps len {} != capacity {}",
                self.steps.len(),
                self.capacity
            ));
        }
        if self.initial_bal_a >= TL_QPROOF_CHANNEL_MAX_ATOMS
            || self.initial_bal_b >= TL_QPROOF_CHANNEL_MAX_ATOMS
            || self.initial_fee_sink >= TL_QPROOF_CHANNEL_MAX_ATOMS
            || self.initial_seq >= TL_QPROOF_CHANNEL_MAX_ATOMS
        {
            return Err("initial state exceeds 51-bit bound".into());
        }
        if !self.steps[0].active {
            return Err("batch must have active[0] == true".into());
        }
        let mut seen_inactive = false;
        let mut active_count = 0u32;
        let mut curr_spk = self.initial_spk_hash;
        let mut curr_a = self.initial_bal_a;
        let mut curr_b = self.initial_bal_b;
        let mut curr_fee_sink = self.initial_fee_sink;
        let mut curr_seq = self.initial_seq;

        for (i, st) in self.steps.iter().enumerate() {
            if st.bal_a_after >= TL_QPROOF_CHANNEL_MAX_ATOMS
                || st.bal_b_after >= TL_QPROOF_CHANNEL_MAX_ATOMS
                || st.fee_atoms >= TL_QPROOF_CHANNEL_MAX_ATOMS
            {
                return Err(format!("step {i} exceeds 51-bit bound"));
            }
            if st.active {
                if seen_inactive {
                    return Err(format!("non-monotonic active mask at step {i}"));
                }
                active_count += 1;
                if st.lms_slot_a >= 32 || st.lms_slot_b >= 32 {
                    return Err(format!("step {i} LMS slot out of range (< 32)"));
                }
                if st.next_spk_hash == curr_spk {
                    return Err(format!("step {i} reuses channel scriptPubKey"));
                }
                let lhs = (curr_a as u128) + (curr_b as u128);
                let rhs = (st.bal_a_after as u128) + (st.bal_b_after as u128) + (st.fee_atoms as u128);
                if lhs != rhs || lhs >= TL_QPROOF_CHANNEL_MAX_ATOMS as u128 {
                    return Err(format!("step {i} conservation breach: {lhs} != {rhs}"));
                }
                curr_fee_sink = curr_fee_sink
                    .checked_add(st.fee_atoms)
                    .ok_or("fee sink overflow")?;
                curr_seq = curr_seq.checked_add(1).ok_or("seq overflow")?;
                if curr_fee_sink >= TL_QPROOF_CHANNEL_MAX_ATOMS
                    || curr_seq >= TL_QPROOF_CHANNEL_MAX_ATOMS
                {
                    return Err(format!("step {i} fee_sink/seq exceeds 51-bit bound"));
                }
                curr_spk = st.next_spk_hash;
                curr_a = st.bal_a_after;
                curr_b = st.bal_b_after;
            } else {
                seen_inactive = true;
                if st.next_spk_hash != curr_spk
                    || st.bal_a_after != curr_a
                    || st.bal_b_after != curr_b
                    || st.fee_atoms != 0
                    || st.qproof_transition_digest != [0u8; 32]
                    || st.lms_slot_a != 0
                    || st.lms_slot_b != 0
                {
                    return Err(format!("inactive padding step {i} has non-zero drift"));
                }
            }
        }
        Ok(active_count)
    }

    pub fn expected_public(&self) -> TlQproofChannelBatchPublicV1 {
        let domain_root = compute_domain_root(
            &self.chain_genesis_hash,
            &self.auth_policy_hash,
            &self.lms_pubkeys_hash,
        );
        let prior = compute_state_commitment(
            &domain_root,
            &self.initial_spk_hash,
            self.initial_bal_a,
            self.initial_bal_b,
            self.initial_fee_sink,
            self.initial_seq,
        );
        let mut acc = compute_batch_acc_init(&prior);
        let mut curr_spk = self.initial_spk_hash;
        let mut curr_a = self.initial_bal_a;
        let mut curr_b = self.initial_bal_b;
        let mut curr_fee_sink = self.initial_fee_sink;
        let mut curr_seq = self.initial_seq;
        let mut active_count = 0u32;

        for st in &self.steps {
            if st.active {
                active_count += 1;
                curr_fee_sink = curr_fee_sink.wrapping_add(st.fee_atoms);
                curr_seq = curr_seq.wrapping_add(1);
                curr_spk = st.next_spk_hash;
                curr_a = st.bal_a_after;
                curr_b = st.bal_b_after;
                acc = compute_batch_step_acc(
                    &acc,
                    &st.qproof_transition_digest,
                    &st.next_spk_hash,
                    st.bal_a_after,
                    st.bal_b_after,
                    st.fee_atoms,
                    st.lms_slot_a,
                    st.lms_slot_b,
                );
            }
        }
        let resulting = compute_state_commitment(
            &domain_root,
            &curr_spk,
            curr_a,
            curr_b,
            curr_fee_sink,
            curr_seq,
        );
        let auth = compute_batch_auth_commitment(
            &prior,
            &resulting,
            &acc,
            active_count,
            self.capacity as u32,
        );
        TlQproofChannelBatchPublicV1 {
            chain_genesis_hash: self.chain_genesis_hash,
            batch_prior_state_commitment: prior,
            batch_resulting_state_commitment: resulting,
            batch_transitions_commitment: acc,
            batch_auth_commitment: auth,
        }
    }

    pub fn canonical_shape_fixture(capacity: usize) -> Self {
        let mut active_steps = Vec::with_capacity(capacity);
        let mut bal_a = 100_000_000u64;
        let mut bal_b = 100_000_000u64;
        for i in 0..capacity {
            let fee = 1_000u64;
            if i % 2 == 0 {
                bal_a += 50_000;
                bal_b -= 51_000;
            } else {
                bal_a -= 31_000;
                bal_b += 30_000;
            }
            let mut spk = [0x20u8; 32];
            spk[0] = (i as u8).wrapping_add(1);
            let mut td = [0x60u8; 32];
            td[0] = (i as u8).wrapping_add(1);
            active_steps.push(TlQproofChannelBatchStepV1 {
                active: true,
                next_spk_hash: spk,
                bal_a_after: bal_a,
                bal_b_after: bal_b,
                fee_atoms: fee,
                qproof_transition_digest: td,
                lms_slot_a: (i as u32) % 32,
                lms_slot_b: (i as u32) % 32,
            });
        }
        Self::from_active_steps(
            capacity,
            [0x11; 32],
            [0x22; 32],
            [0x33; 32],
            [0x44; 32],
            100_000_000,
            100_000_000,
            0,
            0,
            active_steps,
        )
        .expect("canonical fixture valid")
    }
}

fn bits_to_bytes_le(bits: &[Bit]) -> Vec<Byte> {
    assert_eq!(bits.len() % 8, 0);
    bits.chunks_exact(8)
        .map(|c| std::array::from_fn(|i| c[i]))
        .collect()
}

/// Synthesizes the fixed-capacity `K` batched Spartan-WHIR R1CS circuit
/// `tl/qproof-channel-batch-whir/v1/k{K}`.
///
/// The `R1csShape` depends strictly on `capacity` (`K in {1, 2, 4, 8, 16}`), enabling one-time
/// deterministic VK setup & caching per capacity while admitting any `active_count in 1..=K`.
pub fn synthesize_tl_qproof_channel_batch_r1cs(
    w: &TlQproofChannelBatchWitnessV1,
) -> (
    R1csShape<F>,
    R1csWitness<F>,
    Vec<F>,
    TlQproofChannelBatchPublicV1,
) {
    assert!(is_supported_batch_capacity(w.capacity));
    assert_eq!(w.steps.len(), w.capacity);
    let pub_v1 = w.expected_public();
    let mut b = Builder::default();

    // 1. Allocate domain + initial state inputs.
    let chain_bytes = b.input_bytes(&w.chain_genesis_hash);
    let auth_policy_bytes = b.input_bytes(&w.auth_policy_hash);
    let lms_pubkeys_bytes = b.input_bytes(&w.lms_pubkeys_hash);

    let init_spk_bytes = b.input_bytes(&w.initial_spk_hash);
    let init_a_bytes = b.input_bytes(&w.initial_bal_a.to_le_bytes());
    let init_b_bytes = b.input_bytes(&w.initial_bal_b.to_le_bytes());
    let init_fee_sink_bytes = b.input_bytes(&w.initial_fee_sink.to_le_bytes());
    let init_seq_bytes = b.input_bytes(&w.initial_seq.to_le_bytes());

    let mut curr_a_bits = le_bits(&init_a_bytes);
    let mut curr_b_bits = le_bits(&init_b_bytes);
    let mut curr_fee_sink_bits = le_bits(&init_fee_sink_bytes);
    let mut curr_seq_bits = le_bits(&init_seq_bytes);
    for bits in [
        &curr_a_bits,
        &curr_b_bits,
        &curr_fee_sink_bits,
        &curr_seq_bits,
    ] {
        constrain_bound(&mut b, bits, 51);
    }

    // 2. Shared domain_root (2 SHA-256 blocks ONCE per batch).
    let mut dm_preimage = Builder::constant_bytes(DOMAIN_TAG_DM);
    dm_preimage.extend_from_slice(&chain_bytes);
    dm_preimage.extend_from_slice(&auth_policy_bytes);
    dm_preimage.extend_from_slice(&lms_pubkeys_bytes);
    let domain_root = b.sha256(&dm_preimage);

    // 3. Single batch_prior_state_commitment (2 SHA-256 blocks ONCE per batch).
    let mut prior_preimage = Builder::constant_bytes(DOMAIN_TAG_ST);
    prior_preimage.extend_from_slice(&domain_root);
    prior_preimage.extend_from_slice(&init_spk_bytes);
    prior_preimage.extend_from_slice(&init_a_bytes);
    prior_preimage.extend_from_slice(&init_b_bytes);
    prior_preimage.extend_from_slice(&init_fee_sink_bytes);
    prior_preimage.extend_from_slice(&init_seq_bytes);
    let prior_state = b.sha256(&prior_preimage);

    // 4. Initial batch accumulator (1 SHA-256 block ONCE per batch).
    let mut b0_preimage = Builder::constant_bytes(DOMAIN_TAG_B0);
    b0_preimage.extend_from_slice(&prior_state);
    let mut curr_acc = b.sha256(&b0_preimage);

    // 5. Chained step loop over fixed capacity K (2 SHA-256 blocks + exact arithmetic per step).
    let mut curr_spk_bytes = init_spk_bytes;
    let mut curr_a_bytes = init_a_bytes;
    let mut curr_b_bytes = init_b_bytes;
    let mut prev_active_bit: Option<Bit> = None;
    let mut active_count_bits: Vec<Bit> = vec![Bit::constant(false); 64];

    for (i, st) in w.steps.iter().enumerate() {
        let active = b.allocate_public_bool(st.active);
        if i == 0 {
            b.equal(active, Bit::constant(true));
        } else {
            let prev = prev_active_bit.unwrap();
            let not_prev = b.bit_not(prev);
            let bad_jump = b.bit_and(active, not_prev);
            b.equal(bad_jump, Bit::constant(false));
        }
        prev_active_bit = Some(active);
        let inactive = b.bit_not(active);

        let next_spk_bytes = b.input_bytes(&st.next_spk_hash);
        let next_a_bytes = b.input_bytes(&st.bal_a_after.to_le_bytes());
        let next_b_bytes = b.input_bytes(&st.bal_b_after.to_le_bytes());
        let fee_bytes = b.input_bytes(&st.fee_atoms.to_le_bytes());
        let td_bytes = b.input_bytes(&st.qproof_transition_digest);
        let slot_a_bytes = b.input_bytes(&st.lms_slot_a.to_le_bytes());
        let slot_b_bytes = b.input_bytes(&st.lms_slot_b.to_le_bytes());

        let next_a_bits = le_bits(&next_a_bytes);
        let next_b_bits = le_bits(&next_b_bytes);
        let fee_bits = le_bits(&fee_bytes);
        constrain_bound(&mut b, &next_a_bits, 51);
        constrain_bound(&mut b, &next_b_bits, 51);
        constrain_bound(&mut b, &fee_bits, 51);

        let slot_a_bits = le_bits(&slot_a_bytes);
        let slot_b_bits = le_bits(&slot_b_bytes);
        constrain_bound(&mut b, &slot_a_bits, 5);
        constrain_bound(&mut b, &slot_b_bits, 5);

        // Inactive padding slots must have ZERO state/accounting drift.
        b.assert_bytes_eq_if(inactive, &next_spk_bytes, &curr_spk_bytes);
        b.assert_bytes_eq_if(inactive, &next_a_bytes, &curr_a_bytes);
        b.assert_bytes_eq_if(inactive, &next_b_bytes, &curr_b_bytes);
        b.assert_bytes_zero_if(inactive, &fee_bytes);
        b.assert_bytes_zero_if(inactive, &td_bytes);
        b.assert_bytes_zero_if(inactive, &slot_a_bytes);
        b.assert_bytes_zero_if(inactive, &slot_b_bytes);

        // Per-step exact balance conservation: curr_a + curr_b == next_a + next_b + fee.
        let lhs = b.add(&[curr_a_bits, curr_b_bits]);
        constrain_bound(&mut b, &lhs, 51);
        let rhs = b.add(&[next_a_bits.clone(), next_b_bits.clone(), fee_bits.clone()]);
        constrain_bound(&mut b, &rhs, 51);
        bind_equal_bits(&mut b, &lhs, &rhs);

        // Cumulative fee sink: curr_fee_sink + fee.
        let next_fee_sink_bits = b.add(&[curr_fee_sink_bits, fee_bits]);
        constrain_bound(&mut b, &next_fee_sink_bits, 51);

        // Monotonic sequence & active_count increment: +1 if active, +0 if inactive.
        let mut inc_bits = vec![Bit::constant(false); 64];
        inc_bits[0] = active;
        let next_seq_bits = b.add(&[curr_seq_bits, inc_bits.clone()]);
        constrain_bound(&mut b, &next_seq_bits, 51);
        active_count_bits = b.add(&[active_count_bits, inc_bits]);
        constrain_bound(&mut b, &active_count_bits, 8);

        // Single-use channel UTXO non-reuse on every active step.
        b.assert_bytes_neq_if(active, &curr_spk_bytes, &next_spk_bytes);

        // Per-transition accounting fold (exact 119 B = 2 SHA-256 blocks).
        let mut step_preimage = Vec::with_capacity(119);
        step_preimage.extend_from_slice(&curr_acc);
        step_preimage.extend_from_slice(&td_bytes);
        step_preimage.extend_from_slice(&next_spk_bytes);
        step_preimage.extend_from_slice(&next_a_bytes[0..7]);
        step_preimage.extend_from_slice(&next_b_bytes[0..7]);
        step_preimage.extend_from_slice(&fee_bytes[0..7]);
        step_preimage.push(slot_a_bytes[0]);
        step_preimage.push(slot_b_bytes[0]);
        debug_assert_eq!(step_preimage.len(), 119);
        let folded_acc = b.sha256(&step_preimage);
        curr_acc = b.choose_bytes(active, &folded_acc, &curr_acc);

        curr_spk_bytes = next_spk_bytes;
        curr_a_bytes = next_a_bytes;
        curr_b_bytes = next_b_bytes;
        curr_a_bits = next_a_bits;
        curr_b_bits = next_b_bits;
        curr_fee_sink_bits = next_fee_sink_bits;
        curr_seq_bits = next_seq_bits;
    }

    // 6. Single batch_resulting_state_commitment (2 SHA-256 blocks ONCE per batch).
    let final_fee_sink_bytes = bits_to_bytes_le(&curr_fee_sink_bits);
    let final_seq_bytes = bits_to_bytes_le(&curr_seq_bits);
    let mut res_preimage = Builder::constant_bytes(DOMAIN_TAG_ST);
    res_preimage.extend_from_slice(&domain_root);
    res_preimage.extend_from_slice(&curr_spk_bytes);
    res_preimage.extend_from_slice(&curr_a_bytes);
    res_preimage.extend_from_slice(&curr_b_bytes);
    res_preimage.extend_from_slice(&final_fee_sink_bytes);
    res_preimage.extend_from_slice(&final_seq_bytes);
    let resulting_state = b.sha256(&res_preimage);

    // 7. Batch authorization & cardinality commitment (2 SHA-256 blocks ONCE per batch).
    let active_count_bytes_le4 = bits_to_bytes_le(&active_count_bits[0..32]);
    let capacity_bytes_le4 = Builder::constant_bytes(&(w.capacity as u32).to_le_bytes());
    let mut bt_preimage = Builder::constant_bytes(DOMAIN_TAG_BT);
    bt_preimage.extend_from_slice(&prior_state);
    bt_preimage.extend_from_slice(&resulting_state);
    bt_preimage.extend_from_slice(&curr_acc);
    bt_preimage.extend_from_slice(&active_count_bytes_le4);
    bt_preimage.extend_from_slice(&capacity_bytes_le4);
    let batch_auth = b.sha256(&bt_preimage);

    // 8. Bind canonical 160-byte public inputs in order!
    b.bind_public_bytes(&chain_bytes, &pub_v1.chain_genesis_hash);
    b.bind_public_bytes(&prior_state, &pub_v1.batch_prior_state_commitment);
    b.bind_public_bytes(&resulting_state, &pub_v1.batch_resulting_state_commitment);
    b.bind_public_bytes(&curr_acc, &pub_v1.batch_transitions_commitment);
    b.bind_public_bytes(&batch_auth, &pub_v1.batch_auth_commitment);

    let (shape, witness, public) = b.finish();
    (shape, witness, public, pub_v1)
}

#[cfg(test)]
mod tests {
    use super::*;
    use spartan_whir::validate_satisfaction;

    #[test]
    fn valid_batches_k1_to_k16_and_partial_windows_satisfy_r1cs_and_negatives_fail() {
        for &k in &SUPPORTED_BATCH_CAPACITIES {
            let full = TlQproofChannelBatchWitnessV1::canonical_shape_fixture(k);
            assert_eq!(full.validate_semantics().unwrap(), k as u32);
            let (shape, wit, pub_in, pub_v1) = synthesize_tl_qproof_channel_batch_r1cs(&full);
            assert_eq!(pub_in.len(), TL_QPROOF_CHANNEL_BATCH_PUBLIC_BYTES);
            assert_eq!(pub_in, pub_v1.to_field_elements());
            assert!(validate_satisfaction(&shape, &wit, &pub_in).is_ok());
        }

        // Partial batch (bounded-window flush: m = 3 active inside capacity K = 4) must satisfy
        // the EXACT same R1csShape as a full K = 4 batch!
        let full4 = TlQproofChannelBatchWitnessV1::canonical_shape_fixture(4);
        let (shape4, _, _, _) = synthesize_tl_qproof_channel_batch_r1cs(&full4);
        let partial4 = TlQproofChannelBatchWitnessV1::from_active_steps(
            4,
            full4.chain_genesis_hash,
            full4.auth_policy_hash,
            full4.lms_pubkeys_hash,
            full4.initial_spk_hash,
            full4.initial_bal_a,
            full4.initial_bal_b,
            full4.initial_fee_sink,
            full4.initial_seq,
            full4.steps[0..3].to_vec(),
        )
        .unwrap();
        assert_eq!(partial4.validate_semantics().unwrap(), 3);
        let (pshape, pwit, ppub, ppub_v1) = synthesize_tl_qproof_channel_batch_r1cs(&partial4);
        assert_eq!(shape4.num_cons, pshape.num_cons);
        assert_eq!(shape4.num_vars, pshape.num_vars);
        assert_eq!(ppub, ppub_v1.to_field_elements());
        assert!(validate_satisfaction(&pshape, &pwit, &ppub).is_ok());

        // Negative 1: Mid-batch conservation breach (step 2) MUST fail R1CS!
        let mut bad_cons = full4.clone();
        bad_cons.steps[2].bal_a_after += 1;
        let (s, w, p, _) = synthesize_tl_qproof_channel_batch_r1cs(&bad_cons);
        assert!(validate_satisfaction(&s, &w, &p).is_err());

        // Negative 2: Mid-batch channel UTXO reuse MUST fail R1CS!
        let mut bad_reuse = full4.clone();
        bad_reuse.steps[1].next_spk_hash = bad_reuse.steps[0].next_spk_hash;
        let (s, w, p, _) = synthesize_tl_qproof_channel_batch_r1cs(&bad_reuse);
        assert!(validate_satisfaction(&s, &w, &p).is_err());

        // Negative 3: Non-monotonic active mask [true, false, true, false] MUST fail R1CS!
        let mut bad_mask = partial4.clone();
        bad_mask.steps[1].active = false;
        bad_mask.steps[2].active = true;
        let (s, w, p, _) = synthesize_tl_qproof_channel_batch_r1cs(&bad_mask);
        assert!(validate_satisfaction(&s, &w, &p).is_err());

        // Negative 4: Inactive padding slot drift MUST fail R1CS!
        let mut bad_pad = partial4.clone();
        bad_pad.steps[3].fee_atoms = 1;
        let (s, w, p, _) = synthesize_tl_qproof_channel_batch_r1cs(&bad_pad);
        assert!(validate_satisfaction(&s, &w, &p).is_err());

        // Negative 5: Out-of-bounds LMS slot (>= 32) MUST fail R1CS!
        let mut bad_slot = full4.clone();
        bad_slot.steps[3].lms_slot_b = 32;
        let (s, w, p, _) = synthesize_tl_qproof_channel_batch_r1cs(&bad_slot);
        assert!(validate_satisfaction(&s, &w, &p).is_err());
    }
}
