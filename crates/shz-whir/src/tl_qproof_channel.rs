//! `TL-QPROOF-WHIR-03` — Exact Spartan-WHIR SPARK R1CS relation for a TradeLayer
//! Qproof-authorized channel rollover transition (`tl/qproof-channel-transition-whir/v1`).
//!
//! # Exact Proof Statement & Public Inputs (`160` byte-valued KoalaBear elements = `5 x 32 B`)
//!
//! Public inputs bound in exact canonical order:
//! - `[0..32]`    `chain_genesis_hash`         — Bitcoin chain identity (regtest or Testnet4)
//! - `[32..64]`   `prior_state_commitment`     — `SHA256("TLQPW3ST" || domain_root || prev_spk_hash || bal_a_before_le || bal_b_before_le || fee_sink_before_le || seq_before_le)`
//! - `[64..96]`   `resulting_state_commitment` — `SHA256("TLQPW3ST" || domain_root || next_spk_hash || bal_a_after_le  || bal_b_after_le  || fee_sink_after_le  || seq_after_le)`
//! - `[96..128]`  `qproof_transition_digest`   — Canonical `QproofChannelTransitionStatement::transition_digest()` signed by RFC 8554 LMS and anchored on-chain in Bitcoin `OP_RETURN`
//! - `[128..160]` `auth_transition_commitment` — `SHA256("TLQPW3AT" || prior_state_commitment || resulting_state_commitment || qproof_transition_digest || lms_slot_a_le4 || lms_slot_b_le4)`
//!
//! Where `domain_root = SHA256("TLQPW3DM" || chain_genesis_hash || auth_policy_hash || lms_pubkeys_hash)`
//! is recomputed once in R1CS and shared across BOTH `prior_state_commitment` and
//! `resulting_state_commitment` (proving chain identity, withdrawal authorities, and registered
//! LMS key pair did NOT mutate across the transition).
//!
//! # Exact In-Circuit R1CS Invariants (8 SHA-256 blocks + exact 51-bit arithmetic)
//! 1. All 4 domain-separated SHA-256 preimage chains (`TLQPW3DM`, `TLQPW3ST` x2, `TLQPW3AT`).
//! 2. Exact 51-bit overflow-free range bounds on all balances, fee sinks, fee atoms, and sequences.
//! 3. Exact token conservation: `bal_a_before + bal_b_before == bal_a_after + bal_b_after + fee_atoms`.
//! 4. Exact cumulative fee-sink update: `fee_sink_after == fee_sink_before + fee_atoms`.
//! 5. Exact monotonic rollover sequence: `seq_after == seq_before + 1`.
//! 6. Single-use channel UTXO non-reuse: `prev_spk_hash != next_spk_hash`.
//! 7. RFC 8554 `H = 5` LMS OTS slot bounds: `lms_slot_a < 32` and `lms_slot_b < 32`.
//!
//! # Security Layer Separation
//! - **Proof-system soundness (`Spartan-WHIR SPARK`):** 116-bit classical `JohnsonBound` (or
//!   `UniqueDecoding`) + 116-bit Merkle security under `SoundnessReleasePolicy::production_default()`,
//!   zero elliptic curves, zero pairings.
//! - **Application authorization (`RFC 8554 LMS-SHA256-M32-H5` + `QPVM-TAP-01`):** Verified
//!   natively in pure Rust by TradeLayer's `ZkWhirChannelSubprocessAdapter` alongside this WHIR
//!   proof; the ~8,700 Winternitz SHA-256 chains are NOT inside this R1CS circuit.
//! - **Bitcoin L1 custody:** Classical BIP-340/341 Taproot key-path 2-of-2 MuSig2 spend only;
//!   Bitcoin L1 script does NOT verify WHIR proofs or LMS signatures.

use p3_field::PrimeCharacteristicRing;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use spartan_whir::{R1csShape, R1csWitness, engine::F};

use crate::r1cs::{Builder, bind_equal_bits, constrain_bound, le_bits};

pub const TL_QPROOF_CHANNEL_WHIR_RELATION_ID: &str = "tl/qproof-channel-transition-whir/v1";
pub const TL_QPROOF_CHANNEL_WHIR_VERSION: u32 = 1;
pub const TL_QPROOF_CHANNEL_PUBLIC_BYTES: usize = 5 * 32; // 160 bytes
pub const TL_MAX_ATOMS_51BIT: u64 = (1u64 << 51) - 1;
pub const TL_LMS_MAX_SLOTS: u32 = 32;

pub const DOMAIN_TAG_DM: &[u8; 8] = b"TLQPW3DM";
pub const DOMAIN_TAG_ST: &[u8; 8] = b"TLQPW3ST";
pub const DOMAIN_TAG_AT: &[u8; 8] = b"TLQPW3AT";

/// Exact private witness + statement inputs for `tl/qproof-channel-transition-whir/v1`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TlQproofChannelWitnessV1 {
    pub chain_genesis_hash: [u8; 32],
    pub auth_policy_hash: [u8; 32],
    pub lms_pubkeys_hash: [u8; 32],
    pub prev_spk_hash: [u8; 32],
    pub next_spk_hash: [u8; 32],
    pub bal_a_before: u64,
    pub bal_b_before: u64,
    pub fee_sink_before: u64,
    pub seq_before: u64,
    pub bal_a_after: u64,
    pub bal_b_after: u64,
    pub fee_sink_after: u64,
    pub seq_after: u64,
    pub fee_atoms: u64,
    pub qproof_transition_digest: [u8; 32],
    pub lms_slot_a: u32,
    pub lms_slot_b: u32,
}

/// Canonical 5 x 32-byte (`160 B`) public inputs verified by `tl-whir-channel` and TradeLayer.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TlQproofChannelPublicV1 {
    pub chain_genesis_hash: [u8; 32],
    pub prior_state_commitment: [u8; 32],
    pub resulting_state_commitment: [u8; 32],
    pub qproof_transition_digest: [u8; 32],
    pub auth_transition_commitment: [u8; 32],
}

impl TlQproofChannelPublicV1 {
    pub fn to_bytes(&self) -> [u8; TL_QPROOF_CHANNEL_PUBLIC_BYTES] {
        let mut out = [0u8; TL_QPROOF_CHANNEL_PUBLIC_BYTES];
        out[0..32].copy_from_slice(&self.chain_genesis_hash);
        out[32..64].copy_from_slice(&self.prior_state_commitment);
        out[64..96].copy_from_slice(&self.resulting_state_commitment);
        out[96..128].copy_from_slice(&self.qproof_transition_digest);
        out[128..160].copy_from_slice(&self.auth_transition_commitment);
        out
    }

    pub fn from_bytes(raw: &[u8]) -> Result<Self, String> {
        if raw.len() != TL_QPROOF_CHANNEL_PUBLIC_BYTES {
            return Err(format!(
                "expected {} public bytes, got {}",
                TL_QPROOF_CHANNEL_PUBLIC_BYTES,
                raw.len()
            ));
        }
        Ok(Self {
            chain_genesis_hash: raw[0..32].try_into().unwrap(),
            prior_state_commitment: raw[32..64].try_into().unwrap(),
            resulting_state_commitment: raw[64..96].try_into().unwrap(),
            qproof_transition_digest: raw[96..128].try_into().unwrap(),
            auth_transition_commitment: raw[128..160].try_into().unwrap(),
        })
    }

    pub fn to_field_elements(&self) -> Vec<F> {
        self.to_bytes().iter().map(|&b| F::from_u8(b)).collect()
    }

    pub fn statement_sha256(&self) -> [u8; 32] {
        let mut h = Sha256::new();
        h.update(b"TLQPW3/STATEMENT/v1|");
        h.update(self.to_bytes());
        h.finalize().into()
    }
}

pub fn compute_domain_root(
    chain_genesis_hash: &[u8; 32],
    auth_policy_hash: &[u8; 32],
    lms_pubkeys_hash: &[u8; 32],
) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(DOMAIN_TAG_DM);
    h.update(chain_genesis_hash);
    h.update(auth_policy_hash);
    h.update(lms_pubkeys_hash);
    h.finalize().into()
}

pub fn compute_state_commitment(
    domain_root: &[u8; 32],
    spk_hash: &[u8; 32],
    bal_a: u64,
    bal_b: u64,
    fee_sink: u64,
    seq: u64,
) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(DOMAIN_TAG_ST);
    h.update(domain_root);
    h.update(spk_hash);
    h.update(bal_a.to_le_bytes());
    h.update(bal_b.to_le_bytes());
    h.update(fee_sink.to_le_bytes());
    h.update(seq.to_le_bytes());
    h.finalize().into()
}

pub fn compute_auth_transition_commitment(
    prior_state_commitment: &[u8; 32],
    resulting_state_commitment: &[u8; 32],
    qproof_transition_digest: &[u8; 32],
    lms_slot_a: u32,
    lms_slot_b: u32,
) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(DOMAIN_TAG_AT);
    h.update(prior_state_commitment);
    h.update(resulting_state_commitment);
    h.update(qproof_transition_digest);
    h.update(lms_slot_a.to_le_bytes());
    h.update(lms_slot_b.to_le_bytes());
    h.finalize().into()
}

impl TlQproofChannelWitnessV1 {
    pub fn expected_public(&self) -> TlQproofChannelPublicV1 {
        let domain_root = compute_domain_root(
            &self.chain_genesis_hash,
            &self.auth_policy_hash,
            &self.lms_pubkeys_hash,
        );
        let prior_state_commitment = compute_state_commitment(
            &domain_root,
            &self.prev_spk_hash,
            self.bal_a_before,
            self.bal_b_before,
            self.fee_sink_before,
            self.seq_before,
        );
        let resulting_state_commitment = compute_state_commitment(
            &domain_root,
            &self.next_spk_hash,
            self.bal_a_after,
            self.bal_b_after,
            self.fee_sink_after,
            self.seq_after,
        );
        let auth_transition_commitment = compute_auth_transition_commitment(
            &prior_state_commitment,
            &resulting_state_commitment,
            &self.qproof_transition_digest,
            self.lms_slot_a,
            self.lms_slot_b,
        );
        TlQproofChannelPublicV1 {
            chain_genesis_hash: self.chain_genesis_hash,
            prior_state_commitment,
            resulting_state_commitment,
            qproof_transition_digest: self.qproof_transition_digest,
            auth_transition_commitment,
        }
    }

    pub fn validate_semantics(&self) -> Result<(), String> {
        for (name, v) in [
            ("bal_a_before", self.bal_a_before),
            ("bal_b_before", self.bal_b_before),
            ("fee_sink_before", self.fee_sink_before),
            ("seq_before", self.seq_before),
            ("bal_a_after", self.bal_a_after),
            ("bal_b_after", self.bal_b_after),
            ("fee_sink_after", self.fee_sink_after),
            ("seq_after", self.seq_after),
            ("fee_atoms", self.fee_atoms),
        ] {
            if v > TL_MAX_ATOMS_51BIT {
                return Err(format!("{name} ({v}) exceeds 51-bit bound"));
            }
        }
        let sum_before = u128::from(self.bal_a_before) + u128::from(self.bal_b_before);
        let sum_after = u128::from(self.bal_a_after)
            + u128::from(self.bal_b_after)
            + u128::from(self.fee_atoms);
        if sum_before != sum_after {
            return Err(format!(
                "conservation violation: before={sum_before} != after+fee={sum_after}"
            ));
        }
        if sum_before > u128::from(TL_MAX_ATOMS_51BIT) {
            return Err("channel total exceeds 51-bit bound".to_owned());
        }
        if u128::from(self.fee_sink_before) + u128::from(self.fee_atoms)
            != u128::from(self.fee_sink_after)
        {
            return Err("fee_sink monotonicity violation".to_owned());
        }
        if self.seq_before.checked_add(1) != Some(self.seq_after) {
            return Err(format!(
                "sequence monotonicity violation: {} -> {}",
                self.seq_before, self.seq_after
            ));
        }
        if self.prev_spk_hash == self.next_spk_hash {
            return Err("single-use channel violation: prev_spk_hash == next_spk_hash".to_owned());
        }
        if self.lms_slot_a >= TL_LMS_MAX_SLOTS || self.lms_slot_b >= TL_LMS_MAX_SLOTS {
            return Err(format!(
                "LMS OTS slot out of range (< {}): ({}, {})",
                TL_LMS_MAX_SLOTS, self.lms_slot_a, self.lms_slot_b
            ));
        }
        Ok(())
    }

    /// Canonical valid fixture used to derive the fixed `R1csShape` and deterministic VK.
    pub fn canonical_shape_fixture() -> Self {
        Self {
            chain_genesis_hash: [0x11; 32],
            auth_policy_hash: [0x22; 32],
            lms_pubkeys_hash: [0x33; 32],
            prev_spk_hash: [0x44; 32],
            next_spk_hash: [0x55; 32],
            bal_a_before: 100_000_000,
            bal_b_before: 100_000_000,
            fee_sink_before: 0,
            seq_before: 0,
            bal_a_after: 100_250_000,
            bal_b_after: 99_749_000,
            fee_sink_after: 1_000,
            seq_after: 1,
            fee_atoms: 1_000,
            qproof_transition_digest: [0x66; 32],
            lms_slot_a: 0,
            lms_slot_b: 0,
        }
    }
}

/// Synthesizes the complete Spartan-WHIR R1CS circuit for `tl/qproof-channel-transition-whir/v1`.
///
/// The resulting `R1csShape` depends strictly on the fixed circuit structure (8 SHA-256 blocks,
/// exact 51-bit arithmetic, and non-equality checks) and is identical across every valid or
/// invalid witness instance, enabling one-time VK setup & caching!
pub fn synthesize_tl_qproof_channel_r1cs(
    w: &TlQproofChannelWitnessV1,
) -> (
    R1csShape<F>,
    R1csWitness<F>,
    Vec<F>,
    TlQproofChannelPublicV1,
) {
    let pub_v1 = w.expected_public();
    let mut b = Builder::default();

    // 1. Allocate private & public-bound inputs.
    let chain_bytes = b.input_bytes(&w.chain_genesis_hash);
    let auth_policy_bytes = b.input_bytes(&w.auth_policy_hash);
    let lms_pubkeys_bytes = b.input_bytes(&w.lms_pubkeys_hash);
    let prev_spk_bytes = b.input_bytes(&w.prev_spk_hash);
    let next_spk_bytes = b.input_bytes(&w.next_spk_hash);

    let bal_a_before_b = b.input_bytes(&w.bal_a_before.to_le_bytes());
    let bal_b_before_b = b.input_bytes(&w.bal_b_before.to_le_bytes());
    let fee_sink_before_b = b.input_bytes(&w.fee_sink_before.to_le_bytes());
    let seq_before_b = b.input_bytes(&w.seq_before.to_le_bytes());

    let bal_a_after_b = b.input_bytes(&w.bal_a_after.to_le_bytes());
    let bal_b_after_b = b.input_bytes(&w.bal_b_after.to_le_bytes());
    let fee_sink_after_b = b.input_bytes(&w.fee_sink_after.to_le_bytes());
    let seq_after_b = b.input_bytes(&w.seq_after.to_le_bytes());
    let fee_atoms_b = b.input_bytes(&w.fee_atoms.to_le_bytes());

    let qproof_td_bytes = b.input_bytes(&w.qproof_transition_digest);
    let slot_a_b = b.input_bytes(&w.lms_slot_a.to_le_bytes());
    let slot_b_b = b.input_bytes(&w.lms_slot_b.to_le_bytes());

    // 2. Exact 51-bit overflow-free range bounds on balances, fees, and sequences.
    let bal_a_before = le_bits(&bal_a_before_b);
    let bal_b_before = le_bits(&bal_b_before_b);
    let fee_sink_before = le_bits(&fee_sink_before_b);
    let seq_before = le_bits(&seq_before_b);
    let bal_a_after = le_bits(&bal_a_after_b);
    let bal_b_after = le_bits(&bal_b_after_b);
    let fee_sink_after = le_bits(&fee_sink_after_b);
    let seq_after = le_bits(&seq_after_b);
    let fee_atoms = le_bits(&fee_atoms_b);

    for bits in [
        &bal_a_before,
        &bal_b_before,
        &fee_sink_before,
        &seq_before,
        &bal_a_after,
        &bal_b_after,
        &fee_sink_after,
        &seq_after,
        &fee_atoms,
    ] {
        constrain_bound(&mut b, bits, 51);
    }

    // 3. Exact integer balance conservation: bal_a_before + bal_b_before == bal_a_after + bal_b_after + fee_atoms.
    let total_before = b.add(&[bal_a_before, bal_b_before]);
    constrain_bound(&mut b, &total_before, 51);
    let total_after = b.add(&[bal_a_after, bal_b_after, fee_atoms.clone()]);
    constrain_bound(&mut b, &total_after, 51);
    bind_equal_bits(&mut b, &total_before, &total_after);

    // 4. Exact cumulative fee-sink update: fee_sink_before + fee_atoms == fee_sink_after.
    let fee_sink_next = b.add(&[fee_sink_before, fee_atoms]);
    constrain_bound(&mut b, &fee_sink_next, 51);
    bind_equal_bits(&mut b, &fee_sink_next, &fee_sink_after);

    // 5. Exact monotonic rollover sequence: seq_before + 1 == seq_after.
    let one_bytes = Builder::constant_bytes(&1u64.to_le_bytes());
    let one_bits = le_bits(&one_bytes);
    let seq_next = b.add(&[seq_before, one_bits]);
    constrain_bound(&mut b, &seq_next, 51);
    bind_equal_bits(&mut b, &seq_next, &seq_after);

    // 6. Single-use channel UTXO non-reuse: prev_spk_hash != next_spk_hash.
    b.assert_bytes_neq(&prev_spk_bytes, &next_spk_bytes);

    // 7. RFC 8554 H=5 LMS OTS slot bounds: slot_a < 32, slot_b < 32 (5-bit bounds).
    let slot_a_bits = le_bits(&slot_a_b);
    let slot_b_bits = le_bits(&slot_b_b);
    constrain_bound(&mut b, &slot_a_bits, 5);
    constrain_bound(&mut b, &slot_b_bits, 5);

    // 8. SHA-256 #1 (2 blocks, 104 B): domain_root = SHA256("TLQPW3DM" || chain || auth_policy || lms_pubkeys).
    let mut dm_preimage = Builder::constant_bytes(DOMAIN_TAG_DM);
    dm_preimage.extend_from_slice(&chain_bytes);
    dm_preimage.extend_from_slice(&auth_policy_bytes);
    dm_preimage.extend_from_slice(&lms_pubkeys_bytes);
    let domain_root = b.sha256(&dm_preimage);

    // 9. SHA-256 #2 (2 blocks, 104 B): prior_state_commitment.
    let mut st_prev_preimage = Builder::constant_bytes(DOMAIN_TAG_ST);
    st_prev_preimage.extend_from_slice(&domain_root);
    st_prev_preimage.extend_from_slice(&prev_spk_bytes);
    st_prev_preimage.extend_from_slice(&bal_a_before_b);
    st_prev_preimage.extend_from_slice(&bal_b_before_b);
    st_prev_preimage.extend_from_slice(&fee_sink_before_b);
    st_prev_preimage.extend_from_slice(&seq_before_b);
    let prior_state = b.sha256(&st_prev_preimage);

    // 10. SHA-256 #3 (2 blocks, 104 B): resulting_state_commitment (reuses exact same domain_root!).
    let mut st_next_preimage = Builder::constant_bytes(DOMAIN_TAG_ST);
    st_next_preimage.extend_from_slice(&domain_root);
    st_next_preimage.extend_from_slice(&next_spk_bytes);
    st_next_preimage.extend_from_slice(&bal_a_after_b);
    st_next_preimage.extend_from_slice(&bal_b_after_b);
    st_next_preimage.extend_from_slice(&fee_sink_after_b);
    st_next_preimage.extend_from_slice(&seq_after_b);
    let resulting_state = b.sha256(&st_next_preimage);

    // 11. SHA-256 #4 (2 blocks, 112 B): auth_transition_commitment.
    let mut at_preimage = Builder::constant_bytes(DOMAIN_TAG_AT);
    at_preimage.extend_from_slice(&prior_state);
    at_preimage.extend_from_slice(&resulting_state);
    at_preimage.extend_from_slice(&qproof_td_bytes);
    at_preimage.extend_from_slice(&slot_a_b);
    at_preimage.extend_from_slice(&slot_b_b);
    let auth_transition = b.sha256(&at_preimage);

    // 12. Bind exact canonical 160-byte public inputs in order!
    b.bind_public_bytes(&chain_bytes, &pub_v1.chain_genesis_hash);
    b.bind_public_bytes(&prior_state, &pub_v1.prior_state_commitment);
    b.bind_public_bytes(&resulting_state, &pub_v1.resulting_state_commitment);
    b.bind_public_bytes(&qproof_td_bytes, &pub_v1.qproof_transition_digest);
    b.bind_public_bytes(&auth_transition, &pub_v1.auth_transition_commitment);

    let (shape, witness, public) = b.finish();
    (shape, witness, public, pub_v1)
}

#[cfg(test)]
mod tests {
    use super::*;
    use spartan_whir::validate_satisfaction;

    #[test]
    fn valid_channel_transition_satisfies_r1cs_and_negatives_fail() {
        let base = TlQproofChannelWitnessV1::canonical_shape_fixture();
        assert!(base.validate_semantics().is_ok());
        let (shape, wit, pub_in, pub_v1) = synthesize_tl_qproof_channel_r1cs(&base);
        assert_eq!(pub_in.len(), TL_QPROOF_CHANNEL_PUBLIC_BYTES);
        assert_eq!(pub_in, pub_v1.to_field_elements());
        assert!(validate_satisfaction(&shape, &wit, &pub_in).is_ok());

        // Conservation violation MUST fail R1CS!
        let mut bad_cons = base.clone();
        bad_cons.bal_a_after += 1;
        let (s, w, p, _) = synthesize_tl_qproof_channel_r1cs(&bad_cons);
        assert!(validate_satisfaction(&s, &w, &p).is_err());

        // Fee sink violation MUST fail R1CS!
        let mut bad_fee = base.clone();
        bad_fee.fee_sink_after += 1;
        let (s, w, p, _) = synthesize_tl_qproof_channel_r1cs(&bad_fee);
        assert!(validate_satisfaction(&s, &w, &p).is_err());

        // Sequence monotonicity violation MUST fail R1CS!
        let mut bad_seq = base.clone();
        bad_seq.seq_after = 2;
        let (s, w, p, _) = synthesize_tl_qproof_channel_r1cs(&bad_seq);
        assert!(validate_satisfaction(&s, &w, &p).is_err());

        // Single-use channel reuse (prev_spk == next_spk) MUST fail R1CS!
        let mut bad_reuse = base.clone();
        bad_reuse.next_spk_hash = bad_reuse.prev_spk_hash;
        let (s, w, p, _) = synthesize_tl_qproof_channel_r1cs(&bad_reuse);
        assert!(validate_satisfaction(&s, &w, &p).is_err());

        // Out-of-bounds LMS slot (>= 32) MUST fail R1CS!
        let mut bad_slot = base.clone();
        bad_slot.lms_slot_a = 32;
        let (s, w, p, _) = synthesize_tl_qproof_channel_r1cs(&bad_slot);
        assert!(validate_satisfaction(&s, &w, &p).is_err());
    }
}
