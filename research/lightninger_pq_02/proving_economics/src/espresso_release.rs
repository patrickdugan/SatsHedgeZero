#![allow(dead_code)]
//! Exact R1CS implementation of the `shz-espresso-01` / `ESPQGCSTMTv1` settlement
//! release statement for apples-to-apples WHIR vs. Flock benchmarking and production
//! Espresso Vault proof generation.
//!
//! Enforces bit-for-bit the exact same statement semantics as `EspressoVM`'s
//! `research/shz_espresso_01/flock_boundary.rs` + `research/pqgc05/relation.rs`:
//! - Exact 576-byte (`36 x 16B`) authoritative header bound as public inputs
//! - Fixed domain tag (`ESPQGCSTMTv1\0\0\0\0`) & role tags (`terminal`, `terminal`, `release`)
//! - 4 SHA-256 preimage-to-digest chains (30 SHA-256 compression blocks on canonical SHZ fixture)
//! - Cross-digest consistency (`words 5..7 == 14..16`, `words 7..9 == 9..11 == 12..14`)
//! - Payout consistency (`word 11 == word 16 == word 17`)
//! - 5 dual-copy outpoint relay equalities (`words 23..28 == words 28..33`)
//! - All 9 exact integer conservation, fee-cap, and CSV timelock bounds (`0x1ff`)

use p3_field::PrimeCharacteristicRing;
use sha2::{Digest, Sha256};
use spartan_whir::{R1csShape, R1csWitness, engine::F};

use shz_pq_proof_settlement::r1cs_gadgets::{Builder, Byte, bind_equal_bits, constrain_bound, le_bits};

pub const REL_ESPRESSO_RELEASE_V1_ID: &str = "shz/espresso-release-pqgc05/v1";
pub const ESP_TAG: &[u8; 16] = b"ESPQGCSTMTv1\0\0\0\0";
pub const ESP_HEADER_BYTES: usize = 36 * 16; // 576 bytes
pub const ESP_MAX_RECORD_BYTES: usize = 8192;
pub const ESP_MAX_MONEY_SATS: u64 = 2_100_000_000_000_000;
pub const ESP_MAX_DELAY_BLOCKS: u64 = 65_535;

#[derive(Clone, Debug)]
pub struct EspressoReleaseRecord {
    pub raw_bytes: Vec<u8>,
    pub header: [u8; ESP_HEADER_BYTES],
    pub messages: [Vec<u8>; 4],
    pub sha256_blocks: usize,
    pub payout_sats: u64,
    pub funded_sats: u64,
    pub recovery_sats: u64,
    pub max_fee_sats: u64,
    pub csv_delay_blocks: u64,
    pub dispute_window_blocks: u64,
}

fn sha256_block_count(len: usize) -> usize {
    (len + 9).div_ceil(64)
}

fn header_word_u64_pair(header: &[u8; ESP_HEADER_BYTES], idx: usize) -> (u64, u64) {
    let off = idx * 16;
    let lo = u64::from_le_bytes(header[off..off + 8].try_into().unwrap());
    let hi = u64::from_le_bytes(header[off + 8..off + 16].try_into().unwrap());
    (lo, hi)
}

/// Strictly parse an `ESPQGCSTMTv1` binary record matching `flock_boundary.rs::Instance::parse`.
pub fn parse_espresso_record(data: &[u8]) -> Result<EspressoReleaseRecord, String> {
    if data.len() > ESP_MAX_RECORD_BYTES {
        return Err(format!(
            "record length {} exceeds max {}",
            data.len(),
            ESP_MAX_RECORD_BYTES
        ));
    }
    if data.len() < ESP_HEADER_BYTES {
        return Err("record shorter than 576-byte ESPQGCSTMTv1 header".to_owned());
    }
    if &data[..16] != ESP_TAG {
        return Err("bad ESPQGCSTMTv1 tag".to_owned());
    }

    let mut header = [0u8; ESP_HEADER_BYTES];
    header.copy_from_slice(&data[..ESP_HEADER_BYTES]);

    for &idx in &[11usize, 16, 17, 18, 19, 20, 21, 22] {
        let (lo, hi) = header_word_u64_pair(&header, idx);
        let max = if idx >= 21 {
            ESP_MAX_DELAY_BLOCKS
        } else {
            ESP_MAX_MONEY_SATS
        };
        if hi != 0 || lo > max {
            return Err(format!(
                "header word[{idx}] out of bounds (lo={lo}, hi={hi}, max={max})"
            ));
        }
    }

    let mut rest = &data[ESP_HEADER_BYTES..];
    let mut msgs: Vec<Vec<u8>> = Vec::with_capacity(4);
    let mut sha256_blocks = 0usize;
    for msg_idx in 0..4 {
        if rest.len() < 4 {
            return Err(format!("truncated length prefix for message {msg_idx}"));
        }
        let len = u32::from_le_bytes(rest[..4].try_into().unwrap()) as usize;
        if len == 0 || len > ESP_MAX_RECORD_BYTES {
            return Err(format!("message {msg_idx} length {len} out of bounds"));
        }
        if rest.len() < 4 + len {
            return Err(format!("truncated payload for message {msg_idx}"));
        }
        let payload = rest[4..4 + len].to_vec();
        sha256_blocks += sha256_block_count(len);
        if sha256_blocks > 128 {
            return Err(format!("total SHA-256 blocks {sha256_blocks} exceeds 128"));
        }
        msgs.push(payload);
        rest = &rest[4 + len..];
    }
    if !rest.is_empty() {
        return Err(format!("{} trailing bytes after 4th message", rest.len()));
    }
    if sha256_blocks < 8 {
        return Err(format!("total SHA-256 blocks {sha256_blocks} < 8"));
    }

    let [m0, m1, m2, m3]: [Vec<u8>; 4] = msgs.try_into().unwrap();
    let (payout_sats, _) = header_word_u64_pair(&header, 16);
    let (funded_sats, _) = header_word_u64_pair(&header, 18);
    let (recovery_sats, _) = header_word_u64_pair(&header, 19);
    let (max_fee_sats, _) = header_word_u64_pair(&header, 20);
    let (csv_delay_blocks, _) = header_word_u64_pair(&header, 21);
    let (dispute_window_blocks, _) = header_word_u64_pair(&header, 22);

    Ok(EspressoReleaseRecord {
        raw_bytes: data.to_vec(),
        header,
        messages: [m0, m1, m2, m3],
        sha256_blocks,
        payout_sats,
        funded_sats,
        recovery_sats,
        max_fee_sats,
        csv_delay_blocks,
        dispute_window_blocks,
    })
}

/// Canonical public inputs derived solely from the authoritative `ESPQGCSTMTv1` binary record:
/// all `576` header bytes as KoalaBear field elements.
pub fn expected_public_inputs_from_espresso_record(data: &[u8]) -> Result<Vec<F>, String> {
    let rec = parse_espresso_record(data)?;
    Ok(rec.header.iter().map(|&b| F::from_u8(b)).collect())
}

/// Canonical SHA-256 digest of the raw `ESPQGCSTMTv1` record bytes (`verifier_input_sha256`).
pub fn espresso_record_sha256(data: &[u8]) -> [u8; 32] {
    Sha256::digest(data).into()
}

fn equal_bytes(b: &mut Builder, x: &[Byte], y: &[Byte]) {
    assert_eq!(x.len(), y.len());
    for (xb, yb) in x.iter().zip(y.iter()) {
        for bit in 0..8 {
            b.equal(xb[bit], yb[bit]);
        }
    }
}

fn constant_u64_bits(v: u64) -> Vec<shz_pq_proof_settlement::r1cs_gadgets::Bit> {
    let bytes = Builder::constant_bytes(&v.to_le_bytes());
    le_bits(&bytes)
}

/// Synthesize the full R1CS relation for an `ESPQGCSTMTv1` settlement release record.
///
/// Every semantic check (SHA-256 digests, cross-digest equalities, dual-copy outpoint
/// relay equalities, fixed domain/role tags, 51-bit `MAX_MONEY`, 16-bit CSV bounds, and
/// all 9 conservation/fee/timelock inequalities) is enforced directly in R1CS constraints.
pub fn espresso_release_r1cs(
    rec: &EspressoReleaseRecord,
) -> (R1csShape<F>, R1csWitness<F>, Vec<F>) {
    let mut b = Builder::default();

    // 1. Allocate and publicly bind the entire 576-byte (36 x 16B) authoritative header.
    let header_bytes = b.input_bytes(&rec.header);
    b.bind_public_bytes(&header_bytes, &rec.header);

    // Helper slice for word `i` (16 bytes) and two-word digest `i` (32 bytes).
    let word_bytes = |idx: usize| -> &[Byte] { &header_bytes[idx * 16..(idx + 1) * 16] };
    let digest_bytes = |idx: usize| -> &[Byte] { &header_bytes[idx * 16..(idx + 2) * 16] };

    // 2. Fixed domain tag (word 0 == "ESPQGCSTMTv1\0\0\0\0").
    b.constant_equal(word_bytes(0), ESP_TAG);

    // 3. Fixed role tags (words 33, 34, 35 == "terminal", "terminal", "release" zero-padded to 16B).
    for (i, name) in ["terminal", "terminal", "release"].iter().enumerate() {
        let mut expected = [0u8; 16];
        expected[..name.len()].copy_from_slice(name.as_bytes());
        b.constant_equal(word_bytes(33 + i), &expected);
    }

    // 4. Payout equality across words 11, 16, 17 (full 16 bytes, including hi == 0).
    equal_bytes(&mut b, word_bytes(11), word_bytes(16));
    equal_bytes(&mut b, word_bytes(16), word_bytes(17));

    // 5. Dual-copy outpoint relay equality: words 23..28 == words 28..33 (full 16 bytes each).
    for i in 0..5 {
        equal_bytes(&mut b, word_bytes(23 + i), word_bytes(28 + i));
    }

    // 6. Enforce hi == 0 (upper 8 bytes of each 16-byte word == 0) on numeric words 16, 18..=22.
    let zero8 = [0u8; 8];
    for &idx in &[16usize, 18, 19, 20, 21, 22] {
        b.constant_equal(&word_bytes(idx)[8..16], &zero8);
    }

    // 7. Extract 64-bit little-endian values and enforce exact numeric bounds & all 9 checks.
    let pay = le_bits(&word_bytes(16)[..8]);
    let funded = le_bits(&word_bytes(18)[..8]);
    let recovery = le_bits(&word_bytes(19)[..8]);
    let max_fee = le_bits(&word_bytes(20)[..8]);
    let delay = le_bits(&word_bytes(21)[..8]);
    let window = le_bits(&word_bytes(22)[..8]);

    let one_bits = constant_u64_bits(1);
    let max_money_bits = constant_u64_bits(ESP_MAX_MONEY_SATS);

    // Exact <= MAX_MONEY (51-bit bound + exact <= 2_100_000_000_000_000)
    for v in [&pay, &funded, &recovery, &max_fee] {
        constrain_bound(&mut b, v, 51);
        b.assert_ge_u64(&max_money_bits, v, 51);
    }
    // Exact 16-bit bounds for delay and dispute window
    constrain_bound(&mut b, &delay, 16);
    constrain_bound(&mut b, &window, 16);

    // Check 9: funded > 0  <=>  funded >= 1
    b.assert_ge_u64(&funded, &one_bits, 51);
    // Check 7: window > 0  <=>  window >= 1
    b.assert_ge_u64(&window, &one_bits, 16);
    // Check 8: delay >= window
    b.assert_ge_u64(&delay, &window, 16);

    // Checks 1-3 (pay) and 4-6 (recovery):
    //   value >= 1,  value + 1 <= funded (i.e. value < funded),  and funded - value <= max_fee
    for (val_bits, val_u64) in [(&pay, rec.payout_sats), (&recovery, rec.recovery_sats)] {
        // value > 0
        b.assert_ge_u64(val_bits, &one_bits, 51);

        // value < funded  <=>  funded >= value + 1
        let val_plus_1 = b.add(&[val_bits.clone(), one_bits.clone()]);
        constrain_bound(&mut b, &val_plus_1, 51);
        b.assert_ge_u64(&funded, &val_plus_1, 51);

        // fee = funded - value >= 0 and max_fee >= fee
        let fee_u64 = rec.funded_sats.wrapping_sub(val_u64);
        let fee_bytes = b.input_bytes(&fee_u64.to_le_bytes());
        let fee_bits = le_bits(&fee_bytes);
        constrain_bound(&mut b, &fee_bits, 51);
        let recomputed_funded = b.add(&[val_bits.clone(), fee_bits.clone()]);
        constrain_bound(&mut b, &recomputed_funded, 51);
        bind_equal_bits(&mut b, &recomputed_funded, &funded);
        b.assert_ge_u64(&max_fee, &fee_bits, 51);
    }

    // 8. All 4 SHA-256 preimage-to-digest checks + cross-digest wire bindings:
    let output_word_indices = [1usize, 3, 5, 7];
    for (msg_idx, &out_word) in output_word_indices.iter().enumerate() {
        let msg_bytes = b.input_bytes(&rec.messages[msg_idx]);
        let digest = b.sha256(&msg_bytes);
        equal_bytes(&mut b, &digest, digest_bytes(out_word));
        if out_word == 5 {
            equal_bytes(&mut b, &digest, digest_bytes(14));
        }
        if out_word == 7 {
            equal_bytes(&mut b, &digest, digest_bytes(9));
            equal_bytes(&mut b, &digest, digest_bytes(12));
        }
    }

    b.finish()
}


#[cfg(test)]
mod tests {
    use super::*;
    use spartan_whir::validate_satisfaction;

    fn make_valid_record(
        payout_sats: u64,
        funded_sats: u64,
        recovery_sats: u64,
        max_fee_sats: u64,
        csv_delay_blocks: u64,
        dispute_window_blocks: u64,
    ) -> Vec<u8> {
        let msgs: [Vec<u8>; 4] = [
            vec![0x11u8; 128], // 3 SHA-256 blocks
            vec![0x22u8; 128], // 3 SHA-256 blocks
            vec![0x33u8; 128], // 3 SHA-256 blocks
            vec![0x44u8; 128], // 3 SHA-256 blocks -> 12 total (>= 8)
        ];
        let d: [[u8; 32]; 4] = std::array::from_fn(|i| Sha256::digest(&msgs[i]).into());
        let mut hdr = [0u8; ESP_HEADER_BYTES];
        let set_word = |h: &mut [u8; ESP_HEADER_BYTES], idx: usize, bytes: &[u8; 16]| {
            h[idx * 16..(idx + 1) * 16].copy_from_slice(bytes);
        };
        let set_digest = |h: &mut [u8; ESP_HEADER_BYTES], idx: usize, dig: &[u8; 32]| {
            h[idx * 16..(idx + 2) * 16].copy_from_slice(dig);
        };
        let set_u64 = |h: &mut [u8; ESP_HEADER_BYTES], idx: usize, val: u64| {
            let mut w = [0u8; 16];
            w[..8].copy_from_slice(&val.to_le_bytes());
            set_word(h, idx, &w);
        };

        set_word(&mut hdr, 0, ESP_TAG);
        set_digest(&mut hdr, 1, &d[0]);
        set_digest(&mut hdr, 3, &d[1]);
        set_digest(&mut hdr, 5, &d[2]);
        set_digest(&mut hdr, 7, &d[3]);
        set_digest(&mut hdr, 9, &d[3]);
        set_u64(&mut hdr, 11, payout_sats);
        set_digest(&mut hdr, 12, &d[3]);
        set_digest(&mut hdr, 14, &d[2]);
        set_u64(&mut hdr, 16, payout_sats);
        set_u64(&mut hdr, 17, payout_sats);
        set_u64(&mut hdr, 18, funded_sats);
        set_u64(&mut hdr, 19, recovery_sats);
        set_u64(&mut hdr, 20, max_fee_sats);
        set_u64(&mut hdr, 21, csv_delay_blocks);
        set_u64(&mut hdr, 22, dispute_window_blocks);
        for i in 0..5 {
            let mut w = [0u8; 16];
            w[0] = 0xA0 + i as u8;
            w[15] = 0x50 + i as u8;
            set_word(&mut hdr, 23 + i, &w);
            set_word(&mut hdr, 28 + i, &w);
        }
        for (i, role) in ["terminal", "terminal", "release"].iter().enumerate() {
            let mut w = [0u8; 16];
            w[..role.len()].copy_from_slice(role.as_bytes());
            set_word(&mut hdr, 33 + i, &w);
        }

        let mut raw = hdr.to_vec();
        for m in &msgs {
            raw.extend_from_slice(&(m.len() as u32).to_le_bytes());
            raw.extend_from_slice(m);
        }
        raw
    }

    #[test]
    fn espresso_release_r1cs_honest_and_negative_controls() {
        // 1. Honest canonical-like release record satisfies R1CS
        let valid = make_valid_record(99_000, 100_000, 99_500, 1_000, 144, 144);
        let rec = parse_espresso_record(&valid).expect("parse valid");
        assert_eq!(rec.sha256_blocks, 12);
        let (shape, wit, pub_in) = espresso_release_r1cs(&rec);
        validate_satisfaction(&shape, &wit, &pub_in).expect("honest record must satisfy R1CS");
        assert_eq!(
            pub_in,
            expected_public_inputs_from_espresso_record(&valid).unwrap()
        );

        // 2. Boundary: payout == 1 sat and fee == max_fee satisfies R1CS
        let bnd_ok = make_valid_record(1, 1_001, 1, 1_000, 10, 10);
        let (s2, w2, p2) = espresso_release_r1cs(&parse_espresso_record(&bnd_ok).unwrap());
        validate_satisfaction(&s2, &w2, &p2).expect("1-sat payout and fee==max_fee must satisfy");

        // 3. Semantic negative: fee exceeds max_fee (funded - payout = 1001 > 1000) -> unsatisfied
        let bad_fee = make_valid_record(98_999, 100_000, 99_500, 1_000, 144, 144);
        let (s3, w3, p3) = espresso_release_r1cs(&parse_espresso_record(&bad_fee).unwrap());
        assert!(validate_satisfaction(&s3, &w3, &p3).is_err());

        // 4. Semantic negative: CSV delay < dispute_window -> unsatisfied
        let bad_csv = make_valid_record(99_000, 100_000, 99_500, 1_000, 143, 144);
        let (s4, w4, p4) = espresso_release_r1cs(&parse_espresso_record(&bad_csv).unwrap());
        assert!(validate_satisfaction(&s4, &w4, &p4).is_err());

        // 5. Semantic negative: diverted beneficiary / mismatched payout word 11 != word 16 -> unsatisfied
        let mut diverted = valid.clone();
        diverted[11 * 16] ^= 0x01;
        let (s5, w5, p5) = espresso_release_r1cs(&parse_espresso_record(&diverted).unwrap());
        assert!(validate_satisfaction(&s5, &w5, &p5).is_err());

        // 6. Semantic negative: single-copy outpoint relay mismatch (word 23 != word 28) -> unsatisfied
        let mut relay_mismatch = valid.clone();
        relay_mismatch[23 * 16] ^= 0x80;
        let (s6, w6, p6) = espresso_release_r1cs(&parse_espresso_record(&relay_mismatch).unwrap());
        assert!(validate_satisfaction(&s6, &w6, &p6).is_err());

        // 7. Dual-copy outpoint substitution (both words 23 & 28 mutated): satisfies its OWN statement
        //    but produces strictly different public inputs & statement SHA-256!
        let mut dual_copy = valid.clone();
        dual_copy[23 * 16] ^= 0x80;
        dual_copy[28 * 16] ^= 0x80;
        let (s7, w7, p7) = espresso_release_r1cs(&parse_espresso_record(&dual_copy).unwrap());
        validate_satisfaction(&s7, &w7, &p7).expect("dual-copy self-consistent");
        assert_ne!(p7, pub_in);
        assert_ne!(espresso_record_sha256(&dual_copy), espresso_record_sha256(&valid));

        // 8. Parser negative: payout > MAX_MONEY rejected by strict parser
        let over_max = make_valid_record(ESP_MAX_MONEY_SATS + 1, ESP_MAX_MONEY_SATS, 1, 100, 10, 10);
        assert!(parse_espresso_record(&over_max).is_err());

        // 9. Parser negative: bad tag rejected
        let mut bad_tag = valid.clone();
        bad_tag[0] ^= 0xFF;
        assert!(parse_espresso_record(&bad_tag).is_err());
    }
}
