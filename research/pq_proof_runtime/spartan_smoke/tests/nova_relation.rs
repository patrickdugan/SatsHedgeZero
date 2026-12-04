//! Coherent witnesses for the transcript/accounting relation alone.
//!
//! These fixtures have synthetic signatures and opaque journal roots. Their
//! native signature, contract-membership, and nullifier validity is outside
//! this suite. Every hash and expected chain is independently recomputed with
//! sha2 so an invalid amount cannot be rejected merely for retaining an old
//! digest or an inconsistent journal total.
use sha2::{Digest, Sha256};
use shz_spartan_whir_smoke::nova_initial_batch;
use spartan_whir::{R1csShape, R1csWitness, engine::F, validate_satisfaction};

const ROW_LIMIT: u64 = 1 << 51;

struct Fixture {
    journal: [u8; 276],
    rows: Vec<[u8; 600]>,
    journal_sha: [u8; 32],
    initial_chain: [u8; 32],
    final_chain: [u8; 32],
    row_shas: Vec<[u8; 32]>,
}

fn sha256(bytes: &[u8]) -> [u8; 32] {
    Sha256::digest(bytes).into()
}

fn tagged_hash(label: &str, message: &[u8]) -> [u8; 32] {
    let tag = sha256(format!("UTXORef/LNMarkets/bitcoin-regtest/lnmarkets/v1/{label}").as_bytes());
    let mut preimage = Vec::from(tag);
    preimage.extend_from_slice(&tag);
    preimage.extend_from_slice(message);
    sha256(&preimage)
}

fn row(id: u32, amounts: [u64; 4]) -> [u8; 600] {
    let mut transcript = [0u8; 600];
    transcript[..46].copy_from_slice(b"UTXORef/LNMarkets/Nova/validated-signed-row/v1");
    transcript[46..78].copy_from_slice(&sha256(format!("synthetic-summary-{id}").as_bytes()));
    transcript[78..110].copy_from_slice(&sha256(format!("synthetic-consent-{id}").as_bytes()));
    transcript[496..500].copy_from_slice(&id.to_le_bytes());
    transcript[500..532].copy_from_slice(&sha256(format!("synthetic-outcome-{id}").as_bytes()));
    for (offset, amount) in [532, 540, 548, 556].into_iter().zip(amounts) {
        transcript[offset..offset + 8].copy_from_slice(&amount.to_le_bytes());
    }
    transcript[564..596].copy_from_slice(&sha256(format!("synthetic-funding-{id}").as_bytes()));
    transcript[596..600].copy_from_slice(&id.to_le_bytes());
    transcript
}

impl Fixture {
    fn new(rows: Vec<[u8; 600]>, epoch: u64) -> Self {
        let mut journal = [0u8; 276];
        journal[..8].copy_from_slice(b"LNMJNL01");
        journal[8..40].copy_from_slice(&sha256(b"relation-only-domain"));
        journal[40..48].copy_from_slice(&epoch.to_le_bytes());
        journal[48..80].copy_from_slice(&sha256(b"relation-only-batch"));
        journal[80..84].copy_from_slice(&100u32.to_le_bytes());
        journal[84..88].copy_from_slice(&200u32.to_le_bytes());
        journal[88..92].copy_from_slice(&(rows.len() as u32).to_le_bytes());
        let mut totals = [0u64; 3];
        for transcript in &rows {
            let amounts: Vec<_> = [532, 540, 548, 556]
                .into_iter()
                .map(|offset| {
                    u64::from_le_bytes(transcript[offset..offset + 8].try_into().unwrap())
                })
                .collect();
            let payout = amounts[..3]
                .iter()
                .copied()
                .try_fold(0u64, u64::checked_add)
                .unwrap();
            let collateral = payout.checked_add(amounts[3]).unwrap();
            for (total, amount) in totals.iter_mut().zip([collateral, payout, amounts[3]]) {
                *total = total.checked_add(amount).unwrap();
            }
        }
        for (offset, total) in [252, 260, 268].into_iter().zip(totals) {
            journal[offset..offset + 8].copy_from_slice(&total.to_le_bytes());
        }
        Self::from_journal_and_rows(journal, rows)
    }

    fn from_journal_and_rows(journal: [u8; 276], rows: Vec<[u8; 600]>) -> Self {
        let journal_sha = sha256(&journal);
        let mut init_message = Vec::from(journal_sha);
        init_message.extend_from_slice(&journal[40..48]);
        let initial_chain = tagged_hash("nova-v2-transcript-chain-init", &init_message);
        let row_shas: Vec<_> = rows.iter().map(|transcript| sha256(transcript)).collect();
        let mut chain = initial_chain;
        for (transcript, transcript_sha) in rows.iter().zip(&row_shas) {
            let mut message = Vec::from(chain);
            message.extend_from_slice(transcript_sha);
            message.extend_from_slice(&transcript[564..600]);
            message.extend_from_slice(&transcript[496..500]);
            message.extend_from_slice(&transcript[532..564]);
            chain = tagged_hash("nova-v2-transcript-chain-step", &message);
        }
        Self {
            journal,
            rows,
            journal_sha,
            initial_chain,
            final_chain: chain,
            row_shas,
        }
    }

    fn synthesize(&self) -> (R1csShape<F>, R1csWitness<F>, Vec<F>) {
        let (shape, witness, public, _) = nova_initial_batch(
            &self.journal,
            &self.rows,
            &self.journal_sha,
            &self.initial_chain,
            &self.final_chain,
            &self.row_shas,
        );
        (shape, witness, public)
    }
}

fn baseline() -> Fixture {
    Fixture::new(vec![row(0, [330, 5_000, 330, 1_000])], 42)
}

#[test]
fn changed_valid_amounts_and_epoch_satisfy_the_original_matrix() {
    let accepted = baseline();
    let (shape, witness, public) = accepted.synthesize();
    validate_satisfaction(&shape, &witness, &public).unwrap();
    drop(witness);
    let changed = Fixture::new(
        vec![row(
            0,
            [(1 << 48) + 65_535, (1 << 32) + 65_535, 131_070, 1_000],
        )],
        43,
    );
    assert_ne!(changed.journal_sha, accepted.journal_sha);
    assert_ne!(changed.row_shas, accepted.row_shas);
    assert_ne!(changed.final_chain, accepted.final_chain);
    let (_, changed_witness, changed_public) = changed.synthesize();
    validate_satisfaction(&shape, &changed_witness, &changed_public).unwrap();
}

#[test]
fn rebuilt_hashes_cannot_authorize_a_51_bit_component_overflow() {
    let invalid = Fixture::new(vec![row(0, [ROW_LIMIT, 0, 0, 0])], 42);
    let (shape, witness, public) = invalid.synthesize();
    assert!(validate_satisfaction(&shape, &witness, &public).is_err());
}

#[test]
fn input_bounds_reject_a_u64_wrap_with_zero_claimed_payout() {
    let accepted = Fixture::new(vec![row(0, [0, 0, 0, 0])], 42);
    let (shape, witness, public) = accepted.synthesize();
    validate_satisfaction(&shape, &witness, &public).unwrap();
    drop(witness);
    // The adder is intentionally modulo 2^64. This malicious witness attempts
    // MAX_U64 + 1 = 0 while retaining a zero payout/collateral journal. All
    // hashes are recomputed; the input range check must reject the wrap.
    let invalid =
        Fixture::from_journal_and_rows(accepted.journal, vec![row(0, [u64::MAX, 1, 0, 0])]);
    assert_eq!(invalid.journal[252..276], [0u8; 24]);
    assert_ne!(invalid.row_shas, accepted.row_shas);
    let (_, changed_witness, changed_public) = invalid.synthesize();
    assert!(validate_satisfaction(&shape, &changed_witness, &changed_public).is_err());
}

#[test]
fn individually_bounded_components_cannot_overflow_the_payout() {
    let amounts = [ROW_LIMIT - 1, 1, 0, 0];
    assert!(amounts.iter().all(|amount| *amount < ROW_LIMIT));
    assert_eq!(amounts[..3].iter().sum::<u64>(), ROW_LIMIT);
    let invalid = Fixture::new(vec![row(0, amounts)], 42);
    let (shape, witness, public) = invalid.synthesize();
    assert!(validate_satisfaction(&shape, &witness, &public).is_err());
}

#[test]
fn bounded_payout_and_fee_cannot_overflow_collateral() {
    let amounts = [ROW_LIMIT - 1, 0, 0, 1];
    assert!(amounts.iter().all(|amount| *amount < ROW_LIMIT));
    assert!(amounts[..3].iter().sum::<u64>() < ROW_LIMIT);
    assert_eq!(amounts.iter().sum::<u64>(), ROW_LIMIT);
    let invalid = Fixture::new(vec![row(0, amounts)], 42);
    let (shape, witness, public) = invalid.synthesize();
    assert!(validate_satisfaction(&shape, &witness, &public).is_err());
}

#[test]
fn row_reordering_requires_a_changed_accepted_final_chain() {
    let accepted = Fixture::new(
        vec![
            row(0, [330, 5_000, 330, 1_000]),
            row(1, [331, 7_000, 330, 100]),
        ],
        42,
    );
    let (shape, witness, public) = accepted.synthesize();
    validate_satisfaction(&shape, &witness, &public).unwrap();
    drop(witness);
    let mut reversed_rows = accepted.rows.clone();
    reversed_rows.reverse();
    let reordered = Fixture::new(reversed_rows, 42);
    assert_eq!(reordered.journal, accepted.journal);
    assert_eq!(reordered.initial_chain, accepted.initial_chain);
    assert_ne!(reordered.final_chain, accepted.final_chain);
    assert_ne!(reordered.row_shas, accepted.row_shas);
    let (_, changed_witness, mut changed_public) = reordered.synthesize();
    // Accepting the new chain is a positive relation-only control for this
    // newly ordered statement under the exact same constraint matrix.
    validate_satisfaction(&shape, &changed_witness, &changed_public).unwrap();
    // Retain the application's accepted final-chain bytes while every row
    // digest, intermediate wire, and other public field remains coherent.
    changed_public[340..372].copy_from_slice(&public[340..372]);
    assert!(validate_satisfaction(&shape, &changed_witness, &changed_public).is_err());
}
