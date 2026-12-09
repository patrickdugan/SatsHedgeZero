//! Deterministic fresh synthetic SatsHedgeZero settlement batch generator (`WHIR-GPU-ZOO-01`).
//!
//! Generates genuinely independent, valid synthetic `BatchWitness` instances across eight
//! distinct semantic families (five calibration, three held-out) with independently varied
//! epochs, block heights, refund CSVs, party/oracle keys, funding outpoints, outcome tree
//! depths, collateral/payout/fee regimes, and anchor outputs.
//!
//! Every generated batch exercises ALL native `shz-nova-bitvm` application accounting checks
//! (`encode_batch` -> `decode_batch` -> `verify_batch` -> `verify_expected_journal` ->
//! `NovaExpectedStatement::from_verified_batch` -> `prepare_batch_file`) BEFORE proving.
//! Uses only deterministic synthetic test key scalars (`fixture_pubkey`/`fixture_sign`);
//! contains no real private keys, credentials, or financial records.

use serde::{Deserialize, Serialize};
use serde_json::json;
use sha2::{Digest, Sha256};
use shz_nova_bitvm::{
    BatchContext, BatchWitness, DlcSummary, Hash, MAX_ROW_FEE_SATS, MAX_ROWS, MIN_OUTPUT_SATS,
    NovaExpectedStatement, OracleAttestation, Outcome, Row, SparseNullifierTree,
    accepted_contracts_root, batch_consent_message, decode_batch, derive_funding_script,
    encode_batch, encode_journal,
    fixture::{fixture_p2tr_script, fixture_pubkey, fixture_sign, journal_pins},
    oracle_message, outcome_root_and_path, outpoint_nullifier, sha256, summary_digest,
    unsigned_batch_transaction, verify_batch, verify_expected_journal,
};

use crate::{
    BatchProofInputs,
    shard::{PreparedBatchFile, prepare_batch_file},
};

/// Eight distinct semantic families spanning calibration (`F01..F05`) and held-out (`F06..F08`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum SyntheticFamily {
    F01BalancedPar,
    F02AsymmetricSkew,
    F03DustBoundaryMinFee,
    F04HighValueMultiBtc,
    F05DeepOutcomeTree,
    F06HeldoutStressFees,
    F07HeldoutMultiOutcomeSkew,
    F08HeldoutMixedBatch,
}

impl SyntheticFamily {
    pub const ALL: [Self; 8] = [
        Self::F01BalancedPar,
        Self::F02AsymmetricSkew,
        Self::F03DustBoundaryMinFee,
        Self::F04HighValueMultiBtc,
        Self::F05DeepOutcomeTree,
        Self::F06HeldoutStressFees,
        Self::F07HeldoutMultiOutcomeSkew,
        Self::F08HeldoutMixedBatch,
    ];

    pub fn parse(s: &str) -> Result<Self, String> {
        match s {
            "F01_balanced_par" => Ok(Self::F01BalancedPar),
            "F02_asymmetric_skew" => Ok(Self::F02AsymmetricSkew),
            "F03_dust_boundary_min_fee" => Ok(Self::F03DustBoundaryMinFee),
            "F04_high_value_multi_btc" => Ok(Self::F04HighValueMultiBtc),
            "F05_deep_outcome_tree" => Ok(Self::F05DeepOutcomeTree),
            "F06_heldout_stress_fees" => Ok(Self::F06HeldoutStressFees),
            "F07_heldout_multi_outcome_skew" => Ok(Self::F07HeldoutMultiOutcomeSkew),
            "F08_heldout_mixed_batch" => Ok(Self::F08HeldoutMixedBatch),
            other => Err(format!("unknown synthetic family '{other}'")),
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::F01BalancedPar => "F01_balanced_par",
            Self::F02AsymmetricSkew => "F02_asymmetric_skew",
            Self::F03DustBoundaryMinFee => "F03_dust_boundary_min_fee",
            Self::F04HighValueMultiBtc => "F04_high_value_multi_btc",
            Self::F05DeepOutcomeTree => "F05_deep_outcome_tree",
            Self::F06HeldoutStressFees => "F06_heldout_stress_fees",
            Self::F07HeldoutMultiOutcomeSkew => "F07_heldout_multi_outcome_skew",
            Self::F08HeldoutMixedBatch => "F08_heldout_mixed_batch",
        }
    }

    pub fn default_split(self) -> &'static str {
        match self {
            Self::F01BalancedPar
            | Self::F02AsymmetricSkew
            | Self::F03DustBoundaryMinFee
            | Self::F04HighValueMultiBtc
            | Self::F05DeepOutcomeTree => "calibration",
            Self::F06HeldoutStressFees
            | Self::F07HeldoutMultiOutcomeSkew
            | Self::F08HeldoutMixedBatch => "held_out",
        }
    }
}

/// Deterministic SHA-256 stream PRNG for reproducible synthetic public fixtures.
struct DetRng {
    state: [u8; 32],
    counter: u64,
}

impl DetRng {
    fn new(fixture_id: &str, family: SyntheticFamily, seed: u64) -> Self {
        let mut h = Sha256::new();
        h.update(b"WHIR-GPU-ZOO-01/synthetic-settlement-rng/v1\0");
        h.update(fixture_id.as_bytes());
        h.update(b"\0");
        h.update(family.as_str().as_bytes());
        h.update(b"\0");
        h.update(seed.to_le_bytes());
        Self {
            state: h.finalize().into(),
            counter: 0,
        }
    }

    fn next_hash(&mut self, domain: &str) -> Hash {
        let mut h = Sha256::new();
        h.update(self.state);
        h.update(self.counter.to_le_bytes());
        h.update(domain.as_bytes());
        self.counter += 1;
        let out: Hash = h.finalize().into();
        if out == [0u8; 32] {
            let mut nonzero = out;
            nonzero[0] = 1;
            nonzero
        } else {
            out
        }
    }

    fn next_u64(&mut self, domain: &str) -> u64 {
        let h = self.next_hash(domain);
        u64::from_le_bytes(h[0..8].try_into().unwrap())
    }

    fn range_u64(&mut self, domain: &str, lo: u64, hi_inclusive: u64) -> u64 {
        assert!(lo <= hi_inclusive);
        let span = hi_inclusive - lo;
        if span == 0 {
            lo
        } else {
            lo + (self.next_u64(domain) % (span + 1))
        }
    }
}

#[derive(Clone, Debug)]
pub struct SyntheticBatchSpec {
    pub fixture_id: String,
    pub family: SyntheticFamily,
    pub split: String,
    pub seed: u64,
    pub rows: usize,
}

struct RowRegime {
    collateral_sats: u64,
    fee_sats: u64,
    anchor_sats: u64,
    outcome_count: u32,
    selected_outcome: usize,
    skew_bps: u64, // trader share of (collateral - fee - anchor) in basis points (0..=10000)
    refund_csv: u16,
    funding_vout: u32,
    oracle_pair: (u8, u8),
}

fn sample_row_regime(rng: &mut DetRng, family: SyntheticFamily, row_idx: usize) -> RowRegime {
    let effective = match family {
        SyntheticFamily::F08HeldoutMixedBatch => match row_idx % 4 {
            0 => SyntheticFamily::F01BalancedPar,
            1 => SyntheticFamily::F02AsymmetricSkew,
            2 => SyntheticFamily::F03DustBoundaryMinFee,
            _ => SyntheticFamily::F04HighValueMultiBtc,
        },
        other => other,
    };

    let oracle_pairs = [(0u8, 1u8), (0u8, 2u8), (1u8, 2u8)];
    let oracle_pair = oracle_pairs[(rng.next_u64("oracle_pair") as usize) % oracle_pairs.len()];

    match effective {
        SyntheticFamily::F01BalancedPar => {
            let collateral_sats = rng.range_u64("coll", 350_000, 1_500_000);
            let fee_sats = rng.range_u64("fee", 800, 3_000);
            let anchor_sats = 330;
            let outcome_count = 3;
            let selected_outcome = (rng.next_u64("sel") as usize) % (outcome_count as usize);
            let skew_bps = rng.range_u64("skew", 3_000, 7_000);
            let refund_csv = 144;
            let funding_vout = (rng.next_u64("vout") % 4) as u32;
            RowRegime {
                collateral_sats,
                fee_sats,
                anchor_sats,
                outcome_count,
                selected_outcome,
                skew_bps,
                refund_csv,
                funding_vout,
                oracle_pair,
            }
        }
        SyntheticFamily::F02AsymmetricSkew => {
            let collateral_sats = rng.range_u64("coll", 2_000_000, 25_000_000);
            let fee_sats = rng.range_u64("fee", 1_200, 15_000);
            let anchor_sats = rng.range_u64("anchor", 330, 1_000);
            let outcome_count = 5;
            let selected_outcome = (rng.next_u64("sel") as usize) % (outcome_count as usize);
            let skew_bps = if rng.next_u64("side") % 2 == 0 {
                rng.range_u64("skew_hi", 9_400, 9_950)
            } else {
                rng.range_u64("skew_lo", 50, 600)
            };
            let refund_csv = rng.range_u64("csv", 72, 288) as u16;
            let funding_vout = (rng.next_u64("vout") % 8) as u32;
            RowRegime {
                collateral_sats,
                fee_sats,
                anchor_sats,
                outcome_count,
                selected_outcome,
                skew_bps,
                refund_csv,
                funding_vout,
                oracle_pair,
            }
        }
        SyntheticFamily::F03DustBoundaryMinFee => {
            // Near MIN_OUTPUT_SATS (330) per output + tiny fee (1..500 sats)
            let collateral_sats = rng.range_u64("coll", 3 * MIN_OUTPUT_SATS + 10, 40_000);
            let max_fee = (collateral_sats - 3 * MIN_OUTPUT_SATS).min(500);
            let fee_sats = rng.range_u64("fee", 1, max_fee.max(1));
            let anchor_sats = MIN_OUTPUT_SATS;
            let outcome_count = 2;
            let selected_outcome = (rng.next_u64("sel") as usize) % (outcome_count as usize);
            let skew_bps = rng.range_u64("skew", 100, 9_900);
            let refund_csv = rng.range_u64("csv", 6, 144) as u16;
            let funding_vout = rng.range_u64("vout", 1, 31) as u32;
            RowRegime {
                collateral_sats,
                fee_sats,
                anchor_sats,
                outcome_count,
                selected_outcome,
                skew_bps,
                refund_csv,
                funding_vout,
                oracle_pair,
            }
        }
        SyntheticFamily::F04HighValueMultiBtc => {
            // 1 BTC .. 15 BTC per row -> exercises high 32..51-bit columns and 56-bit sums!
            let collateral_sats = rng.range_u64("coll", 100_000_000, 1_500_000_000);
            let fee_sats = rng.range_u64("fee", 5_000, 250_000);
            let anchor_sats = rng.range_u64("anchor", 330, 5_000);
            let outcome_count = 4;
            let selected_outcome = (rng.next_u64("sel") as usize) % (outcome_count as usize);
            let skew_bps = rng.range_u64("skew", 1_500, 8_500);
            let refund_csv = rng.range_u64("csv", 144, 1_008) as u16;
            let funding_vout = (rng.next_u64("vout") % 16) as u32;
            RowRegime {
                collateral_sats,
                fee_sats,
                anchor_sats,
                outcome_count,
                selected_outcome,
                skew_bps,
                refund_csv,
                funding_vout,
                oracle_pair,
            }
        }
        SyntheticFamily::F05DeepOutcomeTree => {
            let collateral_sats = rng.range_u64("coll", 500_000, 10_000_000);
            let fee_sats = rng.range_u64("fee", 1_000, 20_000);
            let anchor_sats = rng.range_u64("anchor", 330, 2_000);
            let outcome_count = rng.range_u64("ocnt", 8, 64) as u32;
            let selected_outcome = (rng.next_u64("sel") as usize) % (outcome_count as usize);
            let skew_bps = rng.range_u64("skew", 500, 9_500);
            let refund_csv = rng.range_u64("csv", 72, 4_032) as u16;
            let funding_vout = (rng.next_u64("vout") % 12) as u32;
            RowRegime {
                collateral_sats,
                fee_sats,
                anchor_sats,
                outcome_count,
                selected_outcome,
                skew_bps,
                refund_csv,
                funding_vout,
                oracle_pair,
            }
        }
        SyntheticFamily::F06HeldoutStressFees => {
            let collateral_sats = rng.range_u64("coll", 5_000_000, 80_000_000);
            let fee_sats = rng.range_u64("fee", 50_000, MAX_ROW_FEE_SATS);
            let anchor_sats = rng.range_u64("anchor", 330, 4_000);
            let outcome_count = rng.range_u64("ocnt", 3, 12) as u32;
            let selected_outcome = (rng.next_u64("sel") as usize) % (outcome_count as usize);
            let skew_bps = rng.range_u64("skew", 2_000, 8_000);
            let refund_csv = rng.range_u64("csv", 100, 2_016) as u16;
            let funding_vout = rng.range_u64("vout", 0, 15) as u32;
            RowRegime {
                collateral_sats,
                fee_sats,
                anchor_sats,
                outcome_count,
                selected_outcome,
                skew_bps,
                refund_csv,
                funding_vout,
                oracle_pair,
            }
        }
        SyntheticFamily::F07HeldoutMultiOutcomeSkew => {
            let collateral_sats = rng.range_u64("coll", 50_000_000, 900_000_000);
            let fee_sats = rng.range_u64("fee", 2_500, 100_000);
            let anchor_sats = rng.range_u64("anchor", 330, 3_300);
            let outcome_count = rng.range_u64("ocnt", 16, 128) as u32;
            let selected_outcome = (rng.next_u64("sel") as usize) % (outcome_count as usize);
            let skew_bps = if rng.next_u64("side") % 2 == 0 {
                rng.range_u64("skew_hi", 9_200, 9_900)
            } else {
                rng.range_u64("skew_lo", 100, 800)
            };
            let refund_csv = rng.range_u64("csv", 288, 4_032) as u16;
            let funding_vout = rng.range_u64("vout", 0, 63) as u32;
            RowRegime {
                collateral_sats,
                fee_sats,
                anchor_sats,
                outcome_count,
                selected_outcome,
                skew_bps,
                refund_csv,
                funding_vout,
                oracle_pair,
            }
        }
        SyntheticFamily::F08HeldoutMixedBatch => unreachable!(),
    }
}

/// Build, sign, natively verify (via `shz-nova-bitvm`), and prepare a fresh synthetic batch.
pub fn prepare_synthetic_batch_file(spec: &SyntheticBatchSpec) -> Result<PreparedBatchFile, String> {
    if spec.rows == 0 || spec.rows > MAX_ROWS {
        return Err(format!(
            "synthetic batch rows {} out of native shz-nova-bitvm range 1..={MAX_ROWS}",
            spec.rows
        ));
    }
    if spec.split != "calibration" && spec.split != "held_out" {
        return Err(format!(
            "invalid split '{}', expected 'calibration' or 'held_out'",
            spec.split
        ));
    }

    let mut rng = DetRng::new(&spec.fixture_id, spec.family, spec.seed);
    let epoch = rng.range_u64("epoch", 2, 100_000);
    let base_maturity = rng.range_u64("maturity", 1_000, 900_000) as u32;
    let eval_height = base_maturity + rng.range_u64("eval_delta", 1, 50) as u32;
    let valid_until_height = eval_height + rng.range_u64("valid_span", 20, 500) as u32;

    // Pick 3 distinct deterministic synthetic oracle key IDs and sort by x-only pubkey!
    let oracle_base = rng.range_u64("oracle_base", 100, 50_000) as u32;
    let mut oracle_pairs_sorted: Vec<(Hash, u32)> = (0..3u32)
        .map(|off| {
            let kid = oracle_base + off;
            (fixture_pubkey(kid), kid)
        })
        .collect();
    oracle_pairs_sorted.sort_by_key(|(pk, _)| *pk);
    let oracle_keys: [Hash; 3] = [
        oracle_pairs_sorted[0].0,
        oracle_pairs_sorted[1].0,
        oracle_pairs_sorted[2].0,
    ];
    let oracle_key_ids: [u32; 3] = [
        oracle_pairs_sorted[0].1,
        oracle_pairs_sorted[1].1,
        oracle_pairs_sorted[2].1,
    ];

    struct PendingRow {
        row: Row,
        trader_key_id: u32,
        maker_key_id: u32,
    }

    let mut pending = Vec::with_capacity(spec.rows);
    let mut row_outcome_counts = Vec::with_capacity(spec.rows);
    let mut row_oracle_quorums = Vec::with_capacity(spec.rows);

    for row_idx in 0..spec.rows {
        let regime = sample_row_regime(&mut rng, spec.family, row_idx);
        let party_base = rng.range_u64("party_base", 100_000, 900_000) as u32;
        let trader_key_id = party_base;
        let maker_key_id = party_base + 1;
        let trader_script_id = party_base + 2;
        let maker_script_id = party_base + 3;
        let anchor_script_id = party_base + 4;

        let trader_key = fixture_pubkey(trader_key_id);
        let maker_key = fixture_pubkey(maker_key_id);
        let funding_script = derive_funding_script(&trader_key, &maker_key, regime.refund_csv)
            .map_err(|e| format!("derive_funding_script: {e}"))?;

        let maturity_height = base_maturity.saturating_sub((row_idx as u32) % 10).max(1);
        let refund_height = valid_until_height + rng.range_u64("refund_delta", 20, 400) as u32;

        let mut summary = DlcSummary {
            salt: rng.next_hash("salt"),
            contract_id: rng.next_hash("contract"),
            plan_digest: rng.next_hash("plan"),
            recovery_digest: rng.next_hash("recovery"),
            funding_txid: rng.next_hash("funding_txid"),
            funding_vout: regime.funding_vout,
            collateral_sats: regime.collateral_sats,
            funding_script,
            trader_key,
            maker_key,
            trader_script: fixture_p2tr_script(trader_script_id),
            maker_script: fixture_p2tr_script(maker_script_id),
            anchor_script: fixture_p2tr_script(anchor_script_id),
            oracle_keys,
            oracle_event_id: rng.next_hash("oracle_event"),
            outcome_root: [0u8; 32],
            outcome_count: regime.outcome_count,
            maturity_height,
            refund_height,
            refund_csv: regime.refund_csv,
        };

        let distributable = regime
            .collateral_sats
            .checked_sub(regime.fee_sats + regime.anchor_sats)
            .ok_or("underflow computing distributable payout")?;
        if distributable < 2 * MIN_OUTPUT_SATS {
            return Err("distributable payout below 2*MIN_OUTPUT_SATS".to_owned());
        }
        let flex = distributable - 2 * MIN_OUTPUT_SATS;

        let mut outcomes = Vec::with_capacity(regime.outcome_count as usize);
        for oi in 0..regime.outcome_count {
            let bps = if oi as usize == regime.selected_outcome {
                regime.skew_bps
            } else {
                ((oi as u64 + 1) * 9_700 / (regime.outcome_count as u64 + 1)).clamp(50, 9_950)
            };
            let trader_sats = MIN_OUTPUT_SATS + (flex * bps) / 10_000;
            let maker_sats = distributable - trader_sats;
            debug_assert!(trader_sats >= MIN_OUTPUT_SATS && maker_sats >= MIN_OUTPUT_SATS);
            debug_assert_eq!(
                trader_sats + maker_sats + regime.anchor_sats + regime.fee_sats,
                regime.collateral_sats
            );
            outcomes.push(Outcome {
                index: oi,
                message: rng.next_hash("outcome_msg"),
                trader_sats,
                maker_sats,
                anchor_sats: regime.anchor_sats,
                fee_sats: regime.fee_sats,
            });
        }

        let (root, path) = outcome_root_and_path(&summary, &outcomes, regime.selected_outcome)
            .map_err(|e| format!("outcome_root_and_path: {e}"))?;
        summary.outcome_root = root;

        let selected = outcomes[regime.selected_outcome].clone();
        row_outcome_counts.push(regime.outcome_count);
        row_oracle_quorums.push([regime.oracle_pair.0, regime.oracle_pair.1]);

        pending.push(PendingRow {
            row: Row {
                summary,
                summary_signatures: [[0u8; 64]; 2],
                outcome: selected,
                outcome_siblings: path,
                oracle_attestations: [
                    OracleAttestation {
                        oracle_index: regime.oracle_pair.0,
                        signature: [0u8; 64],
                    },
                    OracleAttestation {
                        oracle_index: regime.oracle_pair.1,
                        signature: [0u8; 64],
                    },
                ],
                batch_signatures: [[0u8; 64]; 2],
                nullifier_siblings: Vec::new(),
            },
            trader_key_id,
            maker_key_id,
        });
    }

    // Sort canonically by (funding_txid, funding_vout)
    pending.sort_by_key(|p| (p.row.summary.funding_txid, p.row.summary.funding_vout));

    let mut rows: Vec<Row> = pending.iter().map(|p| p.row.clone()).collect();
    let accepted_root =
        accepted_contracts_root(&rows).map_err(|e| format!("accepted_contracts_root: {e}"))?;
    let mut tree = SparseNullifierTree::new();
    let old_root = tree.root();
    for row in &mut rows {
        let nullifier = outpoint_nullifier(&row.summary);
        row.nullifier_siblings = tree.proof(&nullifier);
        tree.insert(&nullifier)
            .map_err(|e| format!("nullifier insert: {e}"))?;
    }
    let transaction =
        unsigned_batch_transaction(&rows).map_err(|e| format!("unsigned_batch_transaction: {e}"))?;
    let context = BatchContext {
        epoch,
        batch_id: rng.next_hash("batch_id"),
        evaluation_height: eval_height,
        valid_until_height,
        accepted_contracts_root: accepted_root,
        old_nullifier_root: old_root,
        new_nullifier_root: tree.root(),
        batch_tx_digest: sha256(&transaction),
        row_count: rows.len() as u32,
    };

    // Sign every BIP-340 summary, batch consent, and 2-of-3 oracle attestation
    for (row, meta) in rows.iter_mut().zip(pending.iter()) {
        let s = &row.summary;
        let s_dig = summary_digest(s);
        row.summary_signatures = [
            fixture_sign(meta.trader_key_id, &s_dig),
            fixture_sign(meta.maker_key_id, &s_dig),
        ];
        let consent = batch_consent_message(&context, s);
        row.batch_signatures = [
            fixture_sign(meta.trader_key_id, &consent),
            fixture_sign(meta.maker_key_id, &consent),
        ];
        let o_msg = oracle_message(s, &row.outcome);
        for att in &mut row.oracle_attestations {
            let oid = oracle_key_ids[att.oracle_index as usize];
            att.signature = fixture_sign(oid, &o_msg);
        }
    }

    let witness = BatchWitness { context, rows };

    // Full native application accounting verification BEFORE proving!
    let encoded = encode_batch(&witness).map_err(|e| format!("encode_batch: {e}"))?;
    let decoded = decode_batch(&encoded).map_err(|e| format!("decode_batch: {e}"))?;
    let verified_journal = verify_batch(&decoded).map_err(|e| format!("verify_batch: {e}"))?;
    let journal_bytes_vec = encode_journal(&verified_journal);
    let pins = journal_pins(&decoded.context);
    verify_expected_journal(&journal_bytes_vec, &pins)
        .map_err(|e| format!("verify_expected_journal: {e}"))?;

    let (journal_struct, transcripts, expected) =
        NovaExpectedStatement::from_verified_batch(&decoded)
            .map_err(|e| format!("NovaExpectedStatement::from_verified_batch: {e}"))?;
    let journal: [u8; 276] = encode_journal(&journal_struct)
        .try_into()
        .map_err(|v: Vec<u8>| format!("expected 276B journal, got {}", v.len()))?;

    let clearing_summary = json!({
        "scenario": "whir-gpu-zoo-01-synthetic-settlement",
        "fixture_id": spec.fixture_id,
        "semantic_family": spec.family.as_str(),
        "split": spec.split,
        "seed": spec.seed,
        "row_count": journal_struct.row_count,
        "epoch": journal_struct.epoch,
        "evaluation_height": journal_struct.evaluation_height,
        "valid_until_height": journal_struct.valid_until_height,
        "batch_id_hex": hex::encode(journal_struct.batch_id),
        "batch_txid_hex": hex::encode(journal_struct.batch_txid),
        "total_collateral_sats": journal_struct.total_collateral_sats,
        "total_payout_sats": journal_struct.total_payout_sats,
        "total_fee_sats": journal_struct.total_fee_sats,
        "outcome_counts": row_outcome_counts,
        "oracle_quorum_pairs": row_oracle_quorums,
        "native_accounting_checks_passed": true,
        "synthetic_public_fixture_only": true,
    });

    let inputs = BatchProofInputs {
        label: spec.fixture_id.clone(),
        journal,
        transcripts,
        expected,
        clearing_summary,
    };
    prepare_batch_file(&inputs)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::r1cs;
    use spartan_whir::validate_satisfaction;

    #[test]
    fn all_eight_synthetic_families_pass_native_accounting_and_r1cs_with_distinct_statements() {
        let mut seen_journals = std::collections::BTreeSet::new();
        let mut seen_chains = std::collections::BTreeSet::new();
        for (idx, fam) in SyntheticFamily::ALL.iter().enumerate() {
            let spec = SyntheticBatchSpec {
                fixture_id: format!("test_{}_{idx}", fam.as_str()),
                family: *fam,
                split: fam.default_split().to_owned(),
                seed: 1000 + idx as u64,
                rows: if *fam == SyntheticFamily::F08HeldoutMixedBatch { 4 } else { 1 },
            };
            let prep = prepare_synthetic_batch_file(&spec).expect("synthetic batch must pass native accounting");
            assert!(seen_journals.insert(prep.journal_sha256_hex.clone()), "distinct journal");
            assert!(seen_chains.insert(prep.final_chain_hex.clone()), "distinct final chain");
            assert_eq!(prep.final_totals[0], prep.final_totals[1] + prep.final_totals[2]);

            // Check journal anchor and k=1 shard R1CS satisfaction!
            let j: [u8; 276] = hex::decode(&prep.journal_276b_hex).unwrap().try_into().unwrap();
            let j_sha: [u8; 32] = hex::decode(&prep.journal_sha256_hex).unwrap().try_into().unwrap();
            let init_c: [u8; 32] = hex::decode(&prep.initial_chain_hex).unwrap().try_into().unwrap();
            let (ash, aw, apub) = r1cs::nova_journal_anchor(&j, &j_sha, &init_c, prep.rows as u32, prep.final_totals);
            validate_satisfaction(&ash, &aw, &apub).expect("anchor R1CS must satisfy");

            let b0 = &prep.row_boundaries[0];
            let ts: [u8; 600] = hex::decode(&b0.transcript_hex).unwrap().try_into().unwrap();
            let sha: [u8; 32] = hex::decode(&b0.transcript_sha256_hex).unwrap().try_into().unwrap();
            let sc: [u8; 32] = hex::decode(&b0.chain_before_hex).unwrap().try_into().unwrap();
            let ec: [u8; 32] = hex::decode(&b0.chain_after_hex).unwrap().try_into().unwrap();
            let (ssh, sw, spub, _) = r1cs::nova_shard_rows(&[ts], &sc, &ec, b0.totals_before, b0.totals_after, &[sha]);
            assert_eq!(ssh.num_cons, 443_699, "SHZ k=1 relation shape must stay exact");
            validate_satisfaction(&ssh, &sw, &spub).expect("shard R1CS must satisfy");
        }
    }
}
