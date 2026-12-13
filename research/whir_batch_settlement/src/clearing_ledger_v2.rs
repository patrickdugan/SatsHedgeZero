//! SHZ-AUCTION-02 Gates A, B, C, and D: Field-Native Authenticated Clearing Ledger.
//!
//! Repairs the two historical missing linkages in SHZ-AUCTION-01 (`auction_relations.rs`):
//! 1. Historical Relation 3 verified fills and account deltas in two unlinked loops.
//! 2. Historical Relation 4 accepted an unconstrained `epoch_settlement_root` public input.
//!
//! All five Gate B variants enforce the **exact same repaired accounting semantics**:
//! - Authenticated schema version (`SCHEMA_VERSION = 2`) & explicit domain separation
//! - Shared oracle header & strict per-fill maturity isolation (`fill.maturity_id == header.maturity_id`)
//! - Strict strictly-increasing `fill_id` coverage (`start_fill_id ..= end_fill_id`)
//! - Complete fill validity (`bid >= P* >= ask`, `qty > 0`, `long != short`, exact field-native
//!   `round_half_even` inverse BTC/USD DLC payoff + clamping + `lp + sp + fee == lm + sm`)
//! - Exact aggregation of EVERY fill's debit, credit, and fee into the exact right account
//!   (including dedicated authenticated `fee_account_id`)
//! - Authenticated opening balances (`< 2^49` sats = 5.62M BTC/account), strict account identity
//!   & uniqueness (`aid[j] > aid[j-1] >= 1`), explicit margin reservations (`opening_bal >= total_debit`),
//!   closing balances (`>= 0`), and derived settlement commitment + authorized payout allocation.
//!
//! Overflow-free carry-free limb proof (for up to `M <= 512` fills / `1,024` postings per shard):
//! Every single-fill margin/payout is range-checked in `[0, 2^40)` (`10,995 BTC`/fill) as `(lo20, hi20)`.
//! Since `1024 * 2^20 = 2^30 < P_KoalaBear = 2,130,706,433`, summing `(lo20, hi20)` along the sorted
//! posting stream `Q` can NEVER wrap mod `P`, cutting per-posting running aggregation from `208`
//! down to `8` constraints while normalizing once per unique account into exact 49-bit balances!

use std::{
    collections::BTreeMap,
    fs::{self, File},
    io::BufWriter,
    path::Path,
    time::Instant,
};

use p3_field::{Field, PrimeCharacteristicRing, PrimeField32};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use spartan_whir::{
    PoseidonProof, PoseidonVerifyingKey, QuinticExtension as EF, R1csShape, R1csWitness,
    engine::F, validate_satisfaction,
};

use crate::{
    WhirProfile,
    auction_relations::{AuctionProofWorkloadJson, OracleMaturityJson, SettledFillJson},
    field_gadgets::{
        LIMB20_BASE, LIMB20_MASK, Lc, LimbU40, alloc_bool_lc, alloc_lc, alloc_range_checked_u30,
        assert_ef5_multiset_eq, assert_ef5_multiset_eq_zero_padded,
        assert_inverse_dlc_payoff_u40_compact, assert_lc_eq, assert_nonzero_lc, bind_public_lc,
        canonical_field_to_le_bytes, constrain_range_u30, ef5_mul_r1cs, is_zero_lc,
        lc_to_le_bytes, materialize_lc, mul_lc, mux_lc, poseidon2_16_compress_r1cs,
        poseidon2_16_sponge_r1cs, poseidon2_24_sponge_10_r1cs, poseidon2_24_sponge_r1cs,
    },
    r1cs::{Builder, Byte},
    shard::{
        KEY_CACHE_SCHEMA_VERSION, ProverBackend, export_compact_vk_json,
        load_or_setup_active_keys_pub, peak_rss_bytes,
    },
    spark_config_for_profile,
};

pub const SCHEMA_VERSION_V2: u32 = 2;

pub const DOMAIN_ORACLE_HEADER: u32 = 0x1053_0001;
pub const DOMAIN_FILL_TRANSCRIPT: u32 = 0x1053_0002;
pub const DOMAIN_SORTED_POSTINGS: u32 = 0x1053_0003;
/// Unified canonical account-state domain so `shard[s].post_acct_root == shard[s+1].pre_acct_root` bit-for-bit!
pub const DOMAIN_ACCT_STATE: u32 = 0x1053_0004;
pub const DOMAIN_FS_CHALLENGE: u32 = 0x1053_0007;
pub const DOMAIN_SETTLE_ALLOC: u32 = 0x1053_0009;
pub const DOMAIN_BTC_PREIMAGE: u32 = 0x1053_000C;
pub const DOMAIN_EPOCH_MERGER: u32 = 0x1053_000A;
pub const DOMAIN_REC_PROBE_VK: u32 = 0x1053_000B;

pub const DEFAULT_FEE_ACCOUNT_ID: u32 = 999_000;

pub const REL_V1_SHA256_REPAIRED_ID: &str = "experimental/shz-auction-ledger-sha256/v2";
pub const REL_V2_P2FILLS_SHASTATE_ID: &str = "experimental/shz-auction-ledger-p2fills/v2";
pub const REL_V3_P2STATE_DIRECT_ID: &str = "experimental/shz-auction-ledger-p2state-naive/v2";
pub const REL_V4_P2_SORTED_ID: &str = "experimental/shz-auction-ledger-p2-sorted/v2";
pub const REL_V5_P2_SORTED_BTC_ID: &str = "experimental/shz-auction-ledger-p2-btc/v2";
pub const REL_V5_P2_SORTED_BTC_V3_ID: &str = "experimental/shz-auction-ledger-p2-btc/v3";
pub const REL_EPOCH_MERGER_V2_ID: &str = "experimental/shz-auction-epoch-merger/v2";
pub const REL_WHIR_REC_PROBE_V1_ID: &str = "experimental/shz-whir-recursive-probe/v1";
pub const REL_V6_P2_SORTED_BTC_BIP340_ID: &str = "experimental/shz-auction-ledger-p2-btc-bip340/v3";
pub const REL_V5_LNMJNL01_BRIDGE_ID: &str = "experimental/shz-auction-ledger-lnmjnl01-bridge/v3";
pub const REL_WHIR_REC_PROBE_V2_ID: &str = "experimental/shz-whir-recursive-probe/v2";

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum LedgerVariant {
    /// Gate A / Gate B #1: Repaired SHA-256 compact records + SHA-256 account state + EF5 sorted linkage + BTC SHA-256 commit.
    V1Sha256Repaired,
    /// Gate B #2: Poseidon2-24 packed fill records + SHA-256 account state + EF5 sorted linkage + BTC SHA-256 commit.
    V2P2FillsShaState,
    /// Gate B #3: Poseidon2-24 fills + Poseidon2-24 account state + direct O(M*A) unsorted scan (controlled scaling ablation).
    V3P2StateDirectScan,
    /// Gate B #4: Pure Poseidon2-24 fills + Poseidon2-24 account state + sorted account-delta aggregation with EF5 multiset.
    V4P2SortedMultiset,
    /// Gate B #5: Variant 4 + shared-oracle epoch settlement with a Bitcoin-facing SHA-256 commitment.
    V5P2SortedBtcSha,
    /// Gate B/C v3: 3-way (A,B,C)-balanced nnz-sparse Variant 5 (M=256<=2^21 vdom, M=512<=2^20 cons).
    V5P2SortedBtcShaV3,
    /// SHZ-AUCTION-03: V5v3 clearing ledger + REAL in-circuit BIP-340 Oracle Attestation AND FROST Vault Auth.
    V6P2SortedBtcBip340,
    /// SHZ-AUCTION-03: V5v3 clearing ledger + canonical 276B LNMJNL01 journal header verified & bound in-circuit.
    V5LnmJournalBridge,
}

impl LedgerVariant {
    pub fn parse(s: &str) -> Result<Self, String> {
        match s {
            "v1_sha256_repaired" => Ok(Self::V1Sha256Repaired),
            "v2_p2fills_shastate" => Ok(Self::V2P2FillsShaState),
            "v3_p2state_direct" => Ok(Self::V3P2StateDirectScan),
            "v4_p2_sorted" => Ok(Self::V4P2SortedMultiset),
            "v5_p2_sorted_btc" => Ok(Self::V5P2SortedBtcSha),
            "v5_p2_sorted_btc_v3" => Ok(Self::V5P2SortedBtcShaV3),
            "v6_p2_sorted_btc_bip340" => Ok(Self::V6P2SortedBtcBip340),
            "v5_lnmjnl01_bridge" => Ok(Self::V5LnmJournalBridge),
            other => Err(format!(
                "unknown v2 ledger variant '{other}' (expected v1_sha256_repaired | v2_p2fills_shastate | v3_p2state_direct | v4_p2_sorted | v5_p2_sorted_btc)"
            )),
        }
    }

    pub fn kind_str(self) -> &'static str {
        match self {
            Self::V1Sha256Repaired => "v1_sha256_repaired",
            Self::V2P2FillsShaState => "v2_p2fills_shastate",
            Self::V3P2StateDirectScan => "v3_p2state_direct",
            Self::V4P2SortedMultiset => "v4_p2_sorted",
            Self::V5P2SortedBtcSha => "v5_p2_sorted_btc",
            Self::V5P2SortedBtcShaV3 => "v5_p2_sorted_btc_v3",
            Self::V6P2SortedBtcBip340 => "v6_p2_sorted_btc_bip340",
            Self::V5LnmJournalBridge => "v5_lnmjnl01_bridge",
        }
    }

    pub fn relation_id(self) -> &'static str {
        match self {
            Self::V1Sha256Repaired => REL_V1_SHA256_REPAIRED_ID,
            Self::V2P2FillsShaState => REL_V2_P2FILLS_SHASTATE_ID,
            Self::V3P2StateDirectScan => REL_V3_P2STATE_DIRECT_ID,
            Self::V4P2SortedMultiset => REL_V4_P2_SORTED_ID,
            Self::V5P2SortedBtcSha => REL_V5_P2_SORTED_BTC_ID,
            Self::V5P2SortedBtcShaV3 => REL_V5_P2_SORTED_BTC_V3_ID,
            Self::V6P2SortedBtcBip340 => REL_V6_P2_SORTED_BTC_BIP340_ID,
            Self::V5LnmJournalBridge => REL_V5_LNMJNL01_BRIDGE_ID,
        }
    }

    pub fn uses_sha256_fills(self) -> bool {
        matches!(self, Self::V1Sha256Repaired)
    }

    pub fn uses_sha256_state(self) -> bool {
        matches!(self, Self::V1Sha256Repaired | Self::V2P2FillsShaState)
    }

    pub fn uses_direct_scan(self) -> bool {
        matches!(self, Self::V3P2StateDirectScan)
    }

    pub fn emits_btc_sha256_commit(self) -> bool {
        matches!(
            self,
            Self::V1Sha256Repaired | Self::V2P2FillsShaState | Self::V5P2SortedBtcSha | Self::V5P2SortedBtcShaV3 | Self::V6P2SortedBtcBip340 | Self::V5LnmJournalBridge
        )
    }
}

/// Authenticated per-account slot in the clearing ledger.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ClearedAccountSlot {
    pub account_id: u32,
    pub opening_bal_sats: u64,
    pub total_debit_sats: u64,
    pub total_credit_sats: u64,
    pub closing_bal_sats: u64,
    pub payout_auth_tag: u32,
    /// Unnormalized carry-free sums of 20-bit fill limbs (`< 2^30 < KOALA_P`).
    pub raw_deb_lo_sum: u32,
    pub raw_deb_hi_sum: u32,
    pub raw_cred_lo_sum: u32,
    pub raw_cred_hi_sum: u32,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ClearedLedgerWitness {
    pub epoch_id: u32,
    pub shard_index: u32,
    pub start_fill_id: u64,
    pub end_fill_id: u64,
    pub maturity: OracleMaturityJson,
    pub fee_account_id: u32,
    pub fee_opening_bal_sats: u64,
    pub fee_closing_bal_sats: u64,
    pub fee_auth_tag: u32,
    pub fills: Vec<SettledFillJson>,
    pub sorted_postings: Vec<(u32, u64, u64)>,
    pub account_slots: Vec<ClearedAccountSlot>,
    pub override_total_collateral: Option<u64>,
    pub override_total_payout: Option<u64>,
    pub override_total_fee: Option<u64>,
    pub override_btc_commit_hex: Option<String>,
    #[serde(default)]
    pub override_oracle_sig64: Option<Vec<u8>>,
    #[serde(default)]
    pub override_frost_sig64: Option<Vec<u8>>,
    #[serde(default)]
    pub override_lnm_journal_276b: Option<Vec<u8>>,
}

/// Deterministic synthetic test BIP-340 keypair for pinned Oracle attestation (`V6P2SortedBtcBip340`).
/// Contains zero real secrets.
pub fn shz03_synth_oracle_keypair() -> ([u8; 32], [u8; 32]) {
    let sk: [u8; 32] = Sha256::digest(b"SHZ-AUCTION-03/synth-oracle-sk/v1").into();
    let pk = crate::bip340_r1cs::bip340_pubkey_from_seckey(&sk).expect("valid synth oracle sk");
    (sk, pk)
}

/// Deterministic synthetic test BIP-340 keypair for pinned FROST vault aggregate auth (`V6P2SortedBtcBip340`).
/// Contains zero real secrets.
pub fn shz03_synth_frost_vault_keypair() -> ([u8; 32], [u8; 32]) {
    let sk: [u8; 32] = Sha256::digest(b"SHZ-AUCTION-03/synth-frost-vault-sk/v1").into();
    let pk = crate::bip340_r1cs::bip340_pubkey_from_seckey(&sk).expect("valid synth frost sk");
    (sk, pk)
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct ComponentBreakdown {
    pub variant: String,
    pub relation_id: String,
    pub fills: usize,
    pub account_slots: usize,
    pub sparse_poseidon: bool,
    pub oracle_header: usize,
    pub fill_validity_and_dlc_payoff: usize,
    pub fill_transcript_hashing: usize,
    pub multiset_and_sorting: usize,
    pub account_state_and_margin_checks: usize,
    pub settlement_allocation_and_btc_commit: usize,
    pub total_constraints: usize,
    pub constraints_per_fill: f64,
    pub witness_variables: usize,
    pub public_inputs: usize,
    pub nnz_a: usize,
    pub nnz_b: usize,
    pub nnz_c: usize,
    pub max_nnz: usize,
    pub padded_cons_pow2: usize,
    pub padded_vars_pow2: usize,
}

fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

pub fn synthetic_payout_auth_tag(account_id: u32, maturity_id: u32) -> u32 {
    if account_id == 0 {
        return 0;
    }
    let mut h = Sha256::new();
    h.update(b"SHZ-AUCTION-02/payout-auth-tag/v2\0");
    h.update(account_id.to_le_bytes());
    h.update(maturity_id.to_le_bytes());
    let d = h.finalize();
    u32::from_le_bytes(d[0..4].try_into().unwrap()) & 0x3fff_ffff
}

pub fn bytes32_to_felts11(bytes: &[u8; 32]) -> [F; 11] {
    std::array::from_fn(|i| {
        let off = i * 3;
        let b0 = bytes[off] as u32;
        let b1 = bytes[off + 1] as u32;
        let b2 = if off + 2 < 32 { bytes[off + 2] as u32 } else { 0 };
        F::from_u32(b0 | (b1 << 8) | (b2 << 16))
    })
}

/// Build an honest `ClearedLedgerWitness` from any `AuctionProofWorkloadJson` slice `[start..end)`.
pub fn build_cleared_ledger_witness(
    workload: &AuctionProofWorkloadJson,
    start: usize,
    end: usize,
    epoch_id: u32,
    shard_index: u32,
    fee_account_id: u32,
    acct_slots_override: Option<usize>,
) -> Result<ClearedLedgerWitness, String> {
    if start >= end || end > workload.fills.len() {
        return Err(format!(
            "invalid range [{start}..{end}) for {} fills",
            workload.fills.len()
        ));
    }
    let fills = workload.fills[start..end].to_vec();
    let m = fills.len();
    if m > 512 {
        return Err(format!("shard size {m} exceeds carry-free bound 512"));
    }
    let start_fill_id = fills[0].fill_id;
    let end_fill_id = fills[m - 1].fill_id;

    let mut postings: Vec<(u32, u64, u64)> = Vec::with_capacity(2 * m);
    // (deb_sats, cred_sats, raw_dlo, raw_dhi, raw_clo, raw_chi)
    let mut agg: BTreeMap<u32, (u64, u64, u32, u32, u32, u32)> = BTreeMap::new();
    let mut total_fee = 0u64;
    for f in &fills {
        if f.long_account_id == 0 || f.short_account_id == 0 {
            return Err("account_id 0 is reserved for padding slots".into());
        }
        if f.long_account_id == fee_account_id || f.short_account_id == fee_account_id {
            return Err("trader account_id collides with fee_account_id".into());
        }
        for &amt in &[
            f.long_margin_sats,
            f.short_margin_sats,
            f.long_payout_sats,
            f.short_payout_sats,
        ] {
            if amt >= (1u64 << 40) {
                return Err(format!("fill amount {amt} exceeds 40-bit single-fill limb bound"));
            }
        }
        postings.push((f.long_account_id, f.long_margin_sats, f.long_payout_sats));
        postings.push((f.short_account_id, f.short_margin_sats, f.short_payout_sats));
        for &(aid, deb, cred) in &[
            (f.long_account_id, f.long_margin_sats, f.long_payout_sats),
            (f.short_account_id, f.short_margin_sats, f.short_payout_sats),
        ] {
            let e = agg.entry(aid).or_insert((0, 0, 0, 0, 0, 0));
            e.0 += deb;
            e.1 += cred;
            e.2 += (deb & LIMB20_MASK) as u32;
            e.3 += ((deb >> 20) & LIMB20_MASK) as u32;
            e.4 += (cred & LIMB20_MASK) as u32;
            e.5 += ((cred >> 20) & LIMB20_MASK) as u32;
        }
        total_fee += f.fee_sats;
    }
    postings.sort_by_key(|&(aid, d, c)| (aid, d, c));

    let active_count = agg.len();
    let acct_slots = match acct_slots_override {
        Some(n) => {
            if n < active_count {
                return Err(format!(
                    "acct_slots ({n}) < unique active accounts ({active_count})"
                ));
            }
            n
        }
        None => {
            // Pick tight canonical power-of-2 / bucket slot cap so active accounts fit cleanly
            // without wasting constraints on empty padding slots!
            let min_bucket = (m / 2).max(8);
            if active_count <= min_bucket {
                min_bucket
            } else if active_count <= m {
                m
            } else {
                2 * m
            }
        }
    };

    let mut account_slots = Vec::with_capacity(acct_slots);
    for (aid, (deb, cred, rdlo, rdhi, rclo, rchi)) in agg {
        let opening = deb + 50_000;
        let closing = (opening - deb) + cred;
        account_slots.push(ClearedAccountSlot {
            account_id: aid,
            opening_bal_sats: opening,
            total_debit_sats: deb,
            total_credit_sats: cred,
            closing_bal_sats: closing,
            payout_auth_tag: synthetic_payout_auth_tag(aid, workload.maturity.maturity_id),
            raw_deb_lo_sum: rdlo,
            raw_deb_hi_sum: rdhi,
            raw_cred_lo_sum: rclo,
            raw_cred_hi_sum: rchi,
        });
    }
    while account_slots.len() < acct_slots {
        account_slots.push(ClearedAccountSlot {
            account_id: 0,
            opening_bal_sats: 0,
            total_debit_sats: 0,
            total_credit_sats: 0,
            closing_bal_sats: 0,
            payout_auth_tag: 0,
            raw_deb_lo_sum: 0,
            raw_deb_hi_sum: 0,
            raw_cred_lo_sum: 0,
            raw_cred_hi_sum: 0,
        });
    }

    let fee_opening = 100_000u64;
    let fee_closing = fee_opening + total_fee;

    Ok(ClearedLedgerWitness {
        epoch_id,
        shard_index,
        start_fill_id,
        end_fill_id,
        maturity: workload.maturity.clone(),
        fee_account_id,
        fee_opening_bal_sats: fee_opening,
        fee_closing_bal_sats: fee_closing,
        fee_auth_tag: synthetic_payout_auth_tag(fee_account_id, workload.maturity.maturity_id),
        fills,
        sorted_postings: postings,
        account_slots,
        override_total_collateral: None,
        override_total_payout: None,
        override_total_fee: None,
        override_btc_commit_hex: None,
        override_oracle_sig64: None,
        override_frost_sig64: None,
        override_lnm_journal_276b: None,
    })
}

/// Build a sequence of cryptographically chained shard witnesses covering `workload.fills[0..total_fills]`
/// in chunks of `fills_per_shard` (up to `512`).
///
/// When all unique active accounts across the epoch fit in `acct_slots` (e.g., `<= 256`), every shard
/// carries the FULL epoch account table in canonical sorted order so `shard[s].post_acct_root` equals
/// `shard[s + 1].pre_acct_root` BIT-FOR-BIT!
pub fn build_chained_epoch_shard_witnesses(
    workload: &AuctionProofWorkloadJson,
    total_fills: usize,
    fills_per_shard: usize,
    epoch_id: u32,
    fee_account_id: u32,
    acct_slots_override: Option<usize>,
) -> Result<Vec<ClearedLedgerWitness>, String> {
    if total_fills == 0 || total_fills > workload.fills.len() || fills_per_shard == 0 || fills_per_shard > 512 {
        return Err(format!(
            "invalid epoch slicing: total_fills={total_fills}, available={}, fills_per_shard={fills_per_shard}",
            workload.fills.len()
        ));
    }
    if total_fills % fills_per_shard != 0 {
        return Err(format!(
            "total_fills ({total_fills}) must be divisible by fills_per_shard ({fills_per_shard})"
        ));
    }
    let slice = &workload.fills[..total_fills];

    // Collect every unique trader account and total epoch debit to size safe synthetic opening balances.
    let mut epoch_total_deb: BTreeMap<u32, u64> = BTreeMap::new();
    for f in slice {
        if f.long_account_id == 0 || f.short_account_id == 0 {
            return Err("account_id 0 is reserved".into());
        }
        if f.long_account_id == fee_account_id || f.short_account_id == fee_account_id {
            return Err("trader account_id collides with fee_account_id".into());
        }
        *epoch_total_deb.entry(f.long_account_id).or_insert(0) += f.long_margin_sats;
        *epoch_total_deb.entry(f.short_account_id).or_insert(0) += f.short_margin_sats;
    }

    let num_shards = total_fills / fills_per_shard;
    let unique_epoch_accts = epoch_total_deb.len();
    let acct_slots = match acct_slots_override {
        Some(n) => n,
        None => unique_epoch_accts.max((fills_per_shard / 2).max(8)),
    };
    let use_global_chained_table = unique_epoch_accts <= acct_slots;

    // Running account balances across the epoch (`opening_bal >= epoch_total_deb + 50_000`)
    let mut running_bal: BTreeMap<u32, u64> = epoch_total_deb
        .iter()
        .map(|(&aid, &tot_d)| (aid, tot_d + 50_000))
        .collect();
    let mut running_fee_bal = 100_000u64;

    let mut out = Vec::with_capacity(num_shards);
    for s in 0..num_shards {
        let start = s * fills_per_shard;
        let end = start + fills_per_shard;
        let fills = slice[start..end].to_vec();
        let m = fills.len();
        let start_fill_id = fills[0].fill_id;
        let end_fill_id = fills[m - 1].fill_id;

        let mut postings: Vec<(u32, u64, u64)> = Vec::with_capacity(2 * m);
        let mut agg: BTreeMap<u32, (u64, u64, u32, u32, u32, u32)> = BTreeMap::new();
        let mut shard_fee = 0u64;
        for f in &fills {
            postings.push((f.long_account_id, f.long_margin_sats, f.long_payout_sats));
            postings.push((f.short_account_id, f.short_margin_sats, f.short_payout_sats));
            for &(aid, deb, cred) in &[
                (f.long_account_id, f.long_margin_sats, f.long_payout_sats),
                (f.short_account_id, f.short_margin_sats, f.short_payout_sats),
            ] {
                let e = agg.entry(aid).or_insert((0, 0, 0, 0, 0, 0));
                e.0 += deb;
                e.1 += cred;
                e.2 += (deb & LIMB20_MASK) as u32;
                e.3 += ((deb >> 20) & LIMB20_MASK) as u32;
                e.4 += (cred & LIMB20_MASK) as u32;
                e.5 += ((cred >> 20) & LIMB20_MASK) as u32;
            }
            shard_fee += f.fee_sats;
        }
        postings.sort_by_key(|&(aid, d, c)| (aid, d, c));

        let table_aids: Vec<u32> = if use_global_chained_table {
            running_bal.keys().copied().collect()
        } else {
            agg.keys().copied().collect()
        };
        let shard_slots = if use_global_chained_table {
            acct_slots
        } else {
            acct_slots.max(table_aids.len())
        };

        let mut account_slots = Vec::with_capacity(shard_slots);
        for aid in table_aids {
            let opening = *running_bal.get(&aid).unwrap();
            let (deb, cred, rdlo, rdhi, rclo, rchi) =
                agg.get(&aid).copied().unwrap_or((0, 0, 0, 0, 0, 0));
            let closing = opening
                .checked_sub(deb)
                .ok_or_else(|| format!("account {aid} insufficient margin in shard {s}"))?
                + cred;
            running_bal.insert(aid, closing);
            account_slots.push(ClearedAccountSlot {
                account_id: aid,
                opening_bal_sats: opening,
                total_debit_sats: deb,
                total_credit_sats: cred,
                closing_bal_sats: closing,
                payout_auth_tag: synthetic_payout_auth_tag(aid, workload.maturity.maturity_id),
                raw_deb_lo_sum: rdlo,
                raw_deb_hi_sum: rdhi,
                raw_cred_lo_sum: rclo,
                raw_cred_hi_sum: rchi,
            });
        }
        while account_slots.len() < shard_slots {
            account_slots.push(ClearedAccountSlot {
                account_id: 0,
                opening_bal_sats: 0,
                total_debit_sats: 0,
                total_credit_sats: 0,
                closing_bal_sats: 0,
                payout_auth_tag: 0,
                raw_deb_lo_sum: 0,
                raw_deb_hi_sum: 0,
                raw_cred_lo_sum: 0,
                raw_cred_hi_sum: 0,
            });
        }

        let fee_opening = running_fee_bal;
        let fee_closing = fee_opening + shard_fee;
        running_fee_bal = fee_closing;

        out.push(ClearedLedgerWitness {
            epoch_id,
            shard_index: s as u32,
            start_fill_id,
            end_fill_id,
            maturity: workload.maturity.clone(),
            fee_account_id,
            fee_opening_bal_sats: fee_opening,
            fee_closing_bal_sats: fee_closing,
            fee_auth_tag: synthetic_payout_auth_tag(fee_account_id, workload.maturity.maturity_id),
            fills,
            sorted_postings: postings,
            account_slots,
            override_total_collateral: None,
            override_total_payout: None,
            override_total_fee: None,
            override_btc_commit_hex: None,
            override_oracle_sig64: None,
            override_frost_sig64: None,
            override_lnm_journal_276b: None,
        });
    }
    Ok(out)
}

fn u49_to_le_bytes(b: &mut Builder, lo20: &Lc, hi29: &Lc) -> [Byte; 8] {
    let lo_bits = constrain_range_u30(b, lo20, 20);
    let hi_bits = constrain_range_u30(b, hi29, 29);
    let zero_bit = Builder::constant_bytes(&[0])[0][0];
    std::array::from_fn(|byte_idx| {
        std::array::from_fn(|bit_idx| {
            let g = byte_idx * 8 + bit_idx;
            if g < 20 {
                Builder::bit_from_wire(lo_bits[g].first_wire().unwrap(), lo_bits[g].val == F::ONE)
            } else if g < 49 {
                let h = g - 20;
                Builder::bit_from_wire(hi_bits[h].first_wire().unwrap(), hi_bits[h].val == F::ONE)
            } else {
                zero_bit
            }
        })
    })
}

/// Normalize `(raw_lo < 2^30, raw_hi < 2^30)` into canonical `(lo20 < 2^20, hi29 < 2^29)` (`30` range bits total!).
fn normalize_carryfree_u49(b: &mut Builder, raw_lo: &Lc, raw_hi: &Lc) -> (Lc, Lc) {
    let rlv = raw_lo.val.as_canonical_u32();
    let lo20_v = rlv & (LIMB20_MASK as u32);
    let carry_v = rlv >> 20; // < 1024 -> 10 bits!
    let (lo20, _) = alloc_range_checked_u30(b, lo20_v, 20);
    let (carry, _) = alloc_range_checked_u30(b, carry_v, 10);
    assert_lc_eq(
        b,
        raw_lo,
        &lo20.add_scaled(&carry, F::from_u32(LIMB20_BASE as u32)),
    );
    let hi29 = materialize_lc(b, &raw_hi.add(&carry));
    (lo20, hi29)
}

/// Synthesize any of the 5 repaired SHZ-AUCTION-02 clearing ledger variants in KoalaBear R1CS.
pub fn synth_clearing_ledger_v2(
    variant: LedgerVariant,
    w: &ClearedLedgerWitness,
    sparse_poseidon: bool,
) -> Result<(R1csShape<F>, R1csWitness<F>, Vec<F>, usize, ComponentBreakdown, Value), String> {
    let m = w.fills.len();
    let a_slots = w.account_slots.len();
    if m == 0 || m > 512 || w.sorted_postings.len() != 2 * m {
        return Err(format!(
            "invalid witness: fills={m} (must be 1..=512), sorted_postings={}",
            w.sorted_postings.len()
        ));
    }

    let mut b = Builder::default();
    if matches!(variant, LedgerVariant::V5P2SortedBtcShaV3 | LedgerVariant::V6P2SortedBtcBip340 | LedgerVariant::V5LnmJournalBridge) {
        b.set_route_linear_to_c(true);
    }

    // -------------------------------------------------------------------------
    // Component 1: Shared Oracle Header & Epoch Metadata
    // -------------------------------------------------------------------------
    let c_start_oracle = b.num_constraints();
    let (maturity_id_lc, _) = alloc_range_checked_u30(&mut b, w.maturity.maturity_id, 20);
    let (settle_p_lc, settle_p_bits) =
        alloc_range_checked_u30(&mut b, w.maturity.settlement_price_usd as u32, 20);
    let (fee_acct_lc, _) = alloc_range_checked_u30(&mut b, w.fee_account_id, 20);
    let (epoch_id_lc, _) = alloc_range_checked_u30(&mut b, w.epoch_id, 20);
    let (shard_idx_lc, _) = alloc_range_checked_u30(&mut b, w.shard_index, 20);
    let (start_fid_lc, _) = alloc_range_checked_u30(&mut b, w.start_fill_id as u32, 28);
    let (end_fid_lc, _) = alloc_range_checked_u30(&mut b, w.end_fill_id as u32, 28);

    let ev_felts = bytes32_to_felts11(&w.maturity.oracle_event_id);
    let pk_felts = bytes32_to_felts11(&w.maturity.oracle_pubkey);
    let mut hdr_msg = Vec::with_capacity(30);
    hdr_msg.push(Lc::from_u32(SCHEMA_VERSION_V2));
    for f in ev_felts {
        hdr_msg.push(alloc_lc(&mut b, f));
    }
    for f in pk_felts {
        hdr_msg.push(alloc_lc(&mut b, f));
    }
    hdr_msg.push(maturity_id_lc.clone());
    hdr_msg.push(settle_p_lc.clone());
    hdr_msg.push(fee_acct_lc.clone());
    hdr_msg.push(epoch_id_lc.clone());
    let oracle_hdr_digest = poseidon2_24_sponge_r1cs(
        &mut b,
        DOMAIN_ORACLE_HEADER,
        SCHEMA_VERSION_V2,
        &hdr_msg,
        sparse_poseidon,
    );
    let c_oracle = b.num_constraints() - c_start_oracle;

    // -------------------------------------------------------------------------
    // Component 2: Per-Fill Trade Validity, Maturity Isolation, Strict Ordering & Compact DLC Payoff
    // -------------------------------------------------------------------------
    let c_start_fills = b.num_constraints();
    let mut fill_felts_stream: Vec<Lc> = Vec::with_capacity(m * 12);
    let mut fill_sha_bytes: Vec<Byte> = Vec::new();
    let mut unsorted_tuples: Vec<[Lc; 5]> = Vec::with_capacity(2 * m);
    let mut direct_postings: Vec<(Lc, LimbU40, LimbU40)> = Vec::new();
    let mut prev_fid_lc: Option<Lc> = None;

    // Carry-free base-2^20 accumulators for total collateral, total payout, total fee!
    // Since M <= 512, `sum(lo20) < 1024 * 2^20 = 2^30 < KOALA_P` -> ZERO per-fill carry checks!
    let mut sum_coll_lo = Lc::zero();
    let mut sum_coll_hi = Lc::zero();
    let mut sum_pay_lo = Lc::zero();
    let mut sum_pay_hi = Lc::zero();
    let mut sum_fee_lo = Lc::zero();
    let mut sum_fee_hi = Lc::zero();

    for (idx, f) in w.fills.iter().enumerate() {
        // Strict strictly-increasing fill_id ordering & epoch shard boundaries
        // `start_fid_lc` is 28-bit checked once; with `gap < 2^20` and `m <= 512`, `fid < 2^28 + 512*2^20 < P/2`!
        let fid_lc = alloc_lc(&mut b, F::from_u32(f.fill_id as u32));
        if idx == 0 {
            assert_lc_eq(&mut b, &fid_lc, &start_fid_lc);
        } else {
            let pf = prev_fid_lc.as_ref().unwrap();
            let diff_v = (f.fill_id as u32)
                .wrapping_sub(pf.val.as_canonical_u32())
                .wrapping_sub(1);
            let (gap, _) = alloc_range_checked_u30(&mut b, diff_v, 20);
            assert_lc_eq(&mut b, &fid_lc, &pf.add(&gap).add_const(F::ONE));
        }
        if idx + 1 == m {
            assert_lc_eq(&mut b, &fid_lc, &end_fid_lc);
        }
        prev_fid_lc = Some(fid_lc.clone());

        // Strict maturity isolation: every fill MUST match shared oracle header's `maturity_id`!
        let fill_mid = alloc_lc(&mut b, F::from_u32(f.maturity_id));
        assert_lc_eq(&mut b, &fill_mid, &maturity_id_lc);

        // Limit prices: `bid_limit >= clearing_p >= ask_limit` (15-bit nonnegative slacks, bound in `fills_root`!)
        let (clearing_p, p0_bits) = alloc_range_checked_u30(&mut b, f.clearing_price_usd as u32, 20);
        let bid_slack_v = (f.bid_limit_usd as u32).wrapping_sub(f.clearing_price_usd as u32);
        let ask_slack_v = (f.clearing_price_usd as u32).wrapping_sub(f.ask_limit_usd as u32);
        let (bs_lc, _) = alloc_range_checked_u30(&mut b, bid_slack_v, 15);
        let (as_lc, _) = alloc_range_checked_u30(&mut b, ask_slack_v, 15);
        let bid_lim = alloc_lc(&mut b, F::from_u32(f.bid_limit_usd as u32));
        let ask_lim = alloc_lc(&mut b, F::from_u32(f.ask_limit_usd as u32));
        assert_lc_eq(&mut b, &clearing_p.add(&bs_lc), &bid_lim);
        assert_lc_eq(&mut b, &ask_lim.add(&as_lc), &clearing_p);

        // Quantity & Account Identities (STP + distinct from 0 and fee_account_id)
        let (qty_lc, qty_bits) = alloc_range_checked_u30(&mut b, f.qty_usd as u32, 26);
        let (la_lc, _) = alloc_range_checked_u30(&mut b, f.long_account_id, 20);
        let (sa_lc, _) = alloc_range_checked_u30(&mut b, f.short_account_id, 20);
        assert_nonzero_lc(&mut b, &la_lc);
        assert_nonzero_lc(&mut b, &sa_lc);
        assert_nonzero_lc(&mut b, &la_lc.sub(&sa_lc));
        assert_nonzero_lc(&mut b, &la_lc.sub(&fee_acct_lc));
        assert_nonzero_lc(&mut b, &sa_lc.sub(&fee_acct_lc));

        // Checked 40-bit margins/payouts (lo20, hi20 -> up to 10,995 BTC/fill!) + 30-bit fee (lo20, hi10)
        let lm = LimbU40::alloc_checked(&mut b, f.long_margin_sats);
        let sm = LimbU40::alloc_checked(&mut b, f.short_margin_sats);
        let lp = LimbU40::alloc_checked(&mut b, f.long_payout_sats);
        let sp = LimbU40::alloc_checked(&mut b, f.short_payout_sats);
        let (fee_lo, _) = alloc_range_checked_u30(&mut b, (f.fee_sats & LIMB20_MASK) as u32, 20);
        let (fee_hi, _) = alloc_range_checked_u30(&mut b, ((f.fee_sats >> 20) & 0x3ff) as u32, 10);
        let fee_lc = fee_lo.add_scaled(&fee_hi, F::from_u32(LIMB20_BASE as u32));

        // Exact compact field-native `round_half_even` inverse BTC/USD DLC payoff + clamp + conservation
        assert_inverse_dlc_payoff_u40_compact(
            &mut b,
            &qty_lc,
            &qty_bits,
            &clearing_p,
            &p0_bits,
            &settle_p_lc,
            &settle_p_bits,
            &lm,
            &sm,
            &lp,
            &sp,
            &fee_lo,
            &fee_hi,
        );

        // Carry-free base-2^20 total accumulation (0 constraints/fill!)
        sum_coll_lo = sum_coll_lo.add(&lm.lo).add(&sm.lo);
        sum_coll_hi = sum_coll_hi.add(&lm.hi).add(&sm.hi);
        sum_pay_lo = sum_pay_lo.add(&lp.lo).add(&sp.lo);
        sum_pay_hi = sum_pay_hi.add(&lp.hi).add(&sp.hi);
        sum_fee_lo = sum_fee_lo.add(&fee_lo);
        sum_fee_hi = sum_fee_hi.add(&fee_hi);

        // Emit unsorted debit/credit postings directly linked to this fill's verified amounts!
        unsorted_tuples.push([
            la_lc.clone(),
            lm.lo.clone(),
            lm.hi.clone(),
            lp.lo.clone(),
            lp.hi.clone(),
        ]);
        unsorted_tuples.push([
            sa_lc.clone(),
            sm.lo.clone(),
            sm.hi.clone(),
            sp.lo.clone(),
            sp.hi.clone(),
        ]);
        if variant.uses_direct_scan() {
            direct_postings.push((la_lc.clone(), lm.clone(), lp.clone()));
            direct_postings.push((sa_lc.clone(), sm.clone(), sp.clone()));
        }

        // Pack canonical fill record (11 injective felts/fill: binds limit slacks + clearing_p + fee + margins;
        // `lp` and `sp` are uniquely determined by `(clearing_p, qty, lm, sm, fee, oracle.settle_p)`!)
        let p0_and_fhi = clearing_p.add_scaled(&fee_hi, F::from_u32(LIMB20_BASE as u32));
        let lim_slacks = bs_lc.add_scaled(&as_lc, F::from_u32(1 << 15));
        fill_felts_stream.extend_from_slice(&[
            fid_lc.clone(),
            p0_and_fhi,
            lim_slacks,
            qty_lc.clone(),
            la_lc.clone(),
            sa_lc.clone(),
            lm.lo.clone(),
            lm.hi.clone(),
            sm.lo.clone(),
            sm.hi.clone(),
            fee_lo.clone(),
        ]);
        if variant.uses_sha256_fills() {
            fill_sha_bytes.extend(lc_to_le_bytes(&mut b, &fid_lc, 28, 4));
            fill_sha_bytes.extend(lc_to_le_bytes(&mut b, &clearing_p, 20, 4));
            fill_sha_bytes.extend(lc_to_le_bytes(&mut b, &qty_lc, 26, 4));
            fill_sha_bytes.extend(lc_to_le_bytes(&mut b, &la_lc, 20, 4));
            fill_sha_bytes.extend(lc_to_le_bytes(&mut b, &sa_lc, 20, 4));
            fill_sha_bytes.extend(lm.to_le_bytes(&mut b));
            fill_sha_bytes.extend(sm.to_le_bytes(&mut b));
            fill_sha_bytes.extend(lp.to_le_bytes(&mut b));
            fill_sha_bytes.extend(sp.to_le_bytes(&mut b));
            fill_sha_bytes.extend(lc_to_le_bytes(&mut b, &fee_lc, 30, 4));
        }
    }

    // Normalize the 3 shard totals ONCE at shard end (`3 * 30 = 90` constraints total for the whole shard!)
    let (tot_coll_lo, tot_coll_hi) = normalize_carryfree_u49(&mut b, &sum_coll_lo, &sum_coll_hi);
    let (tot_pay_lo, tot_pay_hi) = normalize_carryfree_u49(&mut b, &sum_pay_lo, &sum_pay_hi);
    let (tot_fee_lo, tot_fee_hi) = normalize_carryfree_u49(&mut b, &sum_fee_lo, &sum_fee_hi);
    let c_fills = b.num_constraints() - c_start_fills;

    // -------------------------------------------------------------------------
    // Component 3: Fill Transcript Hashing (SHA-256 vs Poseidon2-24)
    // -------------------------------------------------------------------------
    let c_start_fhash = b.num_constraints();
    let hash_bytes_to_felts = |b: &mut Builder, tag: &[u8], body: &[Byte], dom: u32| -> [Lc; 8] {
        let mut msg = Builder::constant_bytes(tag);
        msg.extend_from_slice(body);
        let d = b.sha256(&msg);
        let mut d_felts = Vec::with_capacity(11);
        for i in 0..11 {
            let off = i * 3;
            let mut acc = Lc::zero();
            for byte_off in 0..3 {
                if off + byte_off < 32 {
                    let byte = &d[off + byte_off];
                    for bit_i in 0..8 {
                        if let Some(w) = byte[bit_i].wire {
                            let shift = byte_off * 8 + bit_i;
                            let bv = if b.witness[w] == F::ONE { F::ONE } else { F::ZERO };
                            acc = acc.add_scaled(&Lc::wire(w, bv), F::from_u32(1u32 << shift));
                        }
                    }
                }
            }
            d_felts.push(materialize_lc(b, &acc));
        }
        poseidon2_16_sponge_r1cs(b, dom, SCHEMA_VERSION_V2, &d_felts, sparse_poseidon)
    };

    let fills_root_felts: [Lc; 8] = if variant.uses_sha256_fills() {
        hash_bytes_to_felts(
            &mut b,
            b"SHZ-AUCTION-02/fills-sha256/v2\0",
            &fill_sha_bytes,
            DOMAIN_FILL_TRANSCRIPT,
        )
    } else {
        poseidon2_24_sponge_r1cs(
            &mut b,
            DOMAIN_FILL_TRANSCRIPT,
            SCHEMA_VERSION_V2,
            &fill_felts_stream,
            sparse_poseidon,
        )
    };
    let c_fhash = b.num_constraints() - c_start_fhash;

    // -------------------------------------------------------------------------
    // Component 5: Authenticated Account Table (Strict Uniqueness, Margin Reservation, Fee Dest)
    // -------------------------------------------------------------------------
    let c_start_accts = b.num_constraints();
    let mut acct_id_lcs = Vec::with_capacity(a_slots);
    let mut acct_active_lcs = Vec::with_capacity(a_slots);
    let mut acct_raw_debs: Vec<(Lc, Lc)> = Vec::with_capacity(a_slots);
    let mut acct_raw_creds: Vec<(Lc, Lc)> = Vec::with_capacity(a_slots);
    let mut acct_delta_tuples: Vec<[Lc; 5]> = Vec::with_capacity(2 * m);

    let mut pre_acct_felts = Vec::with_capacity((a_slots + 1) * 4);
    let mut post_acct_felts = Vec::with_capacity((a_slots + 1) * 4);
    let mut acct_raw_deb_felts = Vec::with_capacity(a_slots * 2);
    let mut pre_sha_bytes = Vec::new();
    let mut post_sha_bytes = Vec::new();

    for (j, slot) in w.account_slots.iter().enumerate() {
        let is_act = alloc_bool_lc(&mut b, slot.account_id != 0);
        let (aid_lc, _) = alloc_range_checked_u30(&mut b, slot.account_id, 20);
        let (auth_lc, _) = alloc_range_checked_u30(&mut b, slot.payout_auth_tag, 30);

        // Opening balance (u49: lo20 + 2^20 * hi29 -> up to 5.62M BTC/account!)
        let (open_lo, _) = alloc_range_checked_u30(&mut b, (slot.opening_bal_sats & LIMB20_MASK) as u32, 20);
        let (open_hi, _) = alloc_range_checked_u30(&mut b, ((slot.opening_bal_sats >> 20) & ((1 << 29) - 1)) as u32, 29);

        // Raw carry-free debit/credit limb sums (proven exact by Multiset #2 from `T`!)
        // Because STP (`la != sa`) bounds each account to `<= M <= 512` postings, `raw_{d,c}_{lo,hi} < 512 * 2^20 < P/4`,
        // so we fold carry normalization DIRECTLY into the margin reservation and closing balance checks (saves 40 cons/acct!).
        let raw_d_lo = alloc_lc(&mut b, F::from_u32(slot.raw_deb_lo_sum));
        let raw_d_hi = alloc_lc(&mut b, F::from_u32(slot.raw_deb_hi_sum));
        let raw_c_lo = alloc_lc(&mut b, F::from_u32(slot.raw_cred_lo_sum));
        let raw_c_hi = alloc_lc(&mut b, F::from_u32(slot.raw_cred_hi_sum));

        // Enforce active prefix & strict account uniqueness (`aid[j] > aid[j-1] >= 1`)
        if j > 0 {
            let prev_act: &Lc = &acct_active_lcs[j - 1];
            b.constrain_raw(
                is_act.terms.clone(),
                Lc::from_u32(1).sub(prev_act).terms,
                Vec::new(),
            );
            let prev_aid: &Lc = &acct_id_lcs[j - 1];
            let gap_v = if slot.account_id != 0 {
                slot.account_id
                    .wrapping_sub(prev_aid.val.as_canonical_u32())
                    .wrapping_sub(1)
            } else {
                0
            };
            let (gap_lc, _) = alloc_range_checked_u30(&mut b, gap_v, 20);
            b.constrain_raw(
                is_act.terms.clone(),
                aid_lc.sub(prev_aid).sub(&gap_lc).add_const(-F::ONE).terms,
                Vec::new(),
            );
        }
        let aid_nz_inv = alloc_lc(
            &mut b,
            if slot.account_id == 0 {
                F::ZERO
            } else {
                aid_lc.val.inverse()
            },
        );
        b.constrain_raw(aid_lc.terms.clone(), aid_nz_inv.terms, is_act.terms.clone());
        let not_act = Lc::from_u32(1).sub(&is_act);
        for z_lc in [
            &aid_lc, &auth_lc, &open_lo, &open_hi, &raw_d_lo, &raw_d_hi, &raw_c_lo, &raw_c_hi,
        ] {
            b.constrain_raw(not_act.terms.clone(), z_lc.terms.clone(), Vec::new());
        }
        let fee_diff = aid_lc.sub(&fee_acct_lc);
        let fee_inv = alloc_lc(
            &mut b,
            if slot.account_id == 0 || fee_diff.val == F::ZERO {
                F::ZERO
            } else {
                fee_diff.val.inverse()
            },
        );
        b.constrain_raw(fee_diff.terms, fee_inv.terms, is_act.terms.clone());

        // EXPLICIT CARRY-FREE MARGIN RESERVATION CHECK: `opening_bal >= raw_debit` (`margin_slack = open - deb` in u49!)
        // `k_d = (raw_d_lo + ms_lo - open_lo) / 2^20` is strictly in `[-1, 512]` -> `k_d + 1` fits in 10 bits (`< 1024`)!
        let deb_sats_v = (slot.raw_deb_lo_sum as u64) + ((slot.raw_deb_hi_sum as u64) << 20);
        let ms_v = slot.opening_bal_sats.wrapping_sub(deb_sats_v);
        let (ms_lo, _) = alloc_range_checked_u30(&mut b, (ms_v & LIMB20_MASK) as u32, 20);
        let (ms_hi, _) = alloc_range_checked_u30(&mut b, ((ms_v >> 20) & ((1 << 29) - 1)) as u32, 29);
        let kd_v: i64 = ((slot.raw_deb_lo_sum as i64)
            + ((ms_v & LIMB20_MASK) as i64)
            - ((slot.opening_bal_sats & LIMB20_MASK) as i64))
            >> 20;
        let (kd_p1, _) = alloc_range_checked_u30(&mut b, (kd_v + 1) as u32, 10);
        let kd_lc = kd_p1.add_const(-F::ONE);
        assert_lc_eq(
            &mut b,
            &raw_d_lo.add(&ms_lo),
            &open_lo.add_scaled(&kd_lc, F::from_u32(LIMB20_BASE as u32)),
        );
        assert_lc_eq(&mut b, &raw_d_hi.add(&ms_hi).add(&kd_lc), &open_hi);

        // EXACT CARRY-FREE CLOSING BALANCE: `closing_bal = margin_slack + raw_credit`
        // `k_c = (ms_lo + raw_c_lo - close_lo) / 2^20` is strictly in `[0, 512]` -> 10 bits!
        let (close_lo, _) = alloc_range_checked_u30(&mut b, (slot.closing_bal_sats & LIMB20_MASK) as u32, 20);
        let kc_v: i64 = (((ms_v & LIMB20_MASK) as i64)
            + (slot.raw_cred_lo_sum as i64)
            - ((slot.closing_bal_sats & LIMB20_MASK) as i64))
            >> 20;
        let (kc_lc, _) = alloc_range_checked_u30(&mut b, kc_v as u32, 10);
        assert_lc_eq(
            &mut b,
            &ms_lo.add(&raw_c_lo),
            &close_lo.add_scaled(&kc_lc, F::from_u32(LIMB20_BASE as u32)),
        );
        let close_hi = materialize_lc(&mut b, &ms_hi.add(&raw_c_hi).add(&kc_lc));
        // Enforce exact match with witness `slot.closing_bal_sats` (catches tampered closing balance!)
        let exp_close_hi = alloc_lc(&mut b, F::from_u32(((slot.closing_bal_sats >> 20) & ((1 << 30) - 1)) as u32));
        assert_lc_eq(&mut b, &close_hi, &exp_close_hi);

        pre_acct_felts.extend_from_slice(&[aid_lc.clone(), open_lo.clone(), open_hi.clone(), auth_lc.clone()]);
        // Post-state uses the EXACT SAME 4-felt canonical schema as pre-state so multi-shard chaining
        // satisfies `shard[s].post_acct_root == shard[s+1].pre_acct_root` bit-for-bit!
        // Raw account debits are committed inside `sorted_root` BEFORE Fiat-Shamir `gamma1, gamma2`!
        post_acct_felts.extend_from_slice(&[aid_lc.clone(), close_lo.clone(), close_hi.clone(), auth_lc.clone()]);
        acct_raw_deb_felts.push(raw_d_lo.clone());
        acct_raw_deb_felts.push(raw_d_hi.clone());
        if variant.uses_sha256_state() {
            pre_sha_bytes.extend(lc_to_le_bytes(&mut b, &aid_lc, 20, 4));
            pre_sha_bytes.extend(u49_to_le_bytes(&mut b, &open_lo, &open_hi));
            pre_sha_bytes.extend(lc_to_le_bytes(&mut b, &auth_lc, 30, 4));
            post_sha_bytes.extend(lc_to_le_bytes(&mut b, &aid_lc, 20, 4));
            post_sha_bytes.extend(u49_to_le_bytes(&mut b, &close_lo, &close_hi));
            post_sha_bytes.extend(lc_to_le_bytes(&mut b, &auth_lc, 30, 4));
        }

        // If an account slot is active in the epoch table but had zero debits & credits in this shard
        // (dormant in this shard, enabling exact multi-shard `post_acct_root[s] == pre_acct_root[s+1]`),
        // emit `[0, 0, 0, 0, 0]` into `acct_delta_tuples` so it matches unused slots in `emitted_tuples`.
        // Since `raw_d_lo + raw_c_lo < 2^30 < P/2` and `raw_d_hi + raw_c_hi < 2^30 < P/2`, both sums are
        // zero mod P iff all four raw sums are zero!
        let lo_zero = is_zero_lc(&mut b, &raw_d_lo.add(&raw_c_lo));
        let hi_zero = is_zero_lc(&mut b, &raw_d_hi.add(&raw_c_hi));
        let is_dormant = mul_lc(&mut b, &lo_zero, &hi_zero);
        let has_postings = Lc::from_u32(1).sub(&is_dormant);
        let delta_aid = mul_lc(&mut b, &has_postings, &aid_lc);

        acct_delta_tuples.push([
            delta_aid,
            raw_d_lo.clone(),
            raw_d_hi.clone(),
            raw_c_lo.clone(),
            raw_c_hi.clone(),
        ]);
        acct_id_lcs.push(aid_lc);
        acct_active_lcs.push(is_act);
        acct_raw_debs.push((raw_d_lo, raw_d_hi));
        acct_raw_creds.push((raw_c_lo, raw_c_hi));
    }

    // Keep `acct_delta_tuples` at length `a_slots`; `assert_ef5_multiset_eq_zero_padded`
    // multiplies by `gamma2^(2*m - a_slots)` via O(log N) binary exponentiation!

    // Authenticated Fee Destination Account: `fee_closing == fee_opening + total_fee`!
    let (fee_open_lo, _) = alloc_range_checked_u30(&mut b, (w.fee_opening_bal_sats & LIMB20_MASK) as u32, 20);
    let (fee_open_hi, _) = alloc_range_checked_u30(&mut b, ((w.fee_opening_bal_sats >> 20) & ((1 << 29) - 1)) as u32, 29);
    let (fee_close_lo, _) = alloc_range_checked_u30(&mut b, (w.fee_closing_bal_sats & LIMB20_MASK) as u32, 20);
    let (fee_close_hi, _) = alloc_range_checked_u30(&mut b, ((w.fee_closing_bal_sats >> 20) & ((1 << 29) - 1)) as u32, 29);
    let (fee_auth_lc, _) = alloc_range_checked_u30(&mut b, w.fee_auth_tag, 30);
    let fee_c = alloc_bool_lc(
        &mut b,
        ((fee_open_lo.val.as_canonical_u32() as u64) + (tot_fee_lo.val.as_canonical_u32() as u64)) >= LIMB20_BASE,
    );
    assert_lc_eq(
        &mut b,
        &fee_open_lo.add(&tot_fee_lo),
        &fee_close_lo.add_scaled(&fee_c, F::from_u32(LIMB20_BASE as u32)),
    );
    assert_lc_eq(&mut b, &fee_open_hi.add(&tot_fee_hi).add(&fee_c), &fee_close_hi);

    pre_acct_felts.extend_from_slice(&[fee_acct_lc.clone(), fee_open_lo.clone(), fee_open_hi.clone(), fee_auth_lc.clone()]);
    post_acct_felts.extend_from_slice(&[fee_acct_lc.clone(), fee_close_lo.clone(), fee_close_hi.clone(), fee_auth_lc.clone()]);
    if variant.uses_sha256_state() {
        pre_sha_bytes.extend(lc_to_le_bytes(&mut b, &fee_acct_lc, 20, 4));
        pre_sha_bytes.extend(u49_to_le_bytes(&mut b, &fee_open_lo, &fee_open_hi));
        pre_sha_bytes.extend(lc_to_le_bytes(&mut b, &fee_auth_lc, 30, 4));
        post_sha_bytes.extend(lc_to_le_bytes(&mut b, &fee_acct_lc, 20, 4));
        post_sha_bytes.extend(u49_to_le_bytes(&mut b, &fee_close_lo, &fee_close_hi));
        post_sha_bytes.extend(lc_to_le_bytes(&mut b, &fee_auth_lc, 30, 4));
    }

    let (pre_acct_root, post_acct_root) = if variant.uses_sha256_state() {
        (
            hash_bytes_to_felts(
                &mut b,
                b"SHZ-AUCTION-02/acct-state-sha256/v2\0",
                &pre_sha_bytes,
                DOMAIN_ACCT_STATE,
            ),
            hash_bytes_to_felts(
                &mut b,
                b"SHZ-AUCTION-02/acct-state-sha256/v2\0",
                &post_sha_bytes,
                DOMAIN_ACCT_STATE,
            ),
        )
    } else {
        (
            poseidon2_24_sponge_r1cs(
                &mut b,
                DOMAIN_ACCT_STATE,
                SCHEMA_VERSION_V2,
                &pre_acct_felts,
                sparse_poseidon,
            ),
            poseidon2_24_sponge_r1cs(
                &mut b,
                DOMAIN_ACCT_STATE,
                SCHEMA_VERSION_V2,
                &post_acct_felts,
                sparse_poseidon,
            ),
        )
    };
    let c_accts = b.num_constraints() - c_start_accts;

    // -------------------------------------------------------------------------
    // Component 4: Linkage Between Fill Postings and Account Table
    //   - V1, V2, V4, V5: Carry-free sorted aggregation + 145-bit EF5 multiset checks (O(M))
    //   - V3: Direct O(M * A) unsorted indicator scan (controlled scaling failure!)
    // -------------------------------------------------------------------------
    let c_start_link = b.num_constraints();
    if variant.uses_direct_scan() {
        let mut match_sums = vec![Lc::zero(); direct_postings.len()];
        for j in 0..a_slots {
            let mut sum_dlo = Lc::zero();
            let mut sum_dhi = Lc::zero();
            let mut sum_clo = Lc::zero();
            let mut sum_chi = Lc::zero();
            for (p_idx, (p_aid, p_deb, p_cred)) in direct_postings.iter().enumerate() {
                let is_hit = is_zero_lc(&mut b, &p_aid.sub(&acct_id_lcs[j]));
                match_sums[p_idx] = match_sums[p_idx].add(&is_hit);
                sum_dlo = sum_dlo.add(&mul_lc(&mut b, &is_hit, &p_deb.lo));
                sum_dhi = sum_dhi.add(&mul_lc(&mut b, &is_hit, &p_deb.hi));
                sum_clo = sum_clo.add(&mul_lc(&mut b, &is_hit, &p_cred.lo));
                sum_chi = sum_chi.add(&mul_lc(&mut b, &is_hit, &p_cred.hi));
            }
            assert_lc_eq(&mut b, &sum_dlo, &acct_raw_debs[j].0);
            assert_lc_eq(&mut b, &sum_dhi, &acct_raw_debs[j].1);
            assert_lc_eq(&mut b, &sum_clo, &acct_raw_creds[j].0);
            assert_lc_eq(&mut b, &sum_chi, &acct_raw_creds[j].1);
        }
        for ms in &match_sums {
            assert_lc_eq(&mut b, ms, &Lc::from_u32(1));
        }
    } else {
        let n_post = 2 * m;
        let mut q_aids = Vec::with_capacity(n_post);
        let mut q_dlo = Vec::with_capacity(n_post);
        let mut q_dhi = Vec::with_capacity(n_post);
        let mut q_clo = Vec::with_capacity(n_post);
        let mut q_chi = Vec::with_capacity(n_post);
        let mut sorted_tuples: Vec<[Lc; 5]> = Vec::with_capacity(n_post);
        let mut sorted_commit_felts: Vec<Lc> = Vec::with_capacity(n_post * 5);

        for (k, &(aid, deb, cred)) in w.sorted_postings.iter().enumerate() {
            let aid_lc = alloc_lc(&mut b, F::from_u32(aid));
            let dlo = alloc_lc(&mut b, F::from_u32((deb & LIMB20_MASK) as u32));
            let dhi = alloc_lc(&mut b, F::from_u32(((deb >> 20) & LIMB20_MASK) as u32));
            let clo = alloc_lc(&mut b, F::from_u32((cred & LIMB20_MASK) as u32));
            let chi = alloc_lc(&mut b, F::from_u32(((cred >> 20) & LIMB20_MASK) as u32));
            if k > 0 {
                let prev_a: &Lc = &q_aids[k - 1];
                let diff_v = aid.wrapping_sub(prev_a.val.as_canonical_u32());
                let (gap, _) = alloc_range_checked_u30(&mut b, diff_v, 20);
                assert_lc_eq(&mut b, &aid_lc, &prev_a.add(&gap));
            }
            sorted_tuples.push([aid_lc.clone(), dlo.clone(), dhi.clone(), clo.clone(), chi.clone()]);
            sorted_commit_felts.extend_from_slice(&[aid_lc.clone(), dlo.clone(), dhi.clone(), clo.clone(), chi.clone()]);
            q_aids.push(aid_lc);
            q_dlo.push(dlo);
            q_dhi.push(dhi);
            q_clo.push(clo);
            q_chi.push(chi);
        }

        // Carry-free running sums along sorted `Q` (ONLY 4 mux constraints per posting = 8/fill!!)
        let mut same_as_prev: Vec<Lc> = Vec::with_capacity(n_post);
        let mut r_dlo = Vec::with_capacity(n_post);
        let mut r_dhi = Vec::with_capacity(n_post);
        let mut r_clo = Vec::with_capacity(n_post);
        let mut r_chi = Vec::with_capacity(n_post);
        for k in 0..n_post {
            if k == 0 {
                same_as_prev.push(Lc::zero());
                r_dlo.push(q_dlo[0].clone());
                r_dhi.push(q_dhi[0].clone());
                r_clo.push(q_clo[0].clone());
                r_chi.push(q_chi[0].clone());
            } else {
                let same = is_zero_lc(&mut b, &q_aids[k].sub(&q_aids[k - 1]));
                r_dlo.push(mux_lc(&mut b, &same, &r_dlo[k - 1].add(&q_dlo[k]), &q_dlo[k]));
                r_dhi.push(mux_lc(&mut b, &same, &r_dhi[k - 1].add(&q_dhi[k]), &q_dhi[k]));
                r_clo.push(mux_lc(&mut b, &same, &r_clo[k - 1].add(&q_clo[k]), &q_clo[k]));
                r_chi.push(mux_lc(&mut b, &same, &r_chi[k - 1].add(&q_chi[k]), &q_chi[k]));
                same_as_prev.push(same);
            }
        }

        // Emit run-summary multiset `T`
        let mut emitted_tuples: Vec<[Lc; 5]> = Vec::with_capacity(n_post);
        for k in 0..n_post {
            let is_end = if k + 1 == n_post {
                Lc::from_u32(1)
            } else {
                Lc::from_u32(1).sub(&same_as_prev[k + 1])
            };
            emitted_tuples.push([
                mul_lc(&mut b, &is_end, &q_aids[k]),
                mul_lc(&mut b, &is_end, &r_dlo[k]),
                mul_lc(&mut b, &is_end, &r_dhi[k]),
                mul_lc(&mut b, &is_end, &r_clo[k]),
                mul_lc(&mut b, &is_end, &r_chi[k]),
            ]);
        }

        // Commit BOTH sorted `Q` AND raw account debits BEFORE squeezing `gamma1` & `gamma2`!
        sorted_commit_felts.extend_from_slice(&acct_raw_deb_felts);
        let sorted_root = poseidon2_24_sponge_r1cs(
            &mut b,
            DOMAIN_SORTED_POSTINGS,
            SCHEMA_VERSION_V2,
            &sorted_commit_felts,
            sparse_poseidon,
        );
        let mut fs_input = Vec::with_capacity(32);
        fs_input.extend_from_slice(&oracle_hdr_digest);
        fs_input.extend_from_slice(&fills_root_felts);
        fs_input.extend_from_slice(&sorted_root);
        fs_input.extend_from_slice(&post_acct_root);
        let chal10 = poseidon2_24_sponge_10_r1cs(
            &mut b,
            DOMAIN_FS_CHALLENGE,
            SCHEMA_VERSION_V2,
            &fs_input,
            sparse_poseidon,
        );
        let gamma1: [Lc; 5] = std::array::from_fn(|i| chal10[i].clone());
        let gamma2: [Lc; 5] = std::array::from_fn(|i| chal10[5 + i].clone());

        assert_ef5_multiset_eq(&mut b, &gamma1, &unsorted_tuples, &sorted_tuples);
        assert_ef5_multiset_eq_zero_padded(&mut b, &gamma2, &emitted_tuples, &acct_delta_tuples);
    }
    let c_link = b.num_constraints() - c_start_link;

    // -------------------------------------------------------------------------
    // Component 6: Derived Settlement Commitment & 1-Block Bitcoin-Facing SHA-256 Commitment
    // -------------------------------------------------------------------------
    let c_start_settle = b.num_constraints();
    let mut alloc_msg = Vec::with_capacity(42);
    alloc_msg.extend_from_slice(&oracle_hdr_digest);
    alloc_msg.extend_from_slice(&fills_root_felts);
    alloc_msg.extend_from_slice(&pre_acct_root);
    alloc_msg.extend_from_slice(&post_acct_root);
    alloc_msg.extend_from_slice(&[
        shard_idx_lc.clone(),
        start_fid_lc.clone(),
        end_fid_lc.clone(),
        tot_coll_lo.clone(),
        tot_coll_hi.clone(),
        tot_pay_lo.clone(),
        tot_pay_hi.clone(),
        tot_fee_lo.clone(),
        tot_fee_hi.clone(),
    ]);
    let settlement_alloc_root = poseidon2_24_sponge_r1cs(
        &mut b,
        DOMAIN_SETTLE_ALLOC,
        SCHEMA_VERSION_V2,
        &alloc_msg,
        sparse_poseidon,
    );

    let btc_sha_commit_bytes_opt: Option<[u8; 32]> = if variant.emits_btc_sha256_commit() {
        let mut bridge_in = Vec::with_capacity(16);
        bridge_in.extend_from_slice(&oracle_hdr_digest);
        bridge_in.extend_from_slice(&settlement_alloc_root);
        let btc_pre_felts = poseidon2_24_sponge_r1cs(
            &mut b,
            DOMAIN_BTC_PREIMAGE,
            SCHEMA_VERSION_V2,
            &bridge_in,
            sparse_poseidon,
        );

        let (btc_digest, expected_btc) = if matches!(variant, LedgerVariant::V5LnmJournalBridge) {
            // Canonical 276B LNMJNL01 header ingested & cryptographically bound inside R1CS!
            let j_bytes_raw: [u8; 276] = if let Some(ref ov) = w.override_lnm_journal_276b {
                ov.clone().try_into().map_err(|_| "override_lnm_journal_276b must be 276 bytes".to_owned())?
            } else {
                crate::equivalence_audit::build_canonical_lnmjnl01_for_ledger(w)
            };
            let j_bytes = b.input_bytes(&j_bytes_raw);
            // 1. Canonical 8B magic "LNMJNL01"
            b.constant_equal(&j_bytes[0..8], b"LNMJNL01");
            // 2. Helper binding 8 LE journal bytes (64-bit u64) to (lo20, hi20) clearing ledger wires + upper 24 zero bits
            let bind_u64_le_to_limbs20 = |b: &mut Builder, jb: &[crate::r1cs::Byte], lo: &Lc, hi: &Lc| {
                let mut bits = Vec::with_capacity(64);
                for byte in jb {
                    bits.extend_from_slice(byte);
                }
                let mut lo_expr = Vec::with_capacity(22);
                for i in 0..20 {
                    if let Some(t) = bits[i].term(F::from_u32(1u32 << i)) {
                        lo_expr.push(t);
                    }
                }
                for &(col, coeff) in &lo.terms {
                    lo_expr.push((col, -coeff));
                }
                b.linear_zero_raw(lo_expr);
                let mut hi_expr = Vec::with_capacity(22);
                for i in 0..20 {
                    if let Some(t) = bits[20 + i].term(F::from_u32(1u32 << i)) {
                        hi_expr.push(t);
                    }
                }
                for &(col, coeff) in &hi.terms {
                    hi_expr.push((col, -coeff));
                }
                b.linear_zero_raw(hi_expr);
                for bit in &bits[40..64] {
                    b.equal(*bit, crate::r1cs::Bit::constant(false));
                }
            };
            // 3. Bind epoch (bytes 40..48), row_count (bytes 88..92), and cumulative (coll, pay, fee) (bytes 252..276)
            {
                let mut ep_bits = Vec::with_capacity(64);
                for byte in &j_bytes[40..48] {
                    ep_bits.extend_from_slice(byte);
                }
                let mut ep_expr = Vec::with_capacity(32);
                for i in 0..30 {
                    if let Some(t) = ep_bits[i].term(F::from_u32(1u32 << i)) {
                        ep_expr.push(t);
                    }
                }
                for &(col, coeff) in &epoch_id_lc.terms {
                    ep_expr.push((col, -coeff));
                }
                b.linear_zero_raw(ep_expr);
                for bit in &ep_bits[30..64] {
                    b.equal(*bit, crate::r1cs::Bit::constant(false));
                }
            }
            b.constant_equal(&j_bytes[88..92], &(w.fills.len() as u32).to_le_bytes());
            bind_u64_le_to_limbs20(&mut b, &j_bytes[252..260], &tot_coll_lo, &tot_coll_hi);
            bind_u64_le_to_limbs20(&mut b, &j_bytes[260..268], &tot_pay_lo, &tot_pay_hi);
            bind_u64_le_to_limbs20(&mut b, &j_bytes[268..276], &tot_fee_lo, &tot_fee_hi);

            // 4. Canonical 5-block SHA256(journal_276b) folded into public Bitcoin-facing commitment
            let lnm_j_sha = b.sha256(&j_bytes);
            let lnm_j_sha_native: [u8; 32] = Sha256::digest(&j_bytes_raw).into();
            let mut btc_msg = Builder::constant_bytes(b"SHZ03JNL");
            for x in &btc_pre_felts {
                btc_msg.extend_from_slice(&canonical_field_to_le_bytes(&mut b, x));
            }
            btc_msg.extend_from_slice(&lnm_j_sha);
            let dig = b.sha256(&btc_msg);

            let mut h = Sha256::new();
            h.update(b"SHZ03JNL");
            for x in &btc_pre_felts {
                h.update(x.val.as_canonical_u32().to_le_bytes());
            }
            h.update(&lnm_j_sha_native);
            let exp: [u8; 32] = if let Some(ref ov) = w.override_btc_commit_hex {
                let raw = hex::decode(ov).map_err(|e| format!("override hex: {e}"))?;
                raw.try_into().map_err(|_| "override must be 32 bytes")?
            } else {
                h.finalize().into()
            };
            (dig, exp)
        } else {
            let mut btc_msg = Builder::constant_bytes(b"SHZ02BTC");
            for x in &btc_pre_felts {
                btc_msg.extend_from_slice(&canonical_field_to_le_bytes(&mut b, x));
            }
            let dig = b.sha256(&btc_msg);

            let mut h = Sha256::new();
            h.update(b"SHZ02BTC");
            for x in &btc_pre_felts {
                h.update(x.val.as_canonical_u32().to_le_bytes());
            }
            let exp: [u8; 32] = if let Some(ref ov) = w.override_btc_commit_hex {
                let raw = hex::decode(ov).map_err(|e| format!("override hex: {e}"))?;
                raw.try_into().map_err(|_| "override must be 32 bytes")?
            } else {
                h.finalize().into()
            };
            (dig, exp)
        };
        b.bind_public_bytes(&btc_digest, &expected_btc);

        // SHZ-AUCTION-03 V6: Real in-circuit BIP-340 Oracle Attestation + FROST Vault Aggregate Auth!
        if matches!(variant, LedgerVariant::V6P2SortedBtcBip340) {
            let (ora_sk, ora_pk) = shz03_synth_oracle_keypair();
            let (fr_sk, fr_pk) = shz03_synth_frost_vault_keypair();
            // 1-block SHA-256 oracle attestation message derived directly from in-circuit oracle_hdr_digest
            let mut ora_msg = Builder::constant_bytes(b"SHZ03ORA");
            for x in &oracle_hdr_digest {
                ora_msg.extend_from_slice(&canonical_field_to_le_bytes(&mut b, x));
            }
            let ora_digest_b = b.sha256(&ora_msg);
            let mut ho = Sha256::new();
            ho.update(b"SHZ03ORA");
            for x in &oracle_hdr_digest {
                ho.update(x.val.as_canonical_u32().to_le_bytes());
            }
            let ora_digest_native: [u8; 32] = ho.finalize().into();

            let aux_o: [u8; 32] = Sha256::digest(b"SHZ-AUCTION-03/aux-oracle/v1").into();
            let aux_f: [u8; 32] = Sha256::digest(b"SHZ-AUCTION-03/aux-frost/v1").into();
            let ora_sig: [u8; 64] = if let Some(ref ov) = w.override_oracle_sig64 {
                ov.clone().try_into().map_err(|_| "override_oracle_sig64 must be 64 bytes".to_owned())?
            } else {
                crate::bip340_r1cs::bip340_sign(&ora_digest_native, &ora_sk, &aux_o)
                    .ok_or("oracle bip340_sign failed")?
            };
            let fr_sig: [u8; 64] = if let Some(ref ov) = w.override_frost_sig64 {
                ov.clone().try_into().map_err(|_| "override_frost_sig64 must be 64 bytes".to_owned())?
            } else {
                crate::bip340_r1cs::bip340_sign(&expected_btc, &fr_sk, &aux_f)
                    .ok_or("frost bip340_sign failed")?
            };
            crate::bip340_r1cs::bip340_verify_pinned_r1cs(&mut b, &ora_pk, &ora_digest_b, &ora_sig)?;
            crate::bip340_r1cs::bip340_verify_pinned_r1cs(&mut b, &fr_pk, &btc_digest, &fr_sig)?;
        }

        Some(expected_btc)
    } else {
        None
    };

    for x in &oracle_hdr_digest {
        bind_public_lc(&mut b, x, x.val);
    }
    for x in &fills_root_felts {
        bind_public_lc(&mut b, x, x.val);
    }
    for x in &pre_acct_root {
        bind_public_lc(&mut b, x, x.val);
    }
    for x in &post_acct_root {
        bind_public_lc(&mut b, x, x.val);
    }
    for x in &settlement_alloc_root {
        bind_public_lc(&mut b, x, x.val);
    }
    bind_public_lc(&mut b, &epoch_id_lc, F::from_u32(w.epoch_id));
    bind_public_lc(&mut b, &shard_idx_lc, F::from_u32(w.shard_index));
    bind_public_lc(&mut b, &start_fid_lc, F::from_u32(w.start_fill_id as u32));
    bind_public_lc(&mut b, &end_fid_lc, F::from_u32(w.end_fill_id as u32));
    bind_public_lc(&mut b, &fee_acct_lc, F::from_u32(w.fee_account_id));

    let calc_coll = (tot_coll_lo.val.as_canonical_u32() as u64) + ((tot_coll_hi.val.as_canonical_u32() as u64) << 20);
    let calc_pay = (tot_pay_lo.val.as_canonical_u32() as u64) + ((tot_pay_hi.val.as_canonical_u32() as u64) << 20);
    let calc_fee = (tot_fee_lo.val.as_canonical_u32() as u64) + ((tot_fee_hi.val.as_canonical_u32() as u64) << 20);
    let pub_coll = w.override_total_collateral.unwrap_or(calc_coll);
    let pub_pay = w.override_total_payout.unwrap_or(calc_pay);
    let pub_fee = w.override_total_fee.unwrap_or(calc_fee);
    bind_public_lc(&mut b, &tot_coll_lo, F::from_u32((pub_coll & LIMB20_MASK) as u32));
    bind_public_lc(&mut b, &tot_coll_hi, F::from_u32(((pub_coll >> 20) & ((1 << 29) - 1)) as u32));
    bind_public_lc(&mut b, &tot_pay_lo, F::from_u32((pub_pay & LIMB20_MASK) as u32));
    bind_public_lc(&mut b, &tot_pay_hi, F::from_u32(((pub_pay >> 20) & ((1 << 29) - 1)) as u32));
    bind_public_lc(&mut b, &tot_fee_lo, F::from_u32((pub_fee & LIMB20_MASK) as u32));
    bind_public_lc(&mut b, &tot_fee_hi, F::from_u32(((pub_fee >> 20) & ((1 << 29) - 1)) as u32));

    let flip_wire = settlement_alloc_root[0].first_wire().unwrap_or(0);
    let c_settle = b.num_constraints() - c_start_settle;

    let (shape, witness, public) = b.finish();
    let nnz_a = shape.a.entries.len();
    let nnz_b = shape.b.entries.len();
    let nnz_c = shape.c.entries.len();
    let max_nnz = nnz_a.max(nnz_b).max(nnz_c);
    let breakdown = ComponentBreakdown {
        variant: variant.kind_str().to_owned(),
        relation_id: variant.relation_id().to_owned(),
        fills: m,
        account_slots: a_slots,
        sparse_poseidon,
        oracle_header: c_oracle,
        fill_validity_and_dlc_payoff: c_fills,
        fill_transcript_hashing: c_fhash,
        multiset_and_sorting: c_link,
        account_state_and_margin_checks: c_accts,
        settlement_allocation_and_btc_commit: c_settle,
        total_constraints: shape.num_cons,
        constraints_per_fill: (shape.num_cons as f64) / (m as f64),
        witness_variables: shape.num_vars,
        public_inputs: shape.num_io,
        nnz_a,
        nnz_b,
        nnz_c,
        max_nnz,
        padded_cons_pow2: shape.num_cons.next_power_of_two(),
        padded_vars_pow2: shape.num_vars.max(shape.num_io + 1).next_power_of_two(),
    };
    let pub_summary = json!({
        "oracle_hdr_felts": oracle_hdr_digest.iter().map(|x| x.val.as_canonical_u32()).collect::<Vec<_>>(),
        "fills_root_felts": fills_root_felts.iter().map(|x| x.val.as_canonical_u32()).collect::<Vec<_>>(),
        "pre_acct_root_felts": pre_acct_root.iter().map(|x| x.val.as_canonical_u32()).collect::<Vec<_>>(),
        "post_acct_root_felts": post_acct_root.iter().map(|x| x.val.as_canonical_u32()).collect::<Vec<_>>(),
        "settlement_alloc_root_felts": settlement_alloc_root.iter().map(|x| x.val.as_canonical_u32()).collect::<Vec<_>>(),
        "btc_sha256_settlement_commit_hex": btc_sha_commit_bytes_opt.map(hex::encode),
        "epoch_id": w.epoch_id,
        "shard_index": w.shard_index,
        "start_fill_id": w.start_fill_id,
        "end_fill_id": w.end_fill_id,
        "fee_account_id": w.fee_account_id,
        "totals_sats": [pub_coll, pub_pay, pub_fee],
    });
    Ok((shape, witness, public, flip_wire, breakdown, pub_summary))
}

// =============================================================================
// GATE D: Bounded Recursive WHIR Verifier Feasibility Circuit
// =============================================================================

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RecursiveFeasibilityBreakdown {
    pub relation_id: String,
    pub bounded_merkle_queries: usize,
    pub merkle_depth: usize,
    pub sumcheck_rounds_checked: usize,
    pub child_statements_bound: usize,
    pub child_statement_and_vk_cons: usize,
    pub per_merkle_opening_cons: usize,
    pub per_leaf_hash_cons: usize,
    pub per_sumcheck_and_fold_cons: usize,
    pub bounded_probe_total_cons: usize,
    pub bounded_probe_padded_pow2: usize,
    pub full_r2p24_merkle_steps_required: usize,
    pub full_r2p24_leaf_hashes_required: usize,
    pub full_r2p24_estimated_1child_cons: usize,
    pub full_r2p24_estimated_1child_pow2: usize,
    pub full_r2p24_estimated_2to1_cons: usize,
    pub full_r2p24_estimated_2to1_pow2: usize,
    pub fits_6gib_rss_envelope_for_full_r2p24_recursion: bool,
}

pub fn synth_whir_recursive_probe_v1(
    num_queries: usize,
    merkle_depth: usize,
    sumcheck_rounds: usize,
    sparse_poseidon: bool,
) -> Result<(R1csShape<F>, R1csWitness<F>, Vec<F>, usize, RecursiveFeasibilityBreakdown), String> {
    let mut b = Builder::default();

    let c0 = b.num_constraints();
    let vk_digest: [Lc; 8] = std::array::from_fn(|i| alloc_lc(&mut b, F::from_u32(0x1100 + i as u32)));
    let oracle_hdr: [Lc; 8] = std::array::from_fn(|i| alloc_lc(&mut b, F::from_u32(0x2200 + i as u32)));
    let pre_root_0: [Lc; 8] = std::array::from_fn(|i| alloc_lc(&mut b, F::from_u32(0x3300 + i as u32)));
    let mid_root: [Lc; 8] = std::array::from_fn(|i| alloc_lc(&mut b, F::from_u32(0x4400 + i as u32)));
    let post_root_1: [Lc; 8] = std::array::from_fn(|i| alloc_lc(&mut b, F::from_u32(0x5500 + i as u32)));

    let (c0_start_fid, _) = alloc_range_checked_u30(&mut b, 1, 28);
    let (c0_end_fid, _) = alloc_range_checked_u30(&mut b, 512, 28);
    let (c1_start_fid, _) = alloc_range_checked_u30(&mut b, 513, 28);
    let (c1_end_fid, _) = alloc_range_checked_u30(&mut b, 1024, 28);
    let (fid_gap, _) = alloc_range_checked_u30(&mut b, 0, 28);
    assert_lc_eq(&mut b, &c1_start_fid, &c0_end_fid.add(&fid_gap).add_const(F::ONE));

    let mut stmt0 = Vec::with_capacity(34);
    stmt0.extend_from_slice(&vk_digest);
    stmt0.extend_from_slice(&oracle_hdr);
    stmt0.extend_from_slice(&pre_root_0);
    stmt0.extend_from_slice(&mid_root);
    stmt0.push(c0_start_fid.clone());
    stmt0.push(c0_end_fid.clone());
    let child0_hash = poseidon2_24_sponge_r1cs(&mut b, DOMAIN_REC_PROBE_VK, SCHEMA_VERSION_V2, &stmt0, sparse_poseidon);

    let mut stmt1 = Vec::with_capacity(34);
    stmt1.extend_from_slice(&vk_digest);
    stmt1.extend_from_slice(&oracle_hdr);
    stmt1.extend_from_slice(&mid_root);
    stmt1.extend_from_slice(&post_root_1);
    stmt1.push(c1_start_fid.clone());
    stmt1.push(c1_end_fid.clone());
    let child1_hash = poseidon2_24_sponge_r1cs(&mut b, DOMAIN_REC_PROBE_VK, SCHEMA_VERSION_V2, &stmt1, sparse_poseidon);
    let child_stmt_cons = b.num_constraints() - c0;

    let mut per_leaf_cons = 0usize;
    let mut per_merkle_cons = 0usize;
    let mut last_root = child0_hash.clone();
    for q in 0..num_queries {
        let cl0 = b.num_constraints();
        let leaf_row: [Lc; 16] = std::array::from_fn(|i| {
            alloc_lc(&mut b, F::from_u32(100 + (q as u32) * 31 + i as u32))
        });
        let mut cur = poseidon2_24_sponge_r1cs(&mut b, 0x7777, 1, &leaf_row, sparse_poseidon);
        let cl_end = b.num_constraints();
        if q == 0 {
            per_leaf_cons = cl_end - cl0;
        }
        let cm0 = b.num_constraints();
        for lvl in 0..merkle_depth {
            let dir = alloc_bool_lc(&mut b, ((q + lvl) & 1) == 1);
            let sib: [Lc; 8] = std::array::from_fn(|i| {
                alloc_lc(&mut b, F::from_u32(9000 + (lvl as u32) * 17 + i as u32))
            });
            let left: [Lc; 8] = std::array::from_fn(|i| mux_lc(&mut b, &dir, &sib[i], &cur[i]));
            let right: [Lc; 8] = std::array::from_fn(|i| mux_lc(&mut b, &dir, &cur[i], &sib[i]));
            cur = poseidon2_16_compress_r1cs(&mut b, &left, &right, sparse_poseidon);
        }
        let cm_end = b.num_constraints();
        if q == 0 {
            per_merkle_cons = cm_end - cm0;
        }
        last_root = cur;
    }

    let cs0 = b.num_constraints();
    let mut claim: [Lc; 5] = std::array::from_fn(|i| alloc_lc(&mut b, F::from_u32(55 + i as u32)));
    for r in 0..sumcheck_rounds {
        let c0_ef: [Lc; 5] = std::array::from_fn(|i| alloc_lc(&mut b, F::from_u32(11 + (r as u32) + i as u32)));
        let c1_ef: [Lc; 5] = std::array::from_fn(|i| alloc_lc(&mut b, F::from_u32(23 + (r as u32) + i as u32)));
        let c2_ef: [Lc; 5] = std::array::from_fn(|i| {
            let v = claim[i].val - c0_ef[i].val.double() - c1_ef[i].val;
            alloc_lc(&mut b, v)
        });
        for i in 0..5 {
            assert_lc_eq(&mut b, &c0_ef[i].scale(F::TWO).add(&c1_ef[i]).add(&c2_ef[i]), &claim[i]);
        }
        let chal_r: [Lc; 5] = std::array::from_fn(|i| alloc_lc(&mut b, F::from_u32(77 + (r as u32) * 3 + i as u32)));
        let c2_r = ef5_mul_r1cs(&mut b, &c2_ef, &chal_r);
        let c1_plus = std::array::from_fn(|i| c1_ef[i].add(&c2_r[i]));
        let tail = ef5_mul_r1cs(&mut b, &c1_plus, &chal_r);
        claim = std::array::from_fn(|i| materialize_lc(&mut b, &c0_ef[i].add(&tail[i])));
    }
    let pow_hi = alloc_range_checked_u30(&mut b, 5, 7).0;
    let _ = materialize_lc(&mut b, &pow_hi.scale(F::from_u32(1 << 24)));
    let per_sumcheck_cons = (b.num_constraints() - cs0) / sumcheck_rounds.max(1);

    let mut final_msg = Vec::with_capacity(34);
    final_msg.extend_from_slice(&vk_digest);
    final_msg.extend_from_slice(&child0_hash);
    final_msg.extend_from_slice(&child1_hash);
    final_msg.extend_from_slice(&last_root);
    final_msg.extend_from_slice(&claim);
    let outer_digest = poseidon2_24_sponge_r1cs(&mut b, DOMAIN_EPOCH_MERGER, SCHEMA_VERSION_V2, &final_msg, sparse_poseidon);
    for x in &vk_digest {
        bind_public_lc(&mut b, x, x.val);
    }
    for x in &oracle_hdr {
        bind_public_lc(&mut b, x, x.val);
    }
    for x in &pre_root_0 {
        bind_public_lc(&mut b, x, x.val);
    }
    for x in &post_root_1 {
        bind_public_lc(&mut b, x, x.val);
    }
    for x in &outer_digest {
        bind_public_lc(&mut b, x, x.val);
    }
    let flip_wire = outer_digest[0].first_wire().unwrap_or(0);
    let (shape, witness, public) = b.finish();

    let per_single_merkle_level = per_merkle_cons / merkle_depth.max(1);
    let full_merkle_steps = 17_411usize;
    let full_leaf_hashes = 1_092usize;
    let full_1child = child_stmt_cons
        + full_merkle_steps * per_single_merkle_level
        + full_leaf_hashes * per_leaf_cons * 2
        + 80 * per_sumcheck_cons
        + 600 * (if sparse_poseidon { 348 } else { 296 });
    let full_2to1 = 2 * full_1child;

    let info = RecursiveFeasibilityBreakdown {
        relation_id: REL_WHIR_REC_PROBE_V1_ID.to_owned(),
        bounded_merkle_queries: num_queries,
        merkle_depth,
        sumcheck_rounds_checked: sumcheck_rounds,
        child_statements_bound: 2,
        child_statement_and_vk_cons: child_stmt_cons,
        per_merkle_opening_cons: per_merkle_cons,
        per_leaf_hash_cons: per_leaf_cons,
        per_sumcheck_and_fold_cons: per_sumcheck_cons,
        bounded_probe_total_cons: shape.num_cons,
        bounded_probe_padded_pow2: shape.num_cons.next_power_of_two(),
        full_r2p24_merkle_steps_required: full_merkle_steps,
        full_r2p24_leaf_hashes_required: full_leaf_hashes,
        full_r2p24_estimated_1child_cons: full_1child,
        full_r2p24_estimated_1child_pow2: full_1child.next_power_of_two(),
        full_r2p24_estimated_2to1_cons: full_2to1,
        full_r2p24_estimated_2to1_pow2: full_2to1.next_power_of_two(),
        fits_6gib_rss_envelope_for_full_r2p24_recursion: false,
    };
    Ok((shape, witness, public, flip_wire, info))
}

// =============================================================================
// Proving & Isolated Pure-CPU Cold Verification Drivers for SHZ-AUCTION-02
// =============================================================================

/// Decode verified public field elements of any SHZ-AUCTION-02 clearing ledger variant back into
/// canonical structured statement commitments (`oracle_hdr_felts`, `pre_acct_root_felts`,
/// `post_acct_root_felts`, `btc_sha256_settlement_commit_hex`, shard bounds, and totals).
pub fn decode_v2_ledger_public_inputs(public: &[F], variant: LedgerVariant) -> Result<Value, String> {
    let mut off = 0usize;
    let btc_hex = if variant.emits_btc_sha256_commit() {
        if public.len() != 32 + 51 {
            return Err(format!(
                "{} public input length {} != expected {}",
                variant.kind_str(),
                public.len(),
                32 + 51
            ));
        }
        let mut bytes = [0u8; 32];
        for (bi, slot) in bytes.iter_mut().enumerate() {
            let v = public[bi].as_canonical_u32();
            if v > 255 {
                return Err(format!("non-byte value {v} in public btc_sha256_commit"));
            }
            *slot = v as u8;
        }
        off = 32;
        Some(hex::encode(bytes))
    } else {
        if public.len() != 51 {
            return Err(format!(
                "{} public input length {} != expected 51",
                variant.kind_str(),
                public.len()
            ));
        }
        None
    };

    let take8 = |o: &mut usize| -> Vec<u32> {
        let s = public[*o..*o + 8]
            .iter()
            .map(|x| x.as_canonical_u32())
            .collect();
        *o += 8;
        s
    };
    let oracle_hdr = take8(&mut off);
    let fills_root = take8(&mut off);
    let pre_acct = take8(&mut off);
    let post_acct = take8(&mut off);
    let settle_alloc = take8(&mut off);
    let epoch_id = public[off].as_canonical_u32();
    let shard_index = public[off + 1].as_canonical_u32();
    let start_fill_id = public[off + 2].as_canonical_u32() as u64;
    let end_fill_id = public[off + 3].as_canonical_u32() as u64;
    let fee_account_id = public[off + 4].as_canonical_u32();
    off += 5;
    let comb = |lo: F, hi: F| -> u64 {
        (lo.as_canonical_u32() as u64) + ((hi.as_canonical_u32() as u64) << 20)
    };
    let tot_coll = comb(public[off], public[off + 1]);
    let tot_pay = comb(public[off + 2], public[off + 3]);
    let tot_fee = comb(public[off + 4], public[off + 5]);

    Ok(json!({
        "oracle_hdr_felts": oracle_hdr,
        "fills_root_felts": fills_root,
        "pre_acct_root_felts": pre_acct,
        "post_acct_root_felts": post_acct,
        "settlement_alloc_root_felts": settle_alloc,
        "btc_sha256_settlement_commit_hex": btc_hex,
        "epoch_id": epoch_id,
        "shard_index": shard_index,
        "start_fill_id": start_fill_id,
        "end_fill_id": end_fill_id,
        "fee_account_id": fee_account_id,
        "totals_sats": [tot_coll, tot_pay, tot_fee],
    }))
}

#[allow(clippy::too_many_arguments)]
pub fn prove_clearing_ledger_v2(
    variant: LedgerVariant,
    workload: &AuctionProofWorkloadJson,
    start: usize,
    end: usize,
    epoch_id: u32,
    shard_index: u32,
    acct_slots_override: Option<usize>,
    sparse_poseidon: bool,
    out_dir: &Path,
    profile: WhirProfile,
    key_cache_dir: Option<&Path>,
    backend: ProverBackend,
) -> Result<Value, String> {
    let ledger_w = build_cleared_ledger_witness(
        workload,
        start,
        end,
        epoch_id,
        shard_index,
        DEFAULT_FEE_ACCOUNT_ID,
        acct_slots_override,
    )?;
    prove_clearing_ledger_v2_witness(
        variant,
        &workload.workload_id,
        &workload.regime,
        start,
        end,
        &ledger_w,
        sparse_poseidon,
        out_dir,
        profile,
        key_cache_dir,
        backend,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn prove_clearing_ledger_v2_witness(
    variant: LedgerVariant,
    workload_id: &str,
    regime: &str,
    start: usize,
    end: usize,
    ledger_w: &ClearedLedgerWitness,
    sparse_poseidon: bool,
    out_dir: &Path,
    profile: WhirProfile,
    key_cache_dir: Option<&Path>,
    backend: ProverBackend,
) -> Result<Value, String> {
    let t_total = Instant::now();
    let t_synth = Instant::now();
    let (shape, witness, public, flip_wire, breakdown, pub_summary) =
        synth_clearing_ledger_v2(variant, ledger_w, sparse_poseidon)?;
    validate_satisfaction(&shape, &witness, &public)
        .map_err(|e| format!("{} R1CS satisfaction failed: {e:?}", variant.kind_str()))?;
    let synth_s = t_synth.elapsed().as_secs_f64();

    let mut bad_w = witness.clone();
    bad_w.w[flip_wire] += F::ONE;
    if validate_satisfaction(&shape, &bad_w, &public).is_ok() {
        return Err(format!(
            "mutated {} witness unexpectedly satisfied R1CS",
            variant.kind_str()
        ));
    }
    drop(bad_w);

    let cfg = spark_config_for_profile(&shape, profile)?;
    let cache_tag = format!(
        "shz02_{}_m{}_a{}_sp{}_{}",
        variant.kind_str(),
        breakdown.fills,
        breakdown.account_slots,
        sparse_poseidon as u8,
        profile.cache_tag_suffix()
    );
    let (pk, vk, setup_s, cache_hit, vk_cache_path, gpu_hydration) =
        load_or_setup_active_keys_pub(&shape, &cfg, &cache_tag, key_cache_dir, backend)?;
    drop(shape);

    let t_prove = Instant::now();
    let (proof, gpu_telemetry) = pk.prove(witness, public.clone())?;
    let prove_s = t_prove.elapsed().as_secs_f64();
    drop(pk);

    let t_ver = Instant::now();
    vk.verify(&public, &proof)
        .map_err(|e| format!("{} native verify failed: {e:?}", variant.kind_str()))?;
    let verify_s = t_ver.elapsed().as_secs_f64();

    let mut bad_pub = public.clone();
    bad_pub[0] += F::ONE;
    if vk.verify(&bad_pub, &proof).is_ok() {
        return Err(format!(
            "mutated {} public input unexpectedly verified",
            variant.kind_str()
        ));
    }

    let proof_bytes = bincode::serialize(&proof).map_err(|e| format!("ser proof: {e}"))?;
    let vk_bytes = bincode::serialize(&vk).map_err(|e| format!("ser vk: {e}"))?;
    let vk_sha = sha256_hex(&vk_bytes);
    let vk_len = vk_bytes.len();
    let pub_bytes = bincode::serialize(&public).map_err(|e| format!("ser pub: {e}"))?;
    let compact_vk = export_compact_vk_json(&vk, &vk_sha, vk_len)?;

    fs::create_dir_all(out_dir).map_err(|e| format!("mkdir: {e}"))?;
    fs::write(out_dir.join("spark_proof.bin"), &proof_bytes).map_err(|e| format!("write proof: {e}"))?;
    fs::write(out_dir.join("public_inputs.bin"), &pub_bytes).map_err(|e| format!("write pub: {e}"))?;
    fs::write(
        out_dir.join("spark_vk_compact.json"),
        serde_json::to_string_pretty(&compact_vk).unwrap(),
    )
    .map_err(|e| format!("write compact vk: {e}"))?;
    let vk_file = if let Some(p) = vk_cache_path {
        p
    } else {
        let p = out_dir.join("spark_vk.bin");
        let mut bw = BufWriter::new(File::create(&p).map_err(|e| format!("create vk: {e}"))?);
        bincode::serialize_into(&mut bw, &vk).map_err(|e| format!("ser vk: {e}"))?;
        p
    };
    drop(vk_bytes);

    let receipt = json!({
        "schema": "shz-auction-02/ledger-proof-receipt/v2",
        "ok": true,
        "variant": variant.kind_str(),
        "relation_id": variant.relation_id(),
        "experimental_relation": true,
        "equivalent_to_shz_v2_600b_transcript": false,
        "workload_id": workload_id,
        "regime": regime,
        "fills_covered": breakdown.fills,
        "start_row": start,
        "end_row": end,
        "whir_profile": profile.as_str(),
        "soundness_assumption": profile.soundness_assumption_name(),
        "backend": backend.as_str(),
        "vram_cap_mib": backend.vram_cap_mib(),
        "component_breakdown": breakdown,
        "public_summary": pub_summary,
        "key_cache_schema": KEY_CACHE_SCHEMA_VERSION,
        "key_cache_tag": cache_tag,
        "key_cache_hit": cache_hit,
        "proof_bytes": proof_bytes.len(),
        "proof_bytes_per_fill": (proof_bytes.len() as f64) / (breakdown.fills as f64),
        "proof_sha256": sha256_hex(&proof_bytes),
        "public_inputs_sha256": sha256_hex(&pub_bytes),
        "vk_sha256": vk_sha,
        "vk_bytes": vk_len,
        "vk_bin_path": vk_file.to_string_lossy(),
        "peak_rss_bytes": peak_rss_bytes(),
        "gpu_hydration": gpu_hydration,
        "gpu_telemetry": gpu_telemetry,
        "timing_seconds": {
            "synthesis": synth_s,
            "setup": setup_s,
            "prove": prove_s,
            "native_verify": verify_s,
            "total": t_total.elapsed().as_secs_f64(),
        },
        "capabilities": {
            "native_verification": true,
            "circuit_verification": false,
            "garbled_verification": false,
            "bitcoin_enforcement": false,
            "production_ready": false,
            "funded_verdict_binding": false,
        }
    });
    fs::write(
        out_dir.join("receipt.json"),
        serde_json::to_string_pretty(&receipt).unwrap(),
    )
    .map_err(|e| format!("write receipt: {e}"))?;
    Ok(receipt)
}

pub fn prove_whir_recursive_probe_v1(
    num_queries: usize,
    merkle_depth: usize,
    sumcheck_rounds: usize,
    sparse_poseidon: bool,
    out_dir: &Path,
    profile: WhirProfile,
    key_cache_dir: Option<&Path>,
    backend: ProverBackend,
) -> Result<Value, String> {
    let t_total = Instant::now();
    let t_synth = Instant::now();
    let (shape, witness, public, flip_wire, info) =
        synth_whir_recursive_probe_v1(num_queries, merkle_depth, sumcheck_rounds, sparse_poseidon)?;
    validate_satisfaction(&shape, &witness, &public)
        .map_err(|e| format!("recursive probe R1CS satisfaction failed: {e:?}"))?;
    let synth_s = t_synth.elapsed().as_secs_f64();

    let mut bad_w = witness.clone();
    bad_w.w[flip_wire] += F::ONE;
    if validate_satisfaction(&shape, &bad_w, &public).is_ok() {
        return Err("mutated recursive probe witness unexpectedly satisfied".into());
    }
    drop(bad_w);

    let cfg = spark_config_for_profile(&shape, profile)?;
    let cache_tag = format!(
        "shz02_recprobe_q{num_queries}_d{merkle_depth}_r{sumcheck_rounds}_{}",
        profile.cache_tag_suffix()
    );
    let (pk, vk, setup_s, cache_hit, vk_cache_path, gpu_hydration) =
        load_or_setup_active_keys_pub(&shape, &cfg, &cache_tag, key_cache_dir, backend)?;
    drop(shape);

    let t_prove = Instant::now();
    let (proof, gpu_telemetry) = pk.prove(witness, public.clone())?;
    let prove_s = t_prove.elapsed().as_secs_f64();
    drop(pk);

    let t_ver = Instant::now();
    vk.verify(&public, &proof)
        .map_err(|e| format!("recursive probe native verify failed: {e:?}"))?;
    let verify_s = t_ver.elapsed().as_secs_f64();

    let proof_bytes = bincode::serialize(&proof).map_err(|e| format!("ser proof: {e}"))?;
    let vk_bytes = bincode::serialize(&vk).map_err(|e| format!("ser vk: {e}"))?;
    let vk_sha = sha256_hex(&vk_bytes);
    let vk_len = vk_bytes.len();
    let pub_bytes = bincode::serialize(&public).map_err(|e| format!("ser pub: {e}"))?;
    let compact_vk = export_compact_vk_json(&vk, &vk_sha, vk_len)?;

    fs::create_dir_all(out_dir).map_err(|e| format!("mkdir: {e}"))?;
    fs::write(out_dir.join("spark_proof.bin"), &proof_bytes).map_err(|e| format!("write proof: {e}"))?;
    fs::write(out_dir.join("public_inputs.bin"), &pub_bytes).map_err(|e| format!("write pub: {e}"))?;
    fs::write(
        out_dir.join("spark_vk_compact.json"),
        serde_json::to_string_pretty(&compact_vk).unwrap(),
    )
    .map_err(|e| format!("write compact vk: {e}"))?;
    let vk_file = if let Some(p) = vk_cache_path {
        p
    } else {
        let p = out_dir.join("spark_vk.bin");
        let mut bw = BufWriter::new(File::create(&p).map_err(|e| format!("create vk: {e}"))?);
        bincode::serialize_into(&mut bw, &vk).map_err(|e| format!("ser vk: {e}"))?;
        p
    };

    let receipt = json!({
        "schema": "shz-auction-02/recursive-probe-receipt/v1",
        "ok": true,
        "relation_id": REL_WHIR_REC_PROBE_V1_ID,
        "experimental_relation": true,
        "full_recursion_achieved": false,
        "whir_profile": profile.as_str(),
        "soundness_assumption": profile.soundness_assumption_name(),
        "backend": backend.as_str(),
        "feasibility_breakdown": info,
        "key_cache_hit": cache_hit,
        "proof_bytes": proof_bytes.len(),
        "proof_sha256": sha256_hex(&proof_bytes),
        "public_inputs_sha256": sha256_hex(&pub_bytes),
        "vk_sha256": vk_sha,
        "vk_bytes": vk_len,
        "vk_bin_path": vk_file.to_string_lossy(),
        "peak_rss_bytes": peak_rss_bytes(),
        "gpu_hydration": gpu_hydration,
        "gpu_telemetry": gpu_telemetry,
        "timing_seconds": {
            "synthesis": synth_s,
            "setup": setup_s,
            "prove": prove_s,
            "native_verify": verify_s,
            "total": t_total.elapsed().as_secs_f64(),
        },
        "capabilities": {
            "production_ready": false,
            "funded_verdict_binding": false,
        }
    });
    fs::write(
        out_dir.join("receipt.json"),
        serde_json::to_string_pretty(&receipt).unwrap(),
    )
    .map_err(|e| format!("write receipt: {e}"))?;
    Ok(receipt)
}

pub fn cold_verify_field_public_proof(
    artifact_dir: &Path,
    vk_bin: &Path,
    expected_relation_id: &str,
) -> Result<Value, String> {
    let t0 = Instant::now();
    let proof_bytes =
        fs::read(artifact_dir.join("spark_proof.bin")).map_err(|e| format!("read proof: {e}"))?;
    let pub_bytes =
        fs::read(artifact_dir.join("public_inputs.bin")).map_err(|e| format!("read pub: {e}"))?;
    let vk_bytes = fs::read(vk_bin).map_err(|e| format!("read vk: {e}"))?;

    let proof: PoseidonProof<EF> =
        bincode::deserialize(&proof_bytes).map_err(|e| format!("deser proof: {e}"))?;
    let public: Vec<F> =
        bincode::deserialize(&pub_bytes).map_err(|e| format!("deser pub: {e}"))?;
    let mut vk: PoseidonVerifyingKey<EF> =
        bincode::deserialize(&vk_bytes).map_err(|e| format!("deser vk: {e}"))?;
    vk.authenticate()
        .map_err(|e| format!("cold authenticate vk FAILED: {e:?}"))?;

    let t_ver = Instant::now();
    vk.verify(&public, &proof)
        .map_err(|e| format!("cold SPARK verify FAILED: {e:?}"))?;
    let verify_s = t_ver.elapsed().as_secs_f64();

    let mut bad_pub = public.clone();
    bad_pub[0] += F::ONE;
    if vk.verify(&bad_pub, &proof).is_ok() {
        return Err("cold verify accepted mutated public input!".into());
    }

    let decoded_state = if let Ok(v) = LedgerVariant::parse(expected_relation_id) {
        Some(decode_v2_ledger_public_inputs(&public, v)?)
    } else {
        None
    };

    Ok(json!({
        "schema": "shz-whir-cold-verify/v2",
        "verified": true,
        "mutated_public_rejected": true,
        "relation_id": expected_relation_id,
        "decoded_public_state": decoded_state,
        "vk_sha256": sha256_hex(&vk_bytes),
        "proof_sha256": sha256_hex(&proof_bytes),
        "public_inputs_sha256": sha256_hex(&pub_bytes),
        "public_field_elements": public.len(),
        "proof_bytes": proof_bytes.len(),
        "verify_seconds": verify_s,
        "total_seconds": t0.elapsed().as_secs_f64(),
        "peak_rss_bytes": peak_rss_bytes(),
    }))
}

/// Prove a standalone real in-circuit BIP-340 Schnorr verifier (`single`, `oracle_frost`, or `dynamic`).
pub fn prove_bip340_auth_v1(
    mode: &str,
    out_dir: &Path,
    profile: WhirProfile,
    key_cache_dir: Option<&Path>,
    backend: ProverBackend,
) -> Result<Value, String> {
    let t_total = Instant::now();
    let t_synth = Instant::now();
    let (ora_sk, ora_pk) = shz03_synth_oracle_keypair();
    let (fr_sk, fr_pk) = shz03_synth_frost_vault_keypair();
    let ora_msg: [u8; 32] = Sha256::digest(b"SHZ-AUCTION-03/standalone-oracle-msg/v1").into();
    let fr_msg: [u8; 32] = Sha256::digest(b"SHZ-AUCTION-03/standalone-frost-msg/v1").into();
    let aux_o: [u8; 32] = Sha256::digest(b"SHZ-AUCTION-03/aux-oracle/v1").into();
    let aux_f: [u8; 32] = Sha256::digest(b"SHZ-AUCTION-03/aux-frost/v1").into();
    let ora_sig = crate::bip340_r1cs::bip340_sign(&ora_msg, &ora_sk, &aux_o).ok_or("oracle sign failed")?;
    let fr_sig = crate::bip340_r1cs::bip340_sign(&fr_msg, &fr_sk, &aux_f).ok_or("frost sign failed")?;

    let (shape, witness, public, flip_wire, summary, relation_id) = match mode {
        "single" => {
            let (s, w, p, f, sum) = crate::bip340_r1cs::synth_bip340_single_v1(&ora_pk, &ora_msg, &ora_sig)?;
            (s, w, p, f, sum, crate::bip340_r1cs::REL_BIP340_SINGLE_V1_ID)
        }
        "oracle_frost" => {
            let (s, w, p, f, sum) = crate::bip340_r1cs::synth_bip340_oracle_frost_auth_v1(
                &ora_pk, &ora_msg, &ora_sig, &fr_pk, &fr_msg, &fr_sig,
            )?;
            (s, w, p, f, sum, crate::bip340_r1cs::REL_BIP340_ORACLE_FROST_AUTH_V1_ID)
        }
        "dynamic" => {
            let (s, w, p, f, sum) = crate::bip340_r1cs::synth_bip340_dynamic_pubkey_v1(&ora_pk, &ora_msg, &ora_sig)?;
            (s, w, p, f, sum, crate::bip340_r1cs::REL_BIP340_DYNAMIC_PUBKEY_V1_ID)
        }
        other => return Err(format!("unknown bip340 auth mode '{other}' (expected single|oracle_frost|dynamic)")),
    };
    validate_satisfaction(&shape, &witness, &public)
        .map_err(|e| format!("bip340_auth({mode}) R1CS satisfaction failed: {e:?}"))?;
    let synth_s = t_synth.elapsed().as_secs_f64();

    let mut bad_w = witness.clone();
    bad_w.w[flip_wire] += F::ONE;
    if validate_satisfaction(&shape, &bad_w, &public).is_ok() {
        return Err(format!("mutated bip340_auth({mode}) witness unexpectedly satisfied"));
    }
    drop(bad_w);

    let cfg = spark_config_for_profile(&shape, profile)?;
    let cache_tag = format!("shz03_bip340_{mode}_{}", profile.cache_tag_suffix());
    let (pk, vk, setup_s, cache_hit, vk_cache_path, gpu_hydration) =
        load_or_setup_active_keys_pub(&shape, &cfg, &cache_tag, key_cache_dir, backend)?;
    drop(shape);

    let t_prove = Instant::now();
    let (proof, gpu_telemetry) = pk.prove(witness, public.clone())?;
    let prove_s = t_prove.elapsed().as_secs_f64();
    drop(pk);

    let t_ver = Instant::now();
    vk.verify(&public, &proof)
        .map_err(|e| format!("bip340_auth({mode}) native verify failed: {e:?}"))?;
    let verify_s = t_ver.elapsed().as_secs_f64();

    let proof_bytes = bincode::serialize(&proof).map_err(|e| format!("ser proof: {e}"))?;
    let vk_bytes = bincode::serialize(&vk).map_err(|e| format!("ser vk: {e}"))?;
    let vk_sha = sha256_hex(&vk_bytes);
    let vk_len = vk_bytes.len();
    let pub_bytes = bincode::serialize(&public).map_err(|e| format!("ser pub: {e}"))?;
    let compact_vk = export_compact_vk_json(&vk, &vk_sha, vk_len)?;

    fs::create_dir_all(out_dir).map_err(|e| format!("mkdir: {e}"))?;
    fs::write(out_dir.join("spark_proof.bin"), &proof_bytes).map_err(|e| format!("write proof: {e}"))?;
    fs::write(out_dir.join("public_inputs.bin"), &pub_bytes).map_err(|e| format!("write pub: {e}"))?;
    fs::write(
        out_dir.join("spark_vk_compact.json"),
        serde_json::to_string_pretty(&compact_vk).unwrap(),
    )
    .map_err(|e| format!("write compact vk: {e}"))?;
    let vk_file = if let Some(p) = vk_cache_path {
        p
    } else {
        let p = out_dir.join("spark_vk.bin");
        let mut bw = BufWriter::new(File::create(&p).map_err(|e| format!("create vk: {e}"))?);
        bincode::serialize_into(&mut bw, &vk).map_err(|e| format!("ser vk: {e}"))?;
        p
    };

    let receipt = json!({
        "schema": "shz-auction-03/bip340-auth-receipt/v1",
        "ok": true,
        "mode": mode,
        "relation_id": relation_id,
        "experimental_relation": true,
        "whir_profile": profile.as_str(),
        "soundness_assumption": profile.soundness_assumption_name(),
        "backend": backend.as_str(),
        "vram_cap_mib": backend.vram_cap_mib(),
        "summary": summary,
        "key_cache_schema": KEY_CACHE_SCHEMA_VERSION,
        "key_cache_tag": cache_tag,
        "key_cache_hit": cache_hit,
        "proof_bytes": proof_bytes.len(),
        "proof_sha256": sha256_hex(&proof_bytes),
        "public_inputs_sha256": sha256_hex(&pub_bytes),
        "vk_sha256": vk_sha,
        "vk_bytes": vk_len,
        "vk_bin_path": vk_file.to_string_lossy(),
        "peak_rss_bytes": peak_rss_bytes(),
        "gpu_hydration": gpu_hydration,
        "gpu_telemetry": gpu_telemetry,
        "timing_seconds": {
            "synthesis": synth_s,
            "setup": setup_s,
            "prove": prove_s,
            "native_verify": verify_s,
            "total": t_total.elapsed().as_secs_f64(),
        },
        "capabilities": {
            "in_circuit_bip340_verified": true,
            "native_verification": true,
            "production_ready": false,
            "funded_verdict_binding": false,
        }
    });
    fs::write(
        out_dir.join("receipt.json"),
        serde_json::to_string_pretty(&receipt).unwrap(),
    )
    .map_err(|e| format!("write receipt: {e}"))?;
    Ok(receipt)
}

/// 3-way (A,B,C)-balanced WHIR recursive verifier probe (`experimental/shz-whir-recursive-probe/v2`)
/// scaling to larger `K` Merkle openings under the 6 GiB RSS ceiling, plus higher-rate profile analysis.
pub fn synth_whir_recursive_probe_v2(
    num_queries: usize,
    merkle_depth: usize,
    sumcheck_rounds: usize,
) -> Result<(R1csShape<F>, R1csWitness<F>, Vec<F>, usize, Value), String> {
    let mut b = Builder::default();
    b.set_route_linear_to_c(true);

    let c0 = b.num_constraints();
    let vk_digest: [Lc; 8] = std::array::from_fn(|i| alloc_lc(&mut b, F::from_u32(0x1100 + i as u32)));
    let oracle_hdr: [Lc; 8] = std::array::from_fn(|i| alloc_lc(&mut b, F::from_u32(0x2200 + i as u32)));
    let pre_root_0: [Lc; 8] = std::array::from_fn(|i| alloc_lc(&mut b, F::from_u32(0x3300 + i as u32)));
    let mid_root: [Lc; 8] = std::array::from_fn(|i| alloc_lc(&mut b, F::from_u32(0x4400 + i as u32)));
    let post_root_1: [Lc; 8] = std::array::from_fn(|i| alloc_lc(&mut b, F::from_u32(0x5500 + i as u32)));

    let (c0_start_fid, _) = alloc_range_checked_u30(&mut b, 1, 28);
    let (c0_end_fid, _) = alloc_range_checked_u30(&mut b, 512, 28);
    let (c1_start_fid, _) = alloc_range_checked_u30(&mut b, 513, 28);
    let (c1_end_fid, _) = alloc_range_checked_u30(&mut b, 1024, 28);
    let (fid_gap, _) = alloc_range_checked_u30(&mut b, 0, 28);
    assert_lc_eq(&mut b, &c1_start_fid, &c0_end_fid.add(&fid_gap).add_const(F::ONE));

    let mut stmt0 = Vec::with_capacity(34);
    stmt0.extend_from_slice(&vk_digest);
    stmt0.extend_from_slice(&oracle_hdr);
    stmt0.extend_from_slice(&pre_root_0);
    stmt0.extend_from_slice(&mid_root);
    stmt0.push(c0_start_fid.clone());
    stmt0.push(c0_end_fid.clone());
    let child0_hash = poseidon2_24_sponge_r1cs(&mut b, DOMAIN_REC_PROBE_VK, SCHEMA_VERSION_V2, &stmt0, true);

    let mut stmt1 = Vec::with_capacity(34);
    stmt1.extend_from_slice(&vk_digest);
    stmt1.extend_from_slice(&oracle_hdr);
    stmt1.extend_from_slice(&mid_root);
    stmt1.extend_from_slice(&post_root_1);
    stmt1.push(c1_start_fid.clone());
    stmt1.push(c1_end_fid.clone());
    let child1_hash = poseidon2_24_sponge_r1cs(&mut b, DOMAIN_REC_PROBE_VK, SCHEMA_VERSION_V2, &stmt1, true);
    let child_stmt_cons = b.num_constraints() - c0;

    let mut per_leaf_cons = 0usize;
    let mut per_merkle_cons = 0usize;
    let mut last_root = child0_hash.clone();
    for q in 0..num_queries {
        let cl0 = b.num_constraints();
        let leaf_row: [Lc; 16] = std::array::from_fn(|i| {
            alloc_lc(&mut b, F::from_u32(100 + (q as u32) * 31 + i as u32))
        });
        let mut cur = poseidon2_24_sponge_r1cs(&mut b, 0x7777, 1, &leaf_row, true);
        let cl_end = b.num_constraints();
        if q == 0 {
            per_leaf_cons = cl_end - cl0;
        }
        let cm0 = b.num_constraints();
        for lvl in 0..merkle_depth {
            let dir = alloc_bool_lc(&mut b, ((q + lvl) & 1) == 1);
            let sib: [Lc; 8] = std::array::from_fn(|i| {
                alloc_lc(&mut b, F::from_u32(9000 + (lvl as u32) * 17 + i as u32))
            });
            let left: [Lc; 8] = std::array::from_fn(|i| mux_lc(&mut b, &dir, &sib[i], &cur[i]));
            let right: [Lc; 8] = std::array::from_fn(|i| mux_lc(&mut b, &dir, &cur[i], &sib[i]));
            cur = poseidon2_16_compress_r1cs(&mut b, &left, &right, true);
        }
        let cm_end = b.num_constraints();
        if q == 0 {
            per_merkle_cons = cm_end - cm0;
        }
        last_root = cur;
    }

    let cs0 = b.num_constraints();
    let mut claim: [Lc; 5] = std::array::from_fn(|i| alloc_lc(&mut b, F::from_u32(55 + i as u32)));
    for r in 0..sumcheck_rounds {
        let c0_ef: [Lc; 5] = std::array::from_fn(|i| alloc_lc(&mut b, F::from_u32(11 + (r as u32) + i as u32)));
        let c1_ef: [Lc; 5] = std::array::from_fn(|i| alloc_lc(&mut b, F::from_u32(23 + (r as u32) + i as u32)));
        let c2_ef: [Lc; 5] = std::array::from_fn(|i| {
            let v = claim[i].val - c0_ef[i].val.double() - c1_ef[i].val;
            alloc_lc(&mut b, v)
        });
        for i in 0..5 {
            assert_lc_eq(&mut b, &c0_ef[i].scale(F::TWO).add(&c1_ef[i]).add(&c2_ef[i]), &claim[i]);
        }
        let chal_r: [Lc; 5] = std::array::from_fn(|i| alloc_lc(&mut b, F::from_u32(77 + (r as u32) * 3 + i as u32)));
        let c2_r = ef5_mul_r1cs(&mut b, &c2_ef, &chal_r);
        let c1_plus = std::array::from_fn(|i| c1_ef[i].add(&c2_r[i]));
        let tail = ef5_mul_r1cs(&mut b, &c1_plus, &chal_r);
        claim = std::array::from_fn(|i| materialize_lc(&mut b, &c0_ef[i].add(&tail[i])));
    }
    let pow_hi = alloc_range_checked_u30(&mut b, 5, 7).0;
    let _ = materialize_lc(&mut b, &pow_hi.scale(F::from_u32(1 << 24)));
    let per_sumcheck_cons = (b.num_constraints() - cs0) / sumcheck_rounds.max(1);

    let mut final_msg = Vec::with_capacity(34);
    final_msg.extend_from_slice(&vk_digest);
    final_msg.extend_from_slice(&child0_hash);
    final_msg.extend_from_slice(&child1_hash);
    final_msg.extend_from_slice(&last_root);
    final_msg.extend_from_slice(&claim);
    let outer_digest = poseidon2_24_sponge_r1cs(&mut b, DOMAIN_EPOCH_MERGER, SCHEMA_VERSION_V2, &final_msg, true);
    for x in &vk_digest { bind_public_lc(&mut b, x, x.val); }
    for x in &oracle_hdr { bind_public_lc(&mut b, x, x.val); }
    for x in &pre_root_0 { bind_public_lc(&mut b, x, x.val); }
    for x in &post_root_1 { bind_public_lc(&mut b, x, x.val); }
    for x in &outer_digest { bind_public_lc(&mut b, x, x.val); }
    let flip_wire = outer_digest[0].first_wire().unwrap_or(0);
    let (shape, witness, public) = b.finish();
    let max_nnz = shape.a.entries.len().max(shape.b.entries.len()).max(shape.c.entries.len());
    let per_lvl = per_merkle_cons / merkle_depth.max(1);

    // Profile sensitivity across WHIR rates (rate=2, 3, 4, 4+p26, 6) at 116-bit classical JohnsonBound
    let profile_est = |name: &str, m_steps: usize, leaves: usize| -> Value {
        let est1 = child_stmt_cons + m_steps * per_lvl + leaves * per_leaf_cons * 2 + 80 * per_sumcheck_cons + 600 * 355;
        json!({
            "profile": name,
            "est_merkle_steps": m_steps,
            "est_leaf_hashes": leaves,
            "est_1child_cons": est1,
            "est_1child_pow2": est1.next_power_of_two(),
            "est_2to1_cons": 2 * est1,
            "est_2to1_pow2": (2 * est1).next_power_of_two(),
            "fits_6gib_rss_transparent_whir": est1 <= (1 << 20),
        })
    };
    let info = json!({
        "relation_id": REL_WHIR_REC_PROBE_V2_ID,
        "balanced_3way_abc": true,
        "bounded_merkle_queries": num_queries,
        "merkle_depth": merkle_depth,
        "sumcheck_rounds_checked": sumcheck_rounds,
        "num_cons": shape.num_cons,
        "padded_cons_pow2": shape.num_cons.next_power_of_two(),
        "nnz_a": shape.a.entries.len(),
        "nnz_b": shape.b.entries.len(),
        "nnz_c": shape.c.entries.len(),
        "max_nnz": max_nnz,
        "value_domain_size": max_nnz.next_power_of_two(),
        "per_merkle_level_cons": per_lvl,
        "per_leaf_hash_cons": per_leaf_cons,
        "profile_recursion_sensitivity": [
            profile_est("r2_f6_4_p24", 17_411, 1_092),
            profile_est("r3_f6_4_p24", 11_600, 728),
            profile_est("r4_f6_4_p24", 8_705, 546),
            profile_est("r4_f6_4_p26", 8_520, 534),
            profile_est("r6_f7_4_p24", 5_800, 364),
        ],
    });
    Ok((shape, witness, public, flip_wire, info))
}

pub fn prove_whir_recursive_probe_v2(
    num_queries: usize,
    merkle_depth: usize,
    sumcheck_rounds: usize,
    out_dir: &Path,
    profile: WhirProfile,
    key_cache_dir: Option<&Path>,
    backend: ProverBackend,
) -> Result<Value, String> {
    let t_total = Instant::now();
    let t_synth = Instant::now();
    let (shape, witness, public, flip_wire, info) =
        synth_whir_recursive_probe_v2(num_queries, merkle_depth, sumcheck_rounds)?;
    validate_satisfaction(&shape, &witness, &public)
        .map_err(|e| format!("recursive probe v2 R1CS failed: {e:?}"))?;
    let synth_s = t_synth.elapsed().as_secs_f64();

    let mut bad_w = witness.clone();
    bad_w.w[flip_wire] += F::ONE;
    if validate_satisfaction(&shape, &bad_w, &public).is_ok() {
        return Err("mutated recursive probe v2 witness unexpectedly satisfied".into());
    }
    drop(bad_w);

    let cfg = spark_config_for_profile(&shape, profile)?;
    let cache_tag = format!("shz03_recprobev2_q{num_queries}_d{merkle_depth}_r{sumcheck_rounds}_{}", profile.cache_tag_suffix());
    let (pk, vk, setup_s, cache_hit, vk_cache_path, gpu_hydration) =
        load_or_setup_active_keys_pub(&shape, &cfg, &cache_tag, key_cache_dir, backend)?;
    drop(shape);

    let t_prove = Instant::now();
    let (proof, gpu_telemetry) = pk.prove(witness, public.clone())?;
    let prove_s = t_prove.elapsed().as_secs_f64();
    drop(pk);

    let t_ver = Instant::now();
    vk.verify(&public, &proof).map_err(|e| format!("recprobe v2 verify failed: {e:?}"))?;
    let verify_s = t_ver.elapsed().as_secs_f64();

    let proof_bytes = bincode::serialize(&proof).map_err(|e| format!("ser proof: {e}"))?;
    let vk_bytes = bincode::serialize(&vk).map_err(|e| format!("ser vk: {e}"))?;
    let vk_sha = sha256_hex(&vk_bytes);
    let vk_len = vk_bytes.len();
    let pub_bytes = bincode::serialize(&public).map_err(|e| format!("ser pub: {e}"))?;
    let compact_vk = export_compact_vk_json(&vk, &vk_sha, vk_len)?;

    fs::create_dir_all(out_dir).map_err(|e| format!("mkdir: {e}"))?;
    fs::write(out_dir.join("spark_proof.bin"), &proof_bytes).map_err(|e| format!("write proof: {e}"))?;
    fs::write(out_dir.join("public_inputs.bin"), &pub_bytes).map_err(|e| format!("write pub: {e}"))?;
    fs::write(out_dir.join("spark_vk_compact.json"), serde_json::to_string_pretty(&compact_vk).unwrap())
        .map_err(|e| format!("write compact vk: {e}"))?;
    let vk_file = if let Some(p) = vk_cache_path { p } else {
        let p = out_dir.join("spark_vk.bin");
        let mut bw = BufWriter::new(File::create(&p).map_err(|e| format!("create vk: {e}"))?);
        bincode::serialize_into(&mut bw, &vk).map_err(|e| format!("ser vk: {e}"))?;
        p
    };

    let receipt = json!({
        "schema": "shz-auction-03/recursive-probe-v2-receipt/v1",
        "ok": true,
        "relation_id": REL_WHIR_REC_PROBE_V2_ID,
        "whir_profile": profile.as_str(),
        "soundness_assumption": profile.soundness_assumption_name(),
        "backend": backend.as_str(),
        "vram_cap_mib": backend.vram_cap_mib(),
        "info": info,
        "key_cache_schema": KEY_CACHE_SCHEMA_VERSION,
        "key_cache_tag": cache_tag,
        "key_cache_hit": cache_hit,
        "proof_bytes": proof_bytes.len(),
        "proof_sha256": sha256_hex(&proof_bytes),
        "public_inputs_sha256": sha256_hex(&pub_bytes),
        "vk_sha256": vk_sha,
        "vk_bytes": vk_len,
        "vk_bin_path": vk_file.to_string_lossy(),
        "peak_rss_bytes": peak_rss_bytes(),
        "gpu_hydration": gpu_hydration,
        "gpu_telemetry": gpu_telemetry,
        "timing_seconds": {
            "synthesis": synth_s,
            "setup": setup_s,
            "prove": prove_s,
            "native_verify": verify_s,
            "total": t_total.elapsed().as_secs_f64(),
        },
        "capabilities": {
            "native_verification": true,
            "full_1child_recursive_fits_6gib_rss": false,
            "production_ready": false,
            "funded_verdict_binding": false,
        }
    });
    fs::write(out_dir.join("receipt.json"), serde_json::to_string_pretty(&receipt).unwrap())
        .map_err(|e| format!("write receipt: {e}"))?;
    Ok(receipt)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auction_relations::{synth_rel3_account_accum_validity, synth_rel4_epoch_agg};

    fn exact_payout_with_fee(qty: u64, p0: u64, pt: u64, lm: u64, sm: u64, fee: u64) -> (u64, u64) {
        let qn = (qty as u128) * 100_000_000u128;
        let den = (p0 as u128) * (pt as u128);
        let num = qn * (pt.abs_diff(p0) as u128);
        let q = num / den;
        let r = num % den;
        let pnl_abs = if r * 2 > den || (r * 2 == den && (q & 1) == 1) {
            q + 1
        } else {
            q
        } as i128;
        let pnl = if pt >= p0 { pnl_abs } else { -pnl_abs };
        let pool = (lm + sm - fee) as i128;
        let lp = (lm as i128 + pnl).clamp(0, pool) as u64;
        (lp, (lm + sm - fee) - lp)
    }

    fn sample_workload_with_fees(num_fills: usize, fee_per_fill: u64) -> AuctionProofWorkloadJson {
        let settlement_p = 104_000u64;
        let ev: [u8; 32] = Sha256::digest(b"shz02-unit-oracle-event").into();
        let pk: [u8; 32] = Sha256::digest(b"shz02-unit-oracle-pk").into();
        let mat = OracleMaturityJson {
            maturity_id: 7,
            label: "BTCUSD-INV-1H".to_owned(),
            expiry_offset_secs: 3600,
            oracle_event_id: ev,
            oracle_pubkey: pk,
            settlement_price_usd: settlement_p,
            initial_ref_price_usd: 100_000,
            max_leverage_bps: 100_000,
        };
        let mut fills = Vec::with_capacity(num_fills);
        let mut tc = 0u64;
        let mut tp = 0u64;
        let mut tf = 0u64;
        for i in 0..num_fills {
            let cp = [100_000u64, 108_000, 104_000, 92_000, 118_000, 100_500, 99_500, 103_999][i % 8];
            let qty = 1_000u64 * ((i % 4) as u64 + 1);
            let lm = (qty * 100_000_000 / cp) / 5;
            let sm = (qty * 100_000_000 / cp) / 5;
            let (lp, sp) = exact_payout_with_fee(qty, cp, settlement_p, lm, sm, fee_per_fill);
            tc += lm + sm;
            tp += lp + sp;
            tf += fee_per_fill;
            let acct_pool = (num_fills.min(256) as u32).max(6);
            let la = (i as u32 % acct_pool) + 1;
            let sa = ((i as u32 + 3) % acct_pool) + 1;
            fills.push(SettledFillJson {
                fill_id: (i + 1) as u64,
                auction_id: (i / 8) as u64,
                maturity_id: 7,
                oracle_event_id_hex: hex::encode(ev),
                clearing_price_usd: cp,
                settlement_price_usd: settlement_p,
                qty_usd: qty,
                long_account_id: la,
                short_account_id: sa,
                bid_limit_usd: cp + 50,
                ask_limit_usd: cp - 50,
                long_margin_sats: lm,
                short_margin_sats: sm,
                long_payout_sats: lp,
                short_payout_sats: sp,
                fee_sats: fee_per_fill,
            });
        }
        AuctionProofWorkloadJson {
            schema: "shz-auction-proof-workload/v1".to_owned(),
            workload_id: format!("shz02-unit-{num_fills}"),
            regime: "balanced".to_owned(),
            maturity: mat,
            total_fills: num_fills,
            fills,
            account_deltas: vec![],
            total_collateral_sats: tc,
            total_payout_sats: tp,
            total_fee_sats: tf,
            epoch_settlement_root_hex: hex::encode(Sha256::digest(b"shz02-unit-settle")),
            external_obligations: vec![],
        }
    }

    #[test]
    fn gate_a_historical_rel3_and_rel4_missing_linkage_regressions() {
        let wl = sample_workload_with_fees(16, 0);
        let mut wl_sub = wl.clone();
        wl_sub.epoch_settlement_root_hex =
            hex::encode(Sha256::digest(b"ATTACKER-ARBITRARY-SETTLEMENT-ROOT"));
        let (s4_sub, w4_sub, p4_sub, _) = synth_rel4_epoch_agg(&wl_sub, 8).unwrap();
        assert!(
            validate_satisfaction(&s4_sub, &w4_sub, &p4_sub).is_ok(),
            "REGRESSION CONTROL: historical rel4_epoch accepted an unconstrained substituted settlement root"
        );
        let (s3, w3, p3, _) = synth_rel3_account_accum_validity(&wl, 0, 4).unwrap();
        validate_satisfaction(&s3, &w3, &p3).expect("historical rel3 control still runs");
    }

    #[test]
    fn gate_a_repaired_ledger_rejects_all_semantic_attacks() {
        let wl = sample_workload_with_fees(8, 250);
        let honest = build_cleared_ledger_witness(&wl, 0, 8, 1, 0, DEFAULT_FEE_ACCOUNT_ID, Some(8)).unwrap();

        for variant in [
            LedgerVariant::V1Sha256Repaired,
            LedgerVariant::V2P2FillsShaState,
            LedgerVariant::V3P2StateDirectScan,
            LedgerVariant::V4P2SortedMultiset,
            LedgerVariant::V5P2SortedBtcSha,
        ] {
            let (sh, wh, ph, fw, bd, _) = synth_clearing_ledger_v2(variant, &honest, true).unwrap();
            validate_satisfaction(&sh, &wh, &ph)
                .unwrap_or_else(|e| panic!("honest {:?} must satisfy: {e:?}", variant));
            let mut bad_w = wh.clone();
            bad_w.w[fw] += F::ONE;
            assert!(validate_satisfaction(&sh, &bad_w, &ph).is_err());
            eprintln!(
                "Gate B variant {:20} (M=8, A=8): total={:7} ({:8.1}/fill) | hdr={} fill={} fhash={} link={} acct={} settle={} | max_nnz={}",
                bd.variant,
                bd.total_constraints,
                bd.constraints_per_fill,
                bd.oracle_header,
                bd.fill_validity_and_dlc_payoff,
                bd.fill_transcript_hashing,
                bd.multiset_and_sorting,
                bd.account_state_and_margin_checks,
                bd.settlement_allocation_and_btc_commit,
                bd.max_nnz,
            );
        }

        for variant in [LedgerVariant::V1Sha256Repaired, LedgerVariant::V5P2SortedBtcSha] {
            // 1. Omitted fill from account deltas
            {
                let mut atk = honest.clone();
                let f0 = &atk.fills[0];
                for s in &mut atk.account_slots {
                    if s.account_id == f0.long_account_id {
                        s.raw_deb_lo_sum = s.raw_deb_lo_sum.wrapping_sub((f0.long_margin_sats & LIMB20_MASK) as u32);
                        s.raw_deb_hi_sum = s.raw_deb_hi_sum.wrapping_sub(((f0.long_margin_sats >> 20) & LIMB20_MASK) as u32);
                        s.raw_cred_lo_sum = s.raw_cred_lo_sum.wrapping_sub((f0.long_payout_sats & LIMB20_MASK) as u32);
                        s.raw_cred_hi_sum = s.raw_cred_hi_sum.wrapping_sub(((f0.long_payout_sats >> 20) & LIMB20_MASK) as u32);
                        s.total_debit_sats -= f0.long_margin_sats;
                        s.total_credit_sats -= f0.long_payout_sats;
                        s.closing_bal_sats = s.opening_bal_sats - s.total_debit_sats + s.total_credit_sats;
                    }
                }
                let (s, w, p, _, _, _) = synth_clearing_ledger_v2(variant, &atk, true).unwrap();
                assert!(validate_satisfaction(&s, &w, &p).is_err(), "{variant:?}: omitted fill MUST fail");
            }
            // 2. Duplicated fill_id
            {
                let mut atk = honest.clone();
                atk.fills[1].fill_id = atk.fills[0].fill_id;
                let (s, w, p, _, _, _) = synth_clearing_ledger_v2(variant, &atk, true).unwrap();
                assert!(validate_satisfaction(&s, &w, &p).is_err(), "{variant:?}: duplicated fill_id MUST fail");
            }
            // 3. Unrelated zero-sum account delta
            {
                let mut atk = honest.clone();
                atk.account_slots[0].raw_cred_lo_sum += 1_000;
                atk.account_slots[0].total_credit_sats += 1_000;
                atk.account_slots[0].closing_bal_sats += 1_000;
                atk.account_slots[1].raw_deb_lo_sum += 1_000;
                atk.account_slots[1].total_debit_sats += 1_000;
                atk.account_slots[1].opening_bal_sats += 1_000;
                let (s, w, p, _, _, _) = synth_clearing_ledger_v2(variant, &atk, true).unwrap();
                assert!(validate_satisfaction(&s, &w, &p).is_err(), "{variant:?}: unrelated account delta MUST fail");
            }
            // 4. Diverted fee allocation
            {
                let mut atk = honest.clone();
                atk.fee_closing_bal_sats -= 1;
                let (s, w, p, _, _, _) = synth_clearing_ledger_v2(variant, &atk, true).unwrap();
                assert!(validate_satisfaction(&s, &w, &p).is_err(), "{variant:?}: diverted fee MUST fail");
            }
            // 5. Substituted BTC settlement commitment root
            {
                let mut atk = honest.clone();
                atk.override_btc_commit_hex = Some(hex::encode(Sha256::digest(b"ATTACKER-SUBSTITUTED-ROOT")));
                let (s, w, p, _, _, _) = synth_clearing_ledger_v2(variant, &atk, true).unwrap();
                assert!(validate_satisfaction(&s, &w, &p).is_err(), "{variant:?}: substituted settlement root MUST fail");
            }
            // 6. Inconsistent epoch boundary
            {
                let mut atk = honest.clone();
                atk.end_fill_id += 1;
                let (s, w, p, _, _, _) = synth_clearing_ledger_v2(variant, &atk, true).unwrap();
                assert!(validate_satisfaction(&s, &w, &p).is_err(), "{variant:?}: inconsistent epoch boundary MUST fail");
            }
            // 7. Margin reservation breach (opening < debit while closing >= 0!)
            {
                let mut atk = honest.clone();
                let slot = atk.account_slots.iter_mut().find(|s| s.total_credit_sats > s.total_debit_sats).unwrap();
                slot.opening_bal_sats = slot.total_debit_sats - 1;
                slot.closing_bal_sats = slot.opening_bal_sats + slot.total_credit_sats - slot.total_debit_sats;
                let (s, w, p, _, _, _) = synth_clearing_ledger_v2(variant, &atk, true).unwrap();
                assert!(validate_satisfaction(&s, &w, &p).is_err(), "{variant:?}: margin reservation breach MUST fail");
            }
            // 8. Duplicate account ID
            {
                let mut atk = honest.clone();
                let dup_id = atk.account_slots[0].account_id;
                atk.account_slots[1].account_id = dup_id;
                let (s, w, p, _, _, _) = synth_clearing_ledger_v2(variant, &atk, true).unwrap();
                assert!(validate_satisfaction(&s, &w, &p).is_err(), "{variant:?}: duplicate account_id MUST fail");
            }
            // 9. Cross-maturity fill injection
            {
                let mut atk = honest.clone();
                atk.fills[0].maturity_id += 1;
                let (s, w, p, _, _, _) = synth_clearing_ledger_v2(variant, &atk, true).unwrap();
                assert!(validate_satisfaction(&s, &w, &p).is_err(), "{variant:?}: cross-maturity fill MUST fail");
            }
            // 10. Tampered closing balance
            {
                let mut atk = honest.clone();
                atk.account_slots[0].closing_bal_sats += 1;
                let (s, w, p, _, _, _) = synth_clearing_ledger_v2(variant, &atk, true).unwrap();
                assert!(validate_satisfaction(&s, &w, &p).is_err(), "{variant:?}: tampered closing balance MUST fail");
            }
        }
    }

    #[test]
    fn gate_bc_scaling_sweep_and_gate_d_recursive_probe_satisfy() {
        let wl = sample_workload_with_fees(512, 100);
        for &m in &[8usize, 16, 32, 64, 128, 256, 512] {
            let lw = build_cleared_ledger_witness(&wl, 0, m, 1, 0, DEFAULT_FEE_ACCOUNT_ID, None).unwrap();
            let (s4, w4, p4, _, b4, _) = synth_clearing_ledger_v2(LedgerVariant::V4P2SortedMultiset, &lw, true).unwrap();
            validate_satisfaction(&s4, &w4, &p4).expect("V4 sparse must satisfy");
            let (s5s, w5s, p5s, _, b5s, _) = synth_clearing_ledger_v2(LedgerVariant::V5P2SortedBtcSha, &lw, true).unwrap();
            validate_satisfaction(&s5s, &w5s, &p5s).expect("V5 sparse must satisfy");
            eprintln!(
                "M={m:3} (A={:3}): V4_sparse={:7} ({:6.1}/fill, pow2=2^{}, max_nnz={:7}) | V5_btc_sparse={:7} ({:6.1}/fill, pow2=2^{}, max_nnz={:7})",
                b5s.account_slots,
                b4.total_constraints,
                b4.constraints_per_fill,
                b4.padded_cons_pow2.ilog2(),
                b4.max_nnz,
                b5s.total_constraints,
                b5s.constraints_per_fill,
                b5s.padded_cons_pow2.ilog2(),
                b5s.max_nnz,
            );
        }

        for &m in &[8usize, 32, 64] {
            let lw = build_cleared_ledger_witness(&wl, 0, m, 1, 0, DEFAULT_FEE_ACCOUNT_ID, None).unwrap();
            let (s3, w3, p3, _, b3, _) = synth_clearing_ledger_v2(LedgerVariant::V3P2StateDirectScan, &lw, true).unwrap();
            validate_satisfaction(&s3, &w3, &p3).expect("V3 direct scan must satisfy");
            eprintln!(
                "V3 direct-scan scaling control M={m:2} (A={:2}): total={:7} ({:7.1}/fill)",
                b3.account_slots, b3.total_constraints, b3.constraints_per_fill
            );
        }

        let (sr, wr, pr, fwr, info) = synth_whir_recursive_probe_v1(4, 18, 8, true).unwrap();
        validate_satisfaction(&sr, &wr, &pr).expect("Gate D recursive probe must satisfy");
        let mut bad_wr = wr.clone();
        bad_wr.w[fwr] += F::ONE;
        assert!(validate_satisfaction(&sr, &bad_wr, &pr).is_err());
        eprintln!(
            "Gate D WHIR recursive probe (K=4, d=18): probe_cons={} (2^{}), per_merkle_open={}, full_1child_r2p24_est={} (2^{}), full_2to1_est={} (2^{})",
            info.bounded_probe_total_cons,
            info.bounded_probe_padded_pow2.ilog2(),
            info.per_merkle_opening_cons,
            info.full_r2p24_estimated_1child_cons,
            info.full_r2p24_estimated_1child_pow2.ilog2(),
            info.full_r2p24_estimated_2to1_cons,
            info.full_r2p24_estimated_2to1_pow2.ilog2(),
        );
    }

    #[test]
    fn gate_d_multi_shard_state_continuity_chaining() {
        // 32 fills across 4 shards of 8 fills each with dormant accounts in individual shards
        let wl = sample_workload_with_fees(32, 100);
        let shards =
            build_chained_epoch_shard_witnesses(&wl, 32, 8, 7, DEFAULT_FEE_ACCOUNT_ID, Some(40))
                .expect("build chained epoch shards");
        assert_eq!(shards.len(), 4);

        let mut prev_post_root: Option<Value> = None;
        let mut first_oracle_hdr: Option<Value> = None;
        let mut prev_end_fid: Option<u64> = None;
        for (s_idx, sw) in shards.iter().enumerate() {
            let (shape, wit, pub_io, _, _, summary) =
                synth_clearing_ledger_v2(LedgerVariant::V5P2SortedBtcSha, sw, true)
                    .expect("synth chained shard");
            validate_satisfaction(&shape, &wit, &pub_io)
                .unwrap_or_else(|e| panic!("chained shard {s_idx} failed satisfaction: {e:?}"));
            let decoded = decode_v2_ledger_public_inputs(&pub_io, LedgerVariant::V5P2SortedBtcSha)
                .expect("decode_v2_ledger_public_inputs must round-trip V5 public vector");
            assert_eq!(decoded, summary, "decoded public state must match synth summary bit-for-bit!");
            if let Some(ref hdr0) = first_oracle_hdr {
                assert_eq!(&summary["oracle_hdr_felts"], hdr0, "oracle_hdr must match across epoch");
            } else {
                first_oracle_hdr = Some(summary["oracle_hdr_felts"].clone());
            }
            if let Some(ref prev_post) = prev_post_root {
                assert_eq!(
                    &summary["pre_acct_root_felts"], prev_post,
                    "shard {s_idx} pre_acct_root must equal shard {} post_acct_root bit-for-bit!",
                    s_idx - 1
                );
            }
            if let Some(pe) = prev_end_fid {
                assert_eq!(summary["start_fill_id"].as_u64().unwrap(), pe + 1);
            }
            prev_post_root = Some(summary["post_acct_root_felts"].clone());
            prev_end_fid = Some(summary["end_fill_id"].as_u64().unwrap());
        }

        // Negative control: altering 1 sat in shard 1's opening balance breaks `pre_acct_root == prev_post_root`!
        let mut tampered = shards[1].clone();
        tampered.account_slots[0].opening_bal_sats += 1;
        tampered.account_slots[0].closing_bal_sats += 1;
        let (_, _, _, _, _, s0) =
            synth_clearing_ledger_v2(LedgerVariant::V5P2SortedBtcSha, &shards[0], true).unwrap();
        let (_, _, _, _, _, s1_bad) =
            synth_clearing_ledger_v2(LedgerVariant::V5P2SortedBtcSha, &tampered, true).unwrap();
        assert_ne!(
            s0["post_acct_root_felts"], s1_bad["pre_acct_root_felts"],
            "1-sat tampered carryover MUST break post_acct_root == pre_acct_root continuity!"
        );
    }

    #[test]
    fn v5_v3_balanced_c_routing_halves_spark_domain_and_satisfies() {
        let wl = sample_workload_with_fees(512, 100);
        for &m in &[64usize, 128, 256, 512] {
            let lw = build_cleared_ledger_witness(&wl, 0, m, 1, 0, DEFAULT_FEE_ACCOUNT_ID, None).unwrap();
            let (s2, w2, p2, _, b2, sum2) = synth_clearing_ledger_v2(LedgerVariant::V5P2SortedBtcSha, &lw, true).unwrap();
            validate_satisfaction(&s2, &w2, &p2).expect("V5 v2 must satisfy");
            let (s3, w3, p3, _, b3, sum3) = synth_clearing_ledger_v2(LedgerVariant::V5P2SortedBtcShaV3, &lw, true).unwrap();
            validate_satisfaction(&s3, &w3, &p3).expect("V5 v3 must satisfy");
            assert_eq!(sum2, sum3);
            assert_eq!(p2, p3);
            assert!(b3.max_nnz < b2.max_nnz);
            if m == 256 {
                assert!(b3.max_nnz <= (1 << 21), "M=256 v3 must fit inside vdom 2^21!");
            }
            if m == 512 {
                assert!(b3.max_nnz <= (1 << 22), "M=512 v3 must fit inside vdom 2^22!");
            }
            eprintln!("V5_v3_full M={m:3} (A={:3}): cons={} (2^{}) nnz=({},{},{}) max={} (vdom=2^{})",
                b3.account_slots, b3.total_constraints, b3.padded_cons_pow2.ilog2(),
                s3.a.entries.len(), s3.b.entries.len(), s3.c.entries.len(),
                b3.max_nnz, b3.max_nnz.next_power_of_two().ilog2());
        }
    }

    #[test]
    fn v6_bip340_oracle_frost_and_v5_lnmjnl01_bridge_satisfy_and_reject_forgeries() {
        let wl = sample_workload_with_fees(64, 32);
        let lw64 = build_cleared_ledger_witness(&wl, 0, 64, 3, 0, DEFAULT_FEE_ACCOUNT_ID, None).unwrap();

        // 1. V6P2SortedBtcBip340 (M=64 clearing + BOTH real BIP-340 Oracle + FROST sigs in ONE proof!)
        let (s6, w6, p6, _, b6, sum6) =
            synth_clearing_ledger_v2(LedgerVariant::V6P2SortedBtcBip340, &lw64, true).unwrap();
        validate_satisfaction(&s6, &w6, &p6).expect("V6 M=64 with real BIP-340 Oracle+FROST MUST satisfy");
        let dec6 = decode_v2_ledger_public_inputs(&p6, LedgerVariant::V6P2SortedBtcBip340).unwrap();
        assert_eq!(dec6, sum6);
        eprintln!(
            "V6P2SortedBtcBip340 M=64: cons={} (2^{}) nnz=({},{},{}) max={} (vdom=2^{})",
            b6.total_constraints, b6.padded_cons_pow2.ilog2(),
            s6.a.entries.len(), s6.b.entries.len(), s6.c.entries.len(),
            b6.max_nnz, b6.max_nnz.next_power_of_two().ilog2()
        );

        // V6 negative controls (smaller M=8 for snappy negative-control verification)
        let lw8 = build_cleared_ledger_witness(&wl, 0, 8, 3, 0, DEFAULT_FEE_ACCOUNT_ID, Some(16)).unwrap();
        {
            let mut atk = lw8.clone();
            atk.override_oracle_sig64 = Some(vec![0x42u8; 64]);
            let (s, w, p, _, _, _) = synth_clearing_ledger_v2(LedgerVariant::V6P2SortedBtcBip340, &atk, true).unwrap();
            assert!(validate_satisfaction(&s, &w, &p).is_err(), "V6 forged oracle BIP-340 sig MUST fail");
        }
        {
            let mut atk = lw8.clone();
            atk.override_frost_sig64 = Some(vec![0x55u8; 64]);
            let (s, w, p, _, _, _) = synth_clearing_ledger_v2(LedgerVariant::V6P2SortedBtcBip340, &atk, true).unwrap();
            assert!(validate_satisfaction(&s, &w, &p).is_err(), "V6 forged FROST BIP-340 sig MUST fail");
        }

        // 2. V5LnmJournalBridge (M=64 clearing + canonical 276B LNMJNL01 header bound in-circuit!)
        let (sj, wj, pj, _, bj, sumj) =
            synth_clearing_ledger_v2(LedgerVariant::V5LnmJournalBridge, &lw64, true).unwrap();
        validate_satisfaction(&sj, &wj, &pj).expect("V5LnmJournalBridge M=64 MUST satisfy");
        assert_eq!(decode_v2_ledger_public_inputs(&pj, LedgerVariant::V5LnmJournalBridge).unwrap(), sumj);
        eprintln!(
            "V5LnmJournalBridge M=64: cons={} (2^{}) max_nnz={} (vdom=2^{})",
            bj.total_constraints, bj.padded_cons_pow2.ilog2(),
            bj.max_nnz, bj.max_nnz.next_power_of_two().ilog2()
        );

        // LNMJNL01 bridge negative controls
        let honest_j = crate::equivalence_audit::build_canonical_lnmjnl01_for_ledger(&lw8);
        for (name, mutator) in [
            ("bad_magic", Box::new(|j: &mut [u8; 276]| { j[0] ^= 1; }) as Box<dyn Fn(&mut [u8; 276])>),
            ("bad_epoch", Box::new(|j: &mut [u8; 276]| { j[40] ^= 1; })),
            ("bad_row_count", Box::new(|j: &mut [u8; 276]| { j[88] ^= 1; })),
            ("bad_total_fee", Box::new(|j: &mut [u8; 276]| { j[268] ^= 1; })),
        ] {
            let mut bad_j = honest_j;
            mutator(&mut bad_j);
            let mut atk = lw8.clone();
            atk.override_lnm_journal_276b = Some(bad_j.to_vec());
            let (s, w, p, _, _, _) = synth_clearing_ledger_v2(LedgerVariant::V5LnmJournalBridge, &atk, true).unwrap();
            assert!(validate_satisfaction(&s, &w, &p).is_err(), "LNMJNL01 bridge {name} MUST fail");
        }

        // 3. Recursive probe v2 (K=32, K=64 3-way balanced)
        for &kq in &[16usize, 32, 64] {
            let (sr, wr, pr, _, info) = synth_whir_recursive_probe_v2(kq, 18, 8).unwrap();
            validate_satisfaction(&sr, &wr, &pr).expect("recprobe v2 must satisfy");
            eprintln!("RecProbe v2 K={kq:2}: cons={} (2^{}) max_nnz={} (vdom=2^{})",
                sr.num_cons, sr.num_cons.next_power_of_two().ilog2(),
                info["max_nnz"], info["value_domain_size"].as_u64().unwrap().ilog2());
        }
    }
}