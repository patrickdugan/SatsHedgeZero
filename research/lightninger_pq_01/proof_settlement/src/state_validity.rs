//! Predicate 1: `StateValidityPredicate` — Inverse BTC/USD contract math,
//! zero-fee conservation, dust-free on-chain fee allocation, and monotonic
//! state/nullifier identity checks.
//!
//! Independently cross-checks every settlement against the untouched baseline
//! `shz_margin::InverseContractSpec::payout_at_price` arithmetic oracle.

use serde::{Deserialize, Serialize};
use shz_margin::{CollateralAsset, InverseContractSpec, PayoutSplit, ZeroFeePolicy};
use thiserror::Error;

use crate::statement::{
    MIN_NON_DUST_SATS, SettlementIntentV1, SettlementStatementV1, derive_initial_nullifier_root,
    derive_initial_state_root, derive_next_nullifier_root, derive_settled_state_root,
};

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum StateValidityError {
    #[error("margin spec validation failed: {0}")]
    InvalidSpec(String),
    #[error("exact inverse payout mismatch: expected ({exp_long}, {exp_short}), got ({got_long}, {got_short})")]
    PayoffMismatch {
        exp_long: u64,
        exp_short: u64,
        got_long: u64,
        got_short: u64,
    },
    #[error("net output fee allocation mismatch: expected ({exp_long}, {exp_short}), got ({got_long}, {got_short})")]
    NetAllocationMismatch {
        exp_long: u64,
        exp_short: u64,
        got_long: u64,
        got_short: u64,
    },
    #[error("insufficient collateral to pay fee+anchor without sub-dust output")]
    DustOrFeeInfeasible,
    #[error("state root mismatch: {0}")]
    StateRootMismatch(&'static str),
    #[error("nullifier root mismatch: {0}")]
    NullifierRootMismatch(&'static str),
    #[error("contract identity or sequence mismatch: {0}")]
    IdentityMismatch(&'static str),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetPayoutAllocation {
    pub gross_split: PayoutSplit,
    pub long_net_sats: u64,
    pub short_net_sats: u64,
    pub anchor_sats: u64,
    pub fee_sats: u64,
    pub long_fee_share_sats: u64,
    pub short_fee_share_sats: u64,
}

/// Deterministic, dust-safe on-chain fee & CPFP anchor allocation from exact gross
/// zero-fee DLC payouts.
///
/// Rules:
/// - Protocol fee is strictly `0` (`ZeroFeePolicy::ZERO`).
/// - On-chain `overhead = fee_sats + anchor_sats` is split 50/50 when both sides can
///   absorb their share while staying `>= 546` sats (or `0` when liquidated).
/// - If one side is liquidated (`0` sats) or would fall below `546` sats, the solvent
///   counterparty absorbs the remainder (preventing PQ-C08 sub-dust output traps).
/// - Strict conservation invariant:
///   `long_net_sats + short_net_sats + anchor_sats + fee_sats == total_collateral_sats`.
pub fn compute_net_payout_allocation(
    spec: &InverseContractSpec,
    settlement_price_usd: u64,
    fee_sats: u64,
    anchor_sats: u64,
) -> Result<NetPayoutAllocation, StateValidityError> {
    spec.validate_v0()
        .map_err(|e| StateValidityError::InvalidSpec(e.to_string()))?;
    if settlement_price_usd == 0 {
        return Err(StateValidityError::InvalidSpec(
            "settlement_price_usd must be > 0".into(),
        ));
    }
    let gross = spec.payout_at_price(settlement_price_usd);
    let total = spec.total_collateral_sats();
    let overhead = fee_sats
        .checked_add(anchor_sats)
        .ok_or(StateValidityError::DustOrFeeInfeasible)?;
    if overhead >= total {
        return Err(StateValidityError::DustOrFeeInfeasible);
    }

    let half_short = overhead / 2;
    let half_long = overhead - half_short;

    let (long_net, short_net) = if gross.long_sats >= half_long + MIN_NON_DUST_SATS
        && gross.short_sats >= half_short + MIN_NON_DUST_SATS
    {
        (gross.long_sats - half_long, gross.short_sats - half_short)
    } else if gross.long_sats == 0 && gross.short_sats >= overhead + MIN_NON_DUST_SATS {
        (0, gross.short_sats - overhead)
    } else if gross.short_sats == 0 && gross.long_sats >= overhead + MIN_NON_DUST_SATS {
        (gross.long_sats - overhead, 0)
    } else if gross.long_sats >= overhead + MIN_NON_DUST_SATS
        && gross.short_sats >= MIN_NON_DUST_SATS
    {
        (gross.long_sats - overhead, gross.short_sats)
    } else if gross.short_sats >= overhead + MIN_NON_DUST_SATS
        && gross.long_sats >= MIN_NON_DUST_SATS
    {
        (gross.long_sats, gross.short_sats - overhead)
    } else if gross.long_sats < MIN_NON_DUST_SATS && total - overhead >= MIN_NON_DUST_SATS {
        // Fold sub-dust residual (< 546 sats) into solvent winner rather than emitting unspendable dust
        (0, total - overhead)
    } else if gross.short_sats < MIN_NON_DUST_SATS && total - overhead >= MIN_NON_DUST_SATS {
        (total - overhead, 0)
    } else {
        return Err(StateValidityError::DustOrFeeInfeasible);
    };

    if long_net + short_net + anchor_sats + fee_sats != total {
        return Err(StateValidityError::DustOrFeeInfeasible);
    }

    Ok(NetPayoutAllocation {
        gross_split: gross,
        long_net_sats: long_net,
        short_net_sats: short_net,
        anchor_sats,
        fee_sats,
        long_fee_share_sats: gross.long_sats.saturating_sub(long_net),
        short_fee_share_sats: gross.short_sats.saturating_sub(short_net),
    })
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StateValidityVerdict {
    pub predicate: String,
    pub passed: bool,
    pub contract_id_hex: String,
    pub exact_gross_long_sats: u64,
    pub exact_gross_short_sats: u64,
    pub long_net_sats: u64,
    pub short_net_sats: u64,
    pub protocol_fee_sats: u64,
    pub conservation_delta_sats: i128,
    pub quantization_error_sats: u64,
}

/// Independent verification of Predicate 1 (`StateValidityPredicate`) against
/// `SettlementIntentV1` and untouched baseline `shz-margin` payoff arithmetic.
pub fn verify_state_validity_predicate(
    intent: &SettlementIntentV1,
    stmt: &SettlementStatementV1,
) -> Result<StateValidityVerdict, StateValidityError> {
    intent
        .validate()
        .map_err(|e| StateValidityError::InvalidSpec(e.to_string()))?;
    stmt.validate()
        .map_err(|e| StateValidityError::InvalidSpec(e.to_string()))?;

    let expected_contract_id = intent.contract_id();
    if stmt.contract_id != expected_contract_id {
        return Err(StateValidityError::IdentityMismatch("contract_id mismatch"));
    }
    if stmt.network != intent.network || stmt.genesis_hash != intent.genesis_hash {
        return Err(StateValidityError::IdentityMismatch(
            "network/genesis mismatch",
        ));
    }
    if stmt.epoch != intent.epoch
        || stmt.old_seq != intent.sequence_num.saturating_sub(1)
        || stmt.new_seq != intent.sequence_num
    {
        return Err(StateValidityError::IdentityMismatch(
            "epoch/sequence mismatch",
        ));
    }
    if stmt.funding_outpoint != intent.funding_outpoint || stmt.funded_sats != intent.funded_sats {
        return Err(StateValidityError::IdentityMismatch(
            "funding outpoint or value mismatch",
        ));
    }
    if stmt.usd_notional != intent.usd_notional
        || stmt.entry_price_usd != intent.entry_price_usd
        || stmt.long_margin_sats != intent.long_margin_sats
        || stmt.short_margin_sats != intent.short_margin_sats
        || stmt.oracle_policy_id != intent.oracle_policy_id
        || stmt.max_fee_sats != intent.max_fee_sats
        || stmt.anchor_sats != intent.anchor_sats
        || stmt.dispute_csv_blocks != intent.dispute_csv_blocks
    {
        return Err(StateValidityError::IdentityMismatch(
            "statement parameters diverge from signed intent",
        ));
    }

    let spec = InverseContractSpec {
        usd_notional: intent.usd_notional,
        entry_price_usd: intent.entry_price_usd,
        long_margin_sats: intent.long_margin_sats,
        short_margin_sats: intent.short_margin_sats,
        collateral: CollateralAsset::VanillaBtc,
        fee_policy: ZeroFeePolicy::ZERO,
    };
    let alloc = compute_net_payout_allocation(
        &spec,
        stmt.settlement_price_usd,
        stmt.fee_sats,
        stmt.anchor_sats,
    )?;

    if stmt.long_payout_sats != alloc.gross_split.long_sats
        || stmt.short_payout_sats != alloc.gross_split.short_sats
    {
        return Err(StateValidityError::PayoffMismatch {
            exp_long: alloc.gross_split.long_sats,
            exp_short: alloc.gross_split.short_sats,
            got_long: stmt.long_payout_sats,
            got_short: stmt.short_payout_sats,
        });
    }

    if stmt.long_net_sats != alloc.long_net_sats || stmt.short_net_sats != alloc.short_net_sats {
        return Err(StateValidityError::NetAllocationMismatch {
            exp_long: alloc.long_net_sats,
            exp_short: alloc.short_net_sats,
            got_long: stmt.long_net_sats,
            got_short: stmt.short_net_sats,
        });
    }

    let expected_old_state = derive_initial_state_root(&expected_contract_id, intent.funded_sats);
    if stmt.old_state_root != expected_old_state {
        return Err(StateValidityError::StateRootMismatch(
            "old_state_root does not match pinned initial state",
        ));
    }
    let expected_new_state = derive_settled_state_root(
        &stmt.old_state_root,
        &expected_contract_id,
        stmt.new_seq,
        stmt.settlement_price_usd,
        stmt.long_net_sats,
        stmt.short_net_sats,
        stmt.fee_sats,
        stmt.anchor_sats,
    );
    if stmt.new_state_root != expected_new_state {
        return Err(StateValidityError::StateRootMismatch(
            "new_state_root does not match deterministic settlement transition",
        ));
    }

    let expected_old_null = derive_initial_nullifier_root(&intent.genesis_hash);
    if stmt.old_nullifier_root != expected_old_null {
        return Err(StateValidityError::NullifierRootMismatch(
            "old_nullifier_root does not match genesis nullifier root",
        ));
    }
    let expected_new_null = derive_next_nullifier_root(
        &stmt.old_nullifier_root,
        &intent.funding_outpoint,
        stmt.new_seq,
    );
    if stmt.new_nullifier_root != expected_new_null {
        return Err(StateValidityError::NullifierRootMismatch(
            "new_nullifier_root does not match outpoint/sequence nullifier transition",
        ));
    }

    let conservation_delta = (stmt.long_net_sats as i128)
        + (stmt.short_net_sats as i128)
        + (stmt.anchor_sats as i128)
        + (stmt.fee_sats as i128)
        - (stmt.funded_sats as i128);

    Ok(StateValidityVerdict {
        predicate: "state_validity".to_owned(),
        passed: true,
        contract_id_hex: hex::encode(expected_contract_id),
        exact_gross_long_sats: alloc.gross_split.long_sats,
        exact_gross_short_sats: alloc.gross_split.short_sats,
        long_net_sats: stmt.long_net_sats,
        short_net_sats: stmt.short_net_sats,
        protocol_fee_sats: 0,
        conservation_delta_sats: conservation_delta,
        quantization_error_sats: 0,
    })
}
