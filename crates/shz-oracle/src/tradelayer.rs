//! TradeLayer L1/meta-layer Volume-Weighted Average Price (VWAP) oracle feed
//! with wash-trade filtering, median outlier bounds, and SHA-256 Merkle proofs.

use borsh::{BorshDeserialize, BorshSerialize};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use shz_dlc::{Bip340Signature, bip340_sign, bip340_verify, tagged_hash};

use crate::OracleError;

/// TradeLayer native L1 `OP_RETURN` oracle publish transaction constants
/// (`UTXO-Ref/bitvm3/utxo_referee/lightning_tradelayer_oracle_dlc.js`: marker `"tl"`, `txType = 14`).
pub const TRADELAYER_OP_RETURN_MARKER: &[u8; 2] = b"tl";
pub const TRADELAYER_PUBLISH_ORACLE_TX_TYPE: u8 = 14;

/// Encodes a TradeLayer `txType 14` (`OP_RETURN "tl" <14> ...`) oracle price payload
/// and computes exact micro-USD scaled VWAP (`quote_microusd * 1_000_000 / base_sats`).
pub fn encode_tradelayer_tx14_op_return(
    oracle_id: u32,
    window_end_height: u64,
    scaled_price_e4: u64,
    fills_merkle_root: &[u8; 32],
) -> Vec<u8> {
    let mut payload = Vec::with_capacity(55);
    payload.push(0x6a); // OP_RETURN
    payload.push(53); // push 53 bytes
    payload.extend_from_slice(TRADELAYER_OP_RETURN_MARKER);
    payload.push(TRADELAYER_PUBLISH_ORACLE_TX_TYPE);
    payload.extend_from_slice(&oracle_id.to_be_bytes());
    payload.extend_from_slice(&window_end_height.to_be_bytes());
    payload.extend_from_slice(&scaled_price_e4.to_be_bytes());
    payload.extend_from_slice(fills_merkle_root);
    payload
}

/// Computes exact `UTXORef` micro-USD to `1e4`-scaled USD VWAP:
/// `(sum(quote_microusd) * 1_000_000) / sum(base_sats)`.
pub fn compute_microusd_vwap_scaled_e4(trades_sats_and_microusd: &[(u64, u128)]) -> Result<u64, OracleError> {
    let mut base_sats = 0u128;
    let mut quote_microusd = 0u128;
    for &(sats, microusd) in trades_sats_and_microusd {
        base_sats += sats as u128;
        quote_microusd += microusd;
    }
    if base_sats == 0 {
        return Err(OracleError::InsufficientLiquidity {
            fills: 0,
            required: 1,
        });
    }
    let scaled = (quote_microusd * 1_000_000u128) / base_sats;
    u64::try_from(scaled).map_err(|_| OracleError::InvalidObservation("VWAP scale overflow"))
}

/// A native TradeLayer DEX fill anchored on Bitcoin/Litecoin L1.
#[derive(
    Debug, Clone, PartialEq, Eq, Serialize, Deserialize, BorshSerialize, BorshDeserialize,
)]
pub struct TradeLayerFill {
    pub txid: [u8; 32],
    pub block_height: u64,
    pub property_pair: String,
    pub price_usd: u64,
    pub volume_sats: u64,
    pub maker_id: [u8; 20],
    pub taker_id: [u8; 20],
}

impl TradeLayerFill {
    pub fn leaf_hash(&self) -> [u8; 32] {
        let encoded = borsh::to_vec(self).expect("TradeLayerFill Borsh serialization infallible");
        tagged_hash(b"SatsHedgeZero/TradeLayerFillLeaf/v0", &encoded)
    }
}

/// Binary SHA-256 Merkle inclusion proof for an individual TradeLayer fill.
#[derive(
    Debug, Clone, PartialEq, Eq, Serialize, Deserialize, BorshSerialize, BorshDeserialize,
)]
pub struct MerkleInclusionProof {
    pub leaf_index: u32,
    pub leaf_hash: [u8; 32],
    /// `(sibling_hash, sibling_is_right)` from bottom leaf to root.
    pub siblings: Vec<([u8; 32], bool)>,
}

impl MerkleInclusionProof {
    pub fn verify(&self, expected_root: &[u8; 32]) -> bool {
        let mut acc = self.leaf_hash;
        for &(sib, sib_is_right) in &self.siblings {
            acc = if sib_is_right {
                merkle_branch(&acc, &sib)
            } else {
                merkle_branch(&sib, &acc)
            };
        }
        &acc == expected_root
    }
}

fn merkle_branch(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"SatsHedgeZero/MerkleBranch/v0");
    h.update(left);
    h.update(right);
    h.finalize().into()
}

/// Computes a binary Merkle root and per-leaf inclusion proofs.
pub fn compute_merkle_tree(leaves: &[[u8; 32]]) -> ([u8; 32], Vec<MerkleInclusionProof>) {
    if leaves.is_empty() {
        return ([0u8; 32], Vec::new());
    }
    let mut proofs: Vec<MerkleInclusionProof> = leaves
        .iter()
        .enumerate()
        .map(|(idx, &leaf_hash)| MerkleInclusionProof {
            leaf_index: idx as u32,
            leaf_hash,
            siblings: Vec::new(),
        })
        .collect();

    let mut level: Vec<[u8; 32]> = leaves.to_vec();
    // Track which original leaf indices belong to each node in `level`.
    let mut groups: Vec<Vec<usize>> = (0..leaves.len()).map(|i| vec![i]).collect();

    while level.len() > 1 {
        let mut next_level = Vec::with_capacity(level.len().div_ceil(2));
        let mut next_groups = Vec::with_capacity(level.len().div_ceil(2));

        for chunk_idx in (0..level.len()).step_by(2) {
            let left_hash = level[chunk_idx];
            let (right_hash, right_group) = if chunk_idx + 1 < level.len() {
                (level[chunk_idx + 1], groups[chunk_idx + 1].clone())
            } else {
                (left_hash, Vec::new())
            };

            for &orig_idx in &groups[chunk_idx] {
                proofs[orig_idx].siblings.push((right_hash, true));
            }
            for &orig_idx in &right_group {
                proofs[orig_idx].siblings.push((left_hash, false));
            }

            let mut merged = groups[chunk_idx].clone();
            merged.extend(right_group);
            next_groups.push(merged);
            next_level.push(merkle_branch(&left_hash, &right_hash));
        }

        level = next_level;
        groups = next_groups;
    }

    (level[0], proofs)
}

/// Filter policy for computing manipulation-resistant TradeLayer VWAP.
#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
pub struct TradeLayerVwapConfig {
    pub min_fill_sats: u64,
    pub min_qualifying_fills: usize,
    /// Rejects fills deviating more than `max_median_deviation_bps` from unweighted median.
    pub max_median_deviation_bps: u64,
}

impl Default for TradeLayerVwapConfig {
    fn default() -> Self {
        Self {
            min_fill_sats: 10_000,
            min_qualifying_fills: 2,
            max_median_deviation_bps: 1_500, // 15% outlier circuit breaker
        }
    }
}

/// Borsh-serializable TradeLayer VWAP window proof verifiable by NEAR fraud-proof contracts.
#[derive(
    Debug, Clone, PartialEq, Eq, Serialize, Deserialize, BorshSerialize, BorshDeserialize,
)]
pub struct TradeLayerVwapProof {
    pub property_pair: String,
    pub start_block: u64,
    pub end_block: u64,
    pub window_close_unix: u64,
    pub vwap_price_usd: u64,
    pub total_volume_sats: u64,
    pub qualifying_fill_count: u32,
    pub fills_merkle_root: [u8; 32],
    pub witness_pubkeys_x: Vec<[u8; 32]>,
    pub witness_signatures: Vec<Bip340Signature>,
}

impl TradeLayerVwapProof {
    pub fn signing_digest(&self) -> [u8; 32] {
        let mut buf = Vec::with_capacity(96);
        buf.extend_from_slice(&(self.property_pair.len() as u32).to_le_bytes());
        buf.extend_from_slice(self.property_pair.as_bytes());
        buf.extend_from_slice(&self.start_block.to_le_bytes());
        buf.extend_from_slice(&self.end_block.to_le_bytes());
        buf.extend_from_slice(&self.window_close_unix.to_le_bytes());
        buf.extend_from_slice(&self.vwap_price_usd.to_le_bytes());
        buf.extend_from_slice(&self.total_volume_sats.to_le_bytes());
        buf.extend_from_slice(&self.qualifying_fill_count.to_le_bytes());
        buf.extend_from_slice(&self.fills_merkle_root);
        tagged_hash(b"SatsHedgeZero/TradeLayerVwapDigest/v0", &buf)
    }

    /// Verifies that at least `min_witnesses` trusted TradeLayer indexers signed this VWAP window.
    pub fn verify_witness_quorum(
        &self,
        trusted_witnesses: &[[u8; 32]],
        min_witnesses: usize,
    ) -> Result<(), OracleError> {
        if self.witness_pubkeys_x.len() != self.witness_signatures.len()
            || self.witness_pubkeys_x.len() < min_witnesses
        {
            return Err(OracleError::InsufficientQuorum {
                got: self.witness_pubkeys_x.len(),
                required: min_witnesses,
            });
        }
        let digest = self.signing_digest();
        let mut seen = Vec::with_capacity(self.witness_pubkeys_x.len());
        for (pk, sig) in self.witness_pubkeys_x.iter().zip(&self.witness_signatures) {
            if !trusted_witnesses.contains(pk) || seen.contains(pk) {
                return Err(OracleError::UntrustedFeedSigner);
            }
            bip340_verify(pk, &digest, sig)?;
            seen.push(*pk);
        }
        Ok(())
    }
}

/// Computes filtered TradeLayer VWAP, Merkle tree proofs, and witness-signed `TradeLayerVwapProof`.
pub fn build_tradelayer_vwap_proof(
    property_pair: &str,
    start_block: u64,
    end_block: u64,
    window_close_unix: u64,
    raw_fills: &[TradeLayerFill],
    cfg: &TradeLayerVwapConfig,
    witness_secrets: &[[u8; 32]],
) -> Result<(TradeLayerVwapProof, Vec<MerkleInclusionProof>), OracleError> {
    // Pass 1: block range, pair, dust, and self-cross wash trade filter.
    let prefiltered: Vec<&TradeLayerFill> = raw_fills
        .iter()
        .filter(|f| {
            f.property_pair == property_pair
                && f.block_height >= start_block
                && f.block_height <= end_block
                && f.volume_sats >= cfg.min_fill_sats
                && f.price_usd > 0
                && f.maker_id != f.taker_id
        })
        .collect();

    let min_fills = cfg.min_qualifying_fills.max(1);
    if prefiltered.len() < min_fills {
        return Err(OracleError::InsufficientLiquidity {
            fills: prefiltered.len(),
            required: min_fills,
        });
    }

    // Pass 2: median outlier filter.
    let mut prices: Vec<u64> = prefiltered.iter().map(|f| f.price_usd).collect();
    prices.sort_unstable();
    let median = prices[prices.len() / 2];

    let qualifying: Vec<&TradeLayerFill> = prefiltered
        .into_iter()
        .filter(|f| {
            let diff = f.price_usd.abs_diff(median) as u128;
            let bps = (diff * 10_000) / (median as u128);
            bps <= cfg.max_median_deviation_bps as u128
        })
        .collect();

    if qualifying.len() < min_fills {
        return Err(OracleError::InsufficientLiquidity {
            fills: qualifying.len(),
            required: min_fills,
        });
    }

    let mut weighted_sum: u128 = 0;
    let mut total_vol: u128 = 0;
    let mut leaf_hashes = Vec::with_capacity(qualifying.len());

    for fill in &qualifying {
        let term = (fill.price_usd as u128)
            .checked_mul(fill.volume_sats as u128)
            .ok_or(OracleError::InvalidObservation("TradeLayer VWAP weighted_sum mul overflow"))?;
        weighted_sum = weighted_sum
            .checked_add(term)
            .ok_or(OracleError::InvalidObservation("TradeLayer VWAP weighted_sum overflow"))?;
        total_vol = total_vol
            .checked_add(fill.volume_sats as u128)
            .ok_or(OracleError::InvalidObservation("TradeLayer VWAP total_vol overflow"))?;
        leaf_hashes.push(fill.leaf_hash());
    }
    if total_vol == 0 {
        return Err(OracleError::InvalidObservation("TradeLayer VWAP zero volume"));
    }
    let total_volume_sats = u64::try_from(total_vol)
        .map_err(|_| OracleError::InvalidObservation("TradeLayer total_volume_sats u64 overflow"))?;
    let qualifying_fill_count = u32::try_from(qualifying.len())
        .map_err(|_| OracleError::InvalidObservation("TradeLayer fill count u32 overflow"))?;

    let vwap_price_usd = u64::try_from(
        weighted_sum
            .checked_add(total_vol / 2)
            .ok_or(OracleError::InvalidObservation("TradeLayer VWAP rounding overflow"))?
            / total_vol,
    )
    .map_err(|_| OracleError::InvalidObservation("TradeLayer VWAP u64 overflow"))?;
    let (fills_merkle_root, inclusion_proofs) = compute_merkle_tree(&leaf_hashes);

    let mut proof = TradeLayerVwapProof {
        property_pair: property_pair.to_string(),
        start_block,
        end_block,
        window_close_unix,
        vwap_price_usd,
        total_volume_sats,
        qualifying_fill_count,
        fills_merkle_root,
        witness_pubkeys_x: Vec::with_capacity(witness_secrets.len()),
        witness_signatures: Vec::with_capacity(witness_secrets.len()),
    };

    let digest = proof.signing_digest();
    for sk in witness_secrets {
        let pk_x = shz_dlc::pubkey_x_from_secret(sk)?;
        let sig = bip340_sign(sk, &digest)?;
        proof.witness_pubkeys_x.push(pk_x);
        proof.witness_signatures.push(sig);
    }

    Ok((proof, inclusion_proofs))
}
