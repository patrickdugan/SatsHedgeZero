//! PQ-03: public-key exposure inventory and isolated funding templates.
//!
//! Existing UTXORef Taproot signing remains unchanged. P2WSH hides its script until
//! reveal; spending still requires classical ECDSA. P2MR templates are restricted
//! to an explicitly activated experimental regtest profile.

use k256::PublicKey;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
use thiserror::Error;

pub type Hash = [u8; 32];
/// SHA256 of BIP-360 at bitcoin/bips 1c7f8c0385d6984efd52e6e05f9cc087f9608b54.
pub const P2MR_SPEC_SHA256: Hash = [
    208, 16, 211, 236, 96, 188, 4, 160, 73, 150, 11, 98, 147, 148, 51, 167, 83, 1, 197, 125, 136,
    201, 231, 126, 204, 154, 72, 244, 253, 12, 175, 205,
];

#[derive(Debug, Error, PartialEq, Eq)]
pub enum PqFundingError {
    #[error("invalid or duplicate compressed funding key")]
    FundingKey,
    #[error("duplicate outpoint in exposure inventory")]
    DuplicateOutpoint,
    #[error("invalid amount or overflowing exposure total")]
    Amount,
    #[error("P2MR requires an activated, pinned experimental regtest profile")]
    Activation,
    #[error("P2MR template requires two distinct nonempty bounded scripts")]
    Script,
    #[error("P2MR depth-zero or malformed control path")]
    ControlPath,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OutputKind {
    P2pk,
    P2pkh,
    P2sh,
    P2wpkh,
    P2wsh,
    P2tr,
    WitnessV2Candidate,
    Other,
}

pub fn classify_script(script: &[u8]) -> OutputKind {
    match script {
        [0x21, rest @ .., 0xac] if rest.len() == 33 => OutputKind::P2pk,
        [0x41, rest @ .., 0xac] if rest.len() == 65 => OutputKind::P2pk,
        [0x76, 0xa9, 0x14, rest @ .., 0x88, 0xac] if rest.len() == 20 => OutputKind::P2pkh,
        [0xa9, 0x14, rest @ .., 0x87] if rest.len() == 20 => OutputKind::P2sh,
        [0x00, 0x14, rest @ ..] if rest.len() == 20 => OutputKind::P2wpkh,
        [0x00, 0x20, rest @ ..] if rest.len() == 32 => OutputKind::P2wsh,
        [0x51, 0x20, rest @ ..] if rest.len() == 32 => OutputKind::P2tr,
        [0x52, 0x20, rest @ ..] if rest.len() == 32 => OutputKind::WitnessV2Candidate,
        _ => OutputKind::Other,
    }
}

/// A statement about off-chain disclosures must come from the wallet operator.
/// Absence of a visible chain spend cannot establish this property.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum KeyDisclosure {
    Exposed,
    OperatorAttestsHidden,
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Exposure {
    PublicCurveKey,
    RevealedOrReusedKey,
    HashHiddenOperatorAttested,
    Unestablished,
    RequiresConsensusActivation,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PublicUtxo {
    pub txid: Hash,
    pub vout: u32,
    pub value_sats: u64,
    pub script_pubkey: Vec<u8>,
    pub known_spend_or_script_reveal: bool,
    pub offchain_key_disclosure: KeyDisclosure,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExposureRow {
    pub txid: Hash,
    pub vout: u32,
    pub value_sats: u64,
    pub kind: OutputKind,
    pub exposure: Exposure,
    pub hash_commitment_bits: Option<u16>,
    pub short_exposure_protection_established: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExposureInventory {
    pub rows: Vec<ExposureRow>,
    pub total_sats: u64,
    pub exposed_sats: u64,
    pub unknown_or_activation_gated_sats: u64,
    pub operator_attested_hidden_sats: u64,
}

pub fn inventory(utxos: &[PublicUtxo]) -> Result<ExposureInventory, PqFundingError> {
    const MAX_MONEY: u64 = 21_000_000 * 100_000_000;
    let mut seen = BTreeSet::new();
    let mut result = ExposureInventory {
        rows: Vec::with_capacity(utxos.len()),
        total_sats: 0,
        exposed_sats: 0,
        unknown_or_activation_gated_sats: 0,
        operator_attested_hidden_sats: 0,
    };
    for utxo in utxos {
        if !seen.insert((utxo.txid, utxo.vout)) {
            return Err(PqFundingError::DuplicateOutpoint);
        }
        if utxo.value_sats > MAX_MONEY {
            return Err(PqFundingError::Amount);
        }
        result.total_sats = result
            .total_sats
            .checked_add(utxo.value_sats)
            .filter(|x| *x <= MAX_MONEY)
            .ok_or(PqFundingError::Amount)?;
        let kind = classify_script(&utxo.script_pubkey);
        let exposure = match kind {
            OutputKind::P2pk | OutputKind::P2tr => Exposure::PublicCurveKey,
            OutputKind::WitnessV2Candidate => Exposure::RequiresConsensusActivation,
            OutputKind::Other => Exposure::Unestablished,
            _ if utxo.known_spend_or_script_reveal
                || utxo.offchain_key_disclosure == KeyDisclosure::Exposed =>
            {
                Exposure::RevealedOrReusedKey
            }
            _ if utxo.offchain_key_disclosure == KeyDisclosure::OperatorAttestsHidden => {
                Exposure::HashHiddenOperatorAttested
            }
            _ => Exposure::Unestablished,
        };
        match exposure {
            Exposure::PublicCurveKey | Exposure::RevealedOrReusedKey => {
                result.exposed_sats += utxo.value_sats
            }
            Exposure::HashHiddenOperatorAttested => {
                result.operator_attested_hidden_sats += utxo.value_sats
            }
            _ => result.unknown_or_activation_gated_sats += utxo.value_sats,
        }
        result.rows.push(ExposureRow {
            txid: utxo.txid,
            vout: utxo.vout,
            value_sats: utxo.value_sats,
            kind,
            exposure,
            hash_commitment_bits: match kind {
                OutputKind::P2pkh | OutputKind::P2sh | OutputKind::P2wpkh => Some(160),
                OutputKind::P2wsh | OutputKind::WitnessV2Candidate => Some(256),
                _ => None,
            },
            short_exposure_protection_established: false,
        });
    }
    Ok(result)
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct P2wshFundingTemplate {
    /// Descriptor body. A wallet can add a BIP-380 checksum with getdescriptorinfo.
    pub descriptor_body: String,
    pub witness_script: Vec<u8>,
    pub script_pubkey: Vec<u8>,
    pub requires_ecdsa: bool,
}

/// BOLT-3/BIP-67 sorted 2-of-2 P2WSH funding template with valid distinct keys.
pub fn p2wsh_sorted_2of2(a: &[u8], b: &[u8]) -> Result<P2wshFundingTemplate, PqFundingError> {
    for key in [a, b] {
        if key.len() != 33 || !matches!(key[0], 2 | 3) || PublicKey::from_sec1_bytes(key).is_err() {
            return Err(PqFundingError::FundingKey);
        }
    }
    if a == b {
        return Err(PqFundingError::FundingKey);
    }
    let (first, second) = if a < b { (a, b) } else { (b, a) };
    let mut witness_script = vec![0x52, 0x21];
    witness_script.extend_from_slice(first);
    witness_script.push(0x21);
    witness_script.extend_from_slice(second);
    witness_script.extend_from_slice(&[0x52, 0xae]);
    let mut script_pubkey = vec![0, 32];
    script_pubkey.extend_from_slice(&Sha256::digest(&witness_script));
    Ok(P2wshFundingTemplate {
        descriptor_body: format!(
            "wsh(sortedmulti(2,{},{}))",
            hex::encode(first),
            hex::encode(second)
        ),
        witness_script,
        script_pubkey,
        requires_ecdsa: true,
    })
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct P2mrResearchGate {
    pub chain: String,
    pub node_bip360_active: bool,
    pub activation_height: u32,
    pub observed_height: u32,
    pub observed_block_hash: Hash,
    pub pinned_spec_sha256: Hash,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct P2mrResearchTemplate {
    pub script_pubkey: Vec<u8>,
    pub merkle_root: Hash,
    pub scripts: [Vec<u8>; 2],
    pub control_blocks: [Vec<u8>; 2],
    pub production_enabled: bool,
}

fn tagged_hash(tag: &[u8], bytes: &[u8]) -> Hash {
    let t = Sha256::digest(tag);
    let mut h = Sha256::new();
    h.update(t);
    h.update(t);
    h.update(bytes);
    h.finalize().into()
}

fn tapleaf(script: &[u8]) -> Hash {
    let mut data = vec![0xc0];
    if script.len() < 253 {
        data.push(script.len() as u8);
    } else {
        data.push(253);
        data.extend_from_slice(&(script.len() as u16).to_le_bytes());
    }
    data.extend_from_slice(script);
    tagged_hash(b"TapLeaf", &data)
}

fn tapbranch(a: Hash, b: Hash) -> Hash {
    let (x, y) = if a < b { (a, b) } else { (b, a) };
    tagged_hash(b"TapBranch", &[x.as_slice(), y.as_slice()].concat())
}

/// Build the current BIP-360 depth-one encoding. The caller supplies a locally
/// observed node capability; this function records a research gate, not a chain proof.
pub fn p2mr_research_template(
    scripts: [Vec<u8>; 2],
    gate: &P2mrResearchGate,
    expected_spec_sha256: Hash,
) -> Result<P2mrResearchTemplate, PqFundingError> {
    if gate.chain != "regtest"
        || !gate.node_bip360_active
        || gate.observed_height < gate.activation_height
        || gate.observed_block_hash == [0; 32]
        || expected_spec_sha256 != P2MR_SPEC_SHA256
        || gate.pinned_spec_sha256 != expected_spec_sha256
    {
        return Err(PqFundingError::Activation);
    }
    if scripts[0] == scripts[1] || scripts.iter().any(|s| s.is_empty() || s.len() > 10_000) {
        return Err(PqFundingError::Script);
    }
    let leaves = [tapleaf(&scripts[0]), tapleaf(&scripts[1])];
    let merkle_root = tapbranch(leaves[0], leaves[1]);
    let mut script_pubkey = vec![0x52, 0x20];
    script_pubkey.extend_from_slice(&merkle_root);
    let control = |sibling: Hash| {
        let mut c = vec![0xc1];
        c.extend_from_slice(&sibling);
        c
    };
    Ok(P2mrResearchTemplate {
        script_pubkey,
        merkle_root,
        scripts,
        control_blocks: [control(leaves[1]), control(leaves[0])],
        production_enabled: false,
    })
}

/// Validate commitment membership only. Tapscript execution is a separate node gate.
pub fn verify_p2mr_path(root: Hash, script: &[u8], control: &[u8]) -> Result<(), PqFundingError> {
    if script.is_empty()
        || script.len() > 10_000
        || control.len() < 33
        || control.len() > 1 + 128 * 32
        || !(control.len() - 1).is_multiple_of(32)
        || control[0] != 0xc1
    {
        return Err(PqFundingError::ControlPath);
    }
    let mut hash = tapleaf(script);
    for sibling in control[1..].as_chunks::<32>().0 {
        hash = tapbranch(hash, *sibling);
    }
    if hash != root {
        return Err(PqFundingError::ControlPath);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    const G: &str = "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798";
    const G2: &str = "02c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5";
    fn gate() -> P2mrResearchGate {
        P2mrResearchGate {
            chain: "regtest".into(),
            node_bip360_active: true,
            activation_height: 100,
            observed_height: 101,
            observed_block_hash: [1; 32],
            pinned_spec_sha256: P2MR_SPEC_SHA256,
        }
    }
    #[test]
    fn sorted_funding_matches_bolt3_and_rejects_invalid_keys() {
        let a = hex::decode(G).unwrap();
        let b = hex::decode(G2).unwrap();
        let x = p2wsh_sorted_2of2(&a, &b).unwrap();
        assert_eq!(x, p2wsh_sorted_2of2(&b, &a).unwrap());
        assert_eq!(x.witness_script.len(), 71);
        assert_eq!(
            &x.script_pubkey[2..],
            &Sha256::digest(&x.witness_script)[..]
        );
        assert!(p2wsh_sorted_2of2(&a, &a).is_err());
        assert!(p2wsh_sorted_2of2(&[0; 33], &b).is_err());
        assert!(p2wsh_sorted_2of2(&a[..32], &b).is_err());
    }
    #[test]
    fn taproot_nums_output_is_exposed_and_unknown_is_preserved() {
        let w = p2wsh_sorted_2of2(&hex::decode(G).unwrap(), &hex::decode(G2).unwrap()).unwrap();
        let mut tr = vec![0x51, 0x20];
        tr.extend_from_slice(&[3; 32]);
        let base = PublicUtxo {
            txid: [7; 32],
            vout: 0,
            value_sats: 1000,
            script_pubkey: tr,
            known_spend_or_script_reveal: false,
            offchain_key_disclosure: KeyDisclosure::OperatorAttestsHidden,
        };
        let rows = vec![
            base.clone(),
            PublicUtxo {
                vout: 1,
                script_pubkey: w.script_pubkey,
                offchain_key_disclosure: KeyDisclosure::Unknown,
                ..base
            },
        ];
        let report = inventory(&rows).unwrap();
        assert_eq!(report.exposed_sats, 1000);
        assert_eq!(report.unknown_or_activation_gated_sats, 1000);
        assert_eq!(report.rows[0].exposure, Exposure::PublicCurveKey);
        assert!(
            report
                .rows
                .iter()
                .all(|r| !r.short_exposure_protection_established)
        );
        assert!(inventory(&[rows[0].clone(), rows[0].clone()]).is_err());
    }
    #[test]
    fn disclosed_hash_keys_and_future_witness_outputs_fail_closed() {
        for (prefix, length) in [(vec![0, 20], 20), (vec![0, 32], 32), (vec![0x52, 32], 32)] {
            let mut script = prefix;
            script.extend(vec![9; length]);
            let u = PublicUtxo {
                txid: [1; 32],
                vout: 0,
                value_sats: 1,
                script_pubkey: script,
                known_spend_or_script_reveal: true,
                offchain_key_disclosure: KeyDisclosure::Exposed,
            };
            let r = inventory(&[u]).unwrap();
            assert_ne!(r.rows[0].exposure, Exposure::HashHiddenOperatorAttested);
        }
    }
    #[test]
    fn p2mr_requires_regtest_activation_and_spec_pin() {
        let scripts = [vec![0x51], vec![0x00]];
        let mut g = gate();
        for chain in ["main", "testnet4", "signet"] {
            g.chain = chain.into();
            assert!(p2mr_research_template(scripts.clone(), &g, P2MR_SPEC_SHA256).is_err());
        }
        g = gate();
        g.node_bip360_active = false;
        assert!(p2mr_research_template(scripts.clone(), &g, P2MR_SPEC_SHA256).is_err());
        g = gate();
        g.observed_height = 99;
        assert!(p2mr_research_template(scripts.clone(), &g, P2MR_SPEC_SHA256).is_err());
        assert!(p2mr_research_template(scripts, &gate(), [3; 32]).is_err());
    }
    #[test]
    fn p2mr_membership_rejects_depth_zero_and_tampering() {
        let t =
            p2mr_research_template([vec![0x51], vec![0x00]], &gate(), P2MR_SPEC_SHA256).unwrap();
        for i in 0..2 {
            verify_p2mr_path(t.merkle_root, &t.scripts[i], &t.control_blocks[i]).unwrap();
        }
        assert!(verify_p2mr_path(t.merkle_root, &t.scripts[0], &[0xc1]).is_err());
        assert!(verify_p2mr_path(t.merkle_root, &[0x52], &t.control_blocks[0]).is_err());
        let mut control = t.control_blocks[0].clone();
        control[0] = 0xc0;
        assert!(verify_p2mr_path(t.merkle_root, &t.scripts[0], &control).is_err());
        assert!(!t.production_enabled);
    }
}
