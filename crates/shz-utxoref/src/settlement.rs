//! Versioned reserve funding and explicit recovery paths.

use bitcoin::{Amount, EcdsaSighashType, Script, consensus, hashes::Hash, sighash::SighashCache};
use k256::ecdsa::{
    Signature, SigningKey, VerifyingKey,
    signature::hazmat::{PrehashSigner, PrehashVerifier},
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use shz_dlc::{Bip340Signature, bip340_sign, bip340_verify, pubkey_x_from_secret};
use thiserror::Error;

use crate::{
    UtxoRefError,
    mnr02::{SIGHASH_DEFAULT, SegwitTx},
    signing_target::{
        LEAF_VERSION_TAPSCRIPT, compact_size, derive_utxoref_funding_paths, push_script_num,
        tap_branch_hash, tap_leaf_hash,
    },
};

pub(crate) const MAX_VALUE_SATS: u64 = 21_000_000 * 100_000_000;
const MAX_ECDSA_WITNESS: usize = 73;
const RELATIVE_LOCK_DISABLE: u32 = 1 << 31;
const RELATIVE_LOCK_TIME_UNITS: u32 = 1 << 22;
pub const RBF_SEQUENCE: u32 = 0xffff_fffd;

#[derive(Debug, Error)]
pub enum Error {
    #[error("invalid settlement descriptor: {0}")]
    Invalid(&'static str),
    #[error("experimental P2MR cannot be emitted by the reserve funding API")]
    Activation,
    #[error("transaction does not match the selected settlement output")]
    Prevout,
    #[error("transaction does not enforce the selected relative recovery lock")]
    RecoveryLock,
    #[error("the signing key or signature does not satisfy the selected path")]
    Signature,
    #[error("invalid amount, fee rate or transaction weight")]
    Amount,
    #[error("transaction serialization: {0}")]
    Transaction(#[from] consensus::encode::Error),
    #[error("UTXORef signing target: {0}")]
    UtxoRef(#[from] UtxoRefError),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "version", content = "policy", deny_unknown_fields)]
pub enum Descriptor {
    #[serde(rename = "1")]
    V1(PolicyV1),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum PolicyV1 {
    P2trUtxoref {
        party_keys: [[u8; 32]; 2],
        refund_csv_blocks: u16,
    },
    P2wshReserve {
        party_keys: [String; 2],
        recovery_key: String,
        recovery_csv_blocks: u16,
    },
    /// DarkincStudio prototype. These bytes are distinct from a standard BIP-360 spending policy.
    P2mrSlhDsa {
        primary_key: [u8; 32],
        recovery_key: [u8; 32],
        recovery_csv_blocks: u16,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Path {
    Primary,
    Recovery,
}

#[derive(Debug, Clone)]
pub struct SpendPath {
    pub script: Vec<u8>,
    pub control_block: Option<Vec<u8>>,
    pub csv_blocks: u16,
    stack_item_sizes: Vec<usize>,
}

impl SpendPath {
    /// BIP68's height-based sequence for recovery. Both paths opt in to RBF
    /// where relay nodes still apply the BIP125 signaling rule.
    pub fn sequence(&self) -> u32 {
        if self.csv_blocks == 0 {
            RBF_SEQUENCE
        } else {
            u32::from(self.csv_blocks)
        }
    }

    /// Complete per-input witness bytes, including count and item lengths.
    pub fn max_witness_bytes(&self) -> usize {
        let sizes = self
            .stack_item_sizes
            .iter()
            .copied()
            .chain([self.script.len()])
            .chain(self.control_block.iter().map(Vec::len));
        compact_size(sizes.clone().count()).len()
            + sizes
                .map(|size| compact_size(size).len() + size)
                .sum::<usize>()
    }
}

#[derive(Debug, Clone)]
enum Scheme {
    P2tr {
        parties: [[u8; 32]; 2],
    },
    P2wsh {
        primary: [[u8; 33]; 2],
        recovery: [u8; 33],
    },
    P2mr {
        primary: [u8; 32],
        recovery: [u8; 32],
    },
}

#[derive(Debug, Clone)]
pub struct Compiled {
    scheme: Scheme,
    script_pubkey: Vec<u8>,
    primary: SpendPath,
    recovery: SpendPath,
}

impl Descriptor {
    pub fn compile(&self) -> Result<Compiled, Error> {
        let Self::V1(policy) = self;
        match policy {
            PolicyV1::P2trUtxoref {
                party_keys,
                refund_csv_blocks,
            } => {
                let (funding, [(primary, primary_control), (recovery, recovery_control)]) =
                    derive_utxoref_funding_paths(party_keys[0], party_keys[1], *refund_csv_blocks)?;
                Ok(Compiled {
                    scheme: Scheme::P2tr {
                        parties: funding.party_pubkeys_sorted,
                    },
                    script_pubkey: funding.script_pubkey,
                    primary: SpendPath {
                        script: primary,
                        control_block: Some(primary_control),
                        csv_blocks: 0,
                        stack_item_sizes: vec![64; 2],
                    },
                    recovery: SpendPath {
                        script: recovery,
                        control_block: Some(recovery_control),
                        csv_blocks: *refund_csv_blocks,
                        stack_item_sizes: vec![64; 2],
                    },
                })
            }
            PolicyV1::P2wshReserve {
                party_keys,
                recovery_key,
                recovery_csv_blocks,
            } => {
                let mut primary = [
                    compressed_key(&party_keys[0])?,
                    compressed_key(&party_keys[1])?,
                ];
                primary.sort_unstable();
                let recovery = compressed_key(recovery_key)?;
                if primary[0][1..] == primary[1][1..]
                    || primary.iter().any(|key| key[1..] == recovery[1..])
                {
                    return Err(Error::Invalid(
                        "all reserve keys must use independent x coordinates",
                    ));
                }
                let delay = relative_lock_script(*recovery_csv_blocks)?;
                let mut script = vec![0x63, 0x52]; // IF 2
                for key in primary {
                    script.push(33);
                    script.extend(key);
                }
                script.extend([0x52, 0xae, 0x67]); // 2 CHECKMULTISIG ELSE
                script.extend(delay);
                script.push(33);
                script.extend(recovery);
                script.extend([0xac, 0x68]); // CHECKSIG ENDIF
                let program: [u8; 32] = Sha256::digest(&script).into();
                Ok(Compiled {
                    scheme: Scheme::P2wsh { primary, recovery },
                    script_pubkey: witness_program(0x00, &program),
                    primary: SpendPath {
                        script: script.clone(),
                        control_block: None,
                        csv_blocks: 0,
                        stack_item_sizes: vec![0, MAX_ECDSA_WITNESS, MAX_ECDSA_WITNESS, 1],
                    },
                    recovery: SpendPath {
                        script,
                        control_block: None,
                        csv_blocks: *recovery_csv_blocks,
                        stack_item_sizes: vec![MAX_ECDSA_WITNESS, 0],
                    },
                })
            }
            PolicyV1::P2mrSlhDsa {
                primary_key,
                recovery_key,
                recovery_csv_blocks,
            } => {
                if primary_key == recovery_key || [primary_key, recovery_key].contains(&&[0; 32]) {
                    return Err(Error::Invalid(
                        "experimental primary and recovery keys must be distinct and nonzero",
                    ));
                }
                let primary = pq_check_script(primary_key);
                let mut recovery = relative_lock_script(*recovery_csv_blocks)?;
                recovery.extend(pq_check_script(recovery_key));
                let primary_hash = tap_leaf_hash(&primary);
                let recovery_hash = tap_leaf_hash(&recovery);
                let root = tap_branch_hash(&primary_hash, &recovery_hash);
                let control = |sibling: [u8; 32]| {
                    let mut block = vec![LEAF_VERSION_TAPSCRIPT | 1];
                    block.extend(sibling);
                    block
                };
                Ok(Compiled {
                    scheme: Scheme::P2mr {
                        primary: *primary_key,
                        recovery: *recovery_key,
                    },
                    script_pubkey: witness_program(0x52, &root),
                    primary: SpendPath {
                        script: primary,
                        control_block: Some(control(recovery_hash)),
                        csv_blocks: 0,
                        stack_item_sizes: vec![7856],
                    },
                    recovery: SpendPath {
                        script: recovery,
                        control_block: Some(control(primary_hash)),
                        csv_blocks: *recovery_csv_blocks,
                        stack_item_sizes: vec![7856],
                    },
                })
            }
        }
    }
}

impl Compiled {
    pub fn funding_script(&self) -> Result<&[u8], Error> {
        match self.scheme {
            Scheme::P2tr { .. } | Scheme::P2wsh { .. } => Ok(&self.script_pubkey),
            Scheme::P2mr { .. } => Err(Error::Activation),
        }
    }

    /// The research commitment is available for vector comparison and audit.
    pub fn experimental_merkle_root(&self) -> Option<[u8; 32]> {
        match self.scheme {
            Scheme::P2mr { .. } => {
                Some(self.script_pubkey[2..].try_into().expect("32-byte program"))
            }
            _ => None,
        }
    }

    pub fn path(&self, path: Path) -> &SpendPath {
        match path {
            Path::Primary => &self.primary,
            Path::Recovery => &self.recovery,
        }
    }

    pub(crate) fn matches(&self, script: &[u8]) -> bool {
        self.script_pubkey == script
    }

    pub(crate) fn shares_key(&self, other: &Self) -> bool {
        let keys = self.classical_x_coordinates();
        other
            .classical_x_coordinates()
            .iter()
            .any(|key| keys.contains(key))
    }

    fn classical_x_coordinates(&self) -> Vec<&[u8]> {
        match &self.scheme {
            Scheme::P2tr { parties } => vec![&parties[0], &parties[1], &self.script_pubkey[2..]],
            Scheme::P2wsh { primary, recovery } => {
                vec![&primary[0][1..], &primary[1][1..], &recovery[1..]]
            }
            Scheme::P2mr { .. } => Vec::new(),
        }
    }

    fn validate_input(&self, tx: &SegwitTx, index: usize, path: Path) -> Result<(), Error> {
        let input = tx.inputs.get(index).ok_or(Error::Prevout)?;
        if !self.matches(&input.prevout_script_pubkey)
            || !(1..=MAX_VALUE_SATS).contains(&input.prevout_value_sats)
        {
            return Err(Error::Prevout);
        }
        let csv = self.path(path).csv_blocks;
        if csv != 0
            && (!matches!(tx.version, 2 | 3)
                || input.sequence & (RELATIVE_LOCK_DISABLE | RELATIVE_LOCK_TIME_UNITS) != 0
                || (input.sequence & 0xffff) < u32::from(csv))
        {
            return Err(Error::RecoveryLock);
        }
        Ok(())
    }

    fn validate_standard_spend(
        &self,
        tx: &SegwitTx,
        index: usize,
        path: Path,
    ) -> Result<(), Error> {
        self.validate_input(tx, index, path)?;
        if tx
            .outputs
            .iter()
            .any(|(_, script)| uses_unassigned_witness_version(script))
        {
            return Err(Error::Activation);
        }
        Ok(())
    }

    pub fn sign_p2tr(
        &self,
        tx: &SegwitTx,
        index: usize,
        path: Path,
        keys: &[[u8; 32]; 2],
    ) -> Result<Vec<Vec<u8>>, Error> {
        let Scheme::P2tr { parties } = self.scheme else {
            return Err(Error::Signature);
        };
        self.validate_standard_spend(tx, index, path)?;
        let spending = self.path(path);
        let mut order = [
            (
                pubkey_x_from_secret(&keys[0]).map_err(|_| Error::Signature)?,
                &keys[0],
            ),
            (
                pubkey_x_from_secret(&keys[1]).map_err(|_| Error::Signature)?,
                &keys[1],
            ),
        ];
        order.sort_unstable_by_key(|(public, _)| *public);
        if order.map(|(public, _)| public) != parties {
            return Err(Error::Signature);
        }
        let leaf = tap_leaf_hash(&spending.script);
        let digest = tx.bip341_sighash(index, SIGHASH_DEFAULT, Some(&leaf))?;
        let mut witness = Vec::with_capacity(4);
        for (_, key) in order.into_iter().rev() {
            witness.push(
                bip340_sign(key, &digest)
                    .map_err(|_| Error::Signature)?
                    .to_bytes()
                    .to_vec(),
            );
        }
        witness.push(spending.script.clone());
        witness.push(spending.control_block.clone().ok_or(Error::Signature)?);
        Ok(witness)
    }

    pub fn verify_p2tr(&self, tx: &SegwitTx, index: usize, path: Path) -> Result<(), Error> {
        let Scheme::P2tr { parties } = self.scheme else {
            return Err(Error::Signature);
        };
        self.validate_standard_spend(tx, index, path)?;
        let spending = self.path(path);
        let [second, first, script, control] = tx.inputs[index].witness.as_slice() else {
            return Err(Error::Signature);
        };
        if script != &spending.script || Some(control) != spending.control_block.as_ref() {
            return Err(Error::Signature);
        }
        let leaf = tap_leaf_hash(script);
        let digest = tx.bip341_sighash(index, SIGHASH_DEFAULT, Some(&leaf))?;
        for (public, bytes) in parties.iter().zip([first, second]) {
            let bytes: &[u8; 64] = bytes.as_slice().try_into().map_err(|_| Error::Signature)?;
            let (r_x, s) = bytes.split_at(32);
            let sig = Bip340Signature {
                r_x: r_x.try_into().unwrap(),
                s: s.try_into().unwrap(),
            };
            bip340_verify(public, &digest, &sig).map_err(|_| Error::Signature)?;
        }
        Ok(())
    }

    fn p2wsh_digest(&self, tx: &SegwitTx, index: usize, path: Path) -> Result<[u8; 32], Error> {
        self.validate_standard_spend(tx, index, path)?;
        let unsigned: bitcoin::Transaction = consensus::deserialize(&tx.serialize_unsigned())?;
        let amount = Amount::from_sat(tx.inputs[index].prevout_value_sats);
        let script = Script::from_bytes(&self.path(path).script);
        Ok(SighashCache::new(&unsigned)
            .p2wsh_signature_hash(index, script, amount, EcdsaSighashType::All)
            .map_err(|_| Error::Prevout)?
            .to_byte_array())
    }

    /// Produce the exact BIP143 SIGHASH_ALL witness under the reserve policy.
    /// Cooperative signatures are ordered by the committed BIP67 keys.
    pub fn sign_p2wsh(
        &self,
        tx: &SegwitTx,
        index: usize,
        path: Path,
        keys: &[&SigningKey],
    ) -> Result<Vec<Vec<u8>>, Error> {
        let expected = self.p2wsh_keys(path)?;
        if expected.len() != keys.len() {
            return Err(Error::Signature);
        }
        let sighash = self.p2wsh_digest(tx, index, path)?;
        let mut signatures = Vec::with_capacity(expected.len());
        for public in expected {
            let signer = keys
                .iter()
                .find(|key| key.verifying_key().to_encoded_point(true).as_bytes() == public)
                .ok_or(Error::Signature)?;
            let signature: Signature = signer
                .sign_prehash(&sighash)
                .map_err(|_| Error::Signature)?;
            let signature = signature.normalize_s().unwrap_or(signature);
            let mut encoded = signature.to_der().as_bytes().to_vec();
            encoded.push(EcdsaSighashType::All.to_u32() as u8);
            signatures.push(encoded);
        }
        Ok(self.p2wsh_witness(path, signatures))
    }

    pub fn verify_p2wsh(&self, tx: &SegwitTx, index: usize, path: Path) -> Result<(), Error> {
        let expected = self.p2wsh_keys(path)?;
        let sighash = self.p2wsh_digest(tx, index, path)?;
        let witness = &tx.inputs[index].witness;
        let signatures = match (path, witness.as_slice()) {
            (Path::Primary, [dummy, first, second, selector, script])
                if dummy.is_empty() && selector == &[1] && script == &self.primary.script =>
            {
                vec![first, second]
            }
            (Path::Recovery, [signature, selector, script])
                if selector.is_empty() && script == &self.recovery.script =>
            {
                vec![signature]
            }
            _ => return Err(Error::Signature),
        };
        for (signature, key) in signatures.into_iter().zip(expected) {
            let (hash_type, der) = signature.split_last().ok_or(Error::Signature)?;
            if *hash_type != EcdsaSighashType::All.to_u32() as u8 {
                return Err(Error::Signature);
            }
            let signature = Signature::from_der(der).map_err(|_| Error::Signature)?;
            if signature.normalize_s().is_some() {
                return Err(Error::Signature);
            }
            VerifyingKey::from_sec1_bytes(key)
                .map_err(|_| Error::Signature)?
                .verify_prehash(&sighash, &signature)
                .map_err(|_| Error::Signature)?;
        }
        Ok(())
    }

    fn p2wsh_keys(&self, path: Path) -> Result<&[[u8; 33]], Error> {
        let Scheme::P2wsh { primary, recovery } = &self.scheme else {
            return Err(Error::Signature);
        };
        Ok(match path {
            Path::Primary => primary,
            Path::Recovery => std::slice::from_ref(recovery),
        })
    }

    fn p2wsh_witness(&self, path: Path, mut signatures: Vec<Vec<u8>>) -> Vec<Vec<u8>> {
        let mut witness = Vec::new();
        if path == Path::Primary {
            witness.push(Vec::new());
        }
        witness.append(&mut signatures);
        witness.push(if path == Path::Primary {
            vec![1]
        } else {
            Vec::new()
        });
        witness.push(self.path(path).script.clone());
        witness
    }

    pub fn experimental_key(&self, path: Path) -> Option<[u8; 32]> {
        match self.scheme {
            Scheme::P2mr { primary, recovery } => Some(match path {
                Path::Primary => primary,
                Path::Recovery => recovery,
            }),
            _ => None,
        }
    }
}

fn compressed_key(encoded: &str) -> Result<[u8; 33], Error> {
    let mut key = [0; 33];
    if hex::decode_to_slice(encoded, &mut key).is_err()
        || !matches!(key[0], 2 | 3)
        || VerifyingKey::from_sec1_bytes(&key).is_err()
    {
        return Err(Error::Invalid("expected a compressed secp256k1 public key"));
    }
    Ok(key)
}

fn relative_lock_script(blocks: u16) -> Result<Vec<u8>, Error> {
    if blocks == 0 {
        return Err(Error::Invalid("recovery delay must be positive"));
    }
    let mut script = push_script_num(u64::from(blocks));
    script.extend([0xb2, 0x75]); // CHECKSEQUENCEVERIFY DROP
    Ok(script)
}

fn witness_program(opcode: u8, program: &[u8; 32]) -> Vec<u8> {
    let mut script = vec![opcode, 32];
    script.extend(program);
    script
}

fn pq_check_script(key: &[u8; 32]) -> Vec<u8> {
    let mut script = vec![32];
    script.extend(key);
    script.push(0xd3); // DarkincStudio OP_CHECKSLHSIG, after the experimental deployment.
    script
}

fn uses_unassigned_witness_version(script: &[u8]) -> bool {
    match script {
        [0x51, 0x02, 0x4e, 0x73] => false, // BIP433 P2A
        [version @ 0x51..=0x60, push @ 2..=40, program @ ..] => {
            program.len() == usize::from(*push) && (*version != 0x51 || *push != 32)
        }
        _ => false,
    }
}

#[cfg(feature = "experimental-p2mr")]
pub mod experimental;
