//! Native SLH-DSA adapter for the pinned private-regtest Core prototype.

use fips205::{
    slh_dsa_sha2_128s::{PrivateKey, PublicKey, SIG_LEN},
    traits::{SerDes, Signer, Verifier},
};
use rand_core::CryptoRngCore;

use super::{Compiled, Error, Path};
use crate::{
    mnr02::{SIGHASH_DEFAULT, SegwitTx},
    signing_target::tap_leaf_hash,
};

/// A caller establishes these facts from its trusted node's RPC. The
/// additional offline requirement limits the lab profile to isolated chains.
pub struct RegtestDeployment(());

impl RegtestDeployment {
    pub fn checked(
        chain: &str,
        network_active: bool,
        p2mr_active: bool,
        pqsig_active: bool,
    ) -> Result<Self, Error> {
        if chain != "regtest" || network_active || !p2mr_active || !pqsig_active {
            return Err(Error::Activation);
        }
        Ok(Self(()))
    }

    pub fn funding_script<'a>(&self, policy: &'a Compiled) -> Result<&'a [u8], Error> {
        if policy.experimental_merkle_root().is_none() {
            return Err(Error::Invalid("expected the experimental P2MR descriptor"));
        }
        Ok(&policy.script_pubkey)
    }

    pub fn sign(
        &self,
        policy: &Compiled,
        tx: &SegwitTx,
        index: usize,
        path: Path,
        key: &PrivateKey,
        rng: &mut impl CryptoRngCore,
    ) -> Result<Vec<Vec<u8>>, Error> {
        let expected = policy.experimental_key(path).ok_or(Error::Signature)?;
        if expected != key.get_public_key().into_bytes() {
            return Err(Error::Signature);
        }
        let digest = tapsighash(policy, tx, index, path)?;
        let signature = sign_digest(key, &digest, rng)?;
        let spending = policy.path(path);
        let control = spending.control_block.as_ref().ok_or(Error::Signature)?;
        Ok(vec![signature, spending.script.clone(), control.clone()])
    }

    pub fn verify(
        &self,
        policy: &Compiled,
        tx: &SegwitTx,
        index: usize,
        path: Path,
    ) -> Result<(), Error> {
        let key = policy.experimental_key(path).ok_or(Error::Signature)?;
        let digest = tapsighash(policy, tx, index, path)?;
        let [signature, script, control] = tx.inputs[index].witness.as_slice() else {
            return Err(Error::Signature);
        };
        let spending = policy.path(path);
        if script != &spending.script || Some(control) != spending.control_block.as_ref() {
            return Err(Error::Signature);
        }
        verify_digest(key, &digest, signature)
    }
}

pub(crate) fn sign_digest(
    key: &PrivateKey,
    digest: &[u8; 32],
    rng: &mut impl CryptoRngCore,
) -> Result<Vec<u8>, Error> {
    Ok(key
        .try_sign_with_rng(rng, digest, &[], true)
        .map_err(|_| Error::Signature)?
        .to_vec())
}

pub(crate) fn verify_digest(
    key: [u8; 32],
    digest: &[u8; 32],
    signature: &[u8],
) -> Result<(), Error> {
    let signature: &[u8; SIG_LEN] = signature.try_into().map_err(|_| Error::Signature)?;
    let key = PublicKey::try_from_bytes(key).map_err(|_| Error::Signature)?;
    if !key.verify(digest, signature, &[]) {
        return Err(Error::Signature);
    }
    Ok(())
}

fn tapsighash(
    policy: &Compiled,
    tx: &SegwitTx,
    index: usize,
    path: Path,
) -> Result<[u8; 32], Error> {
    policy.validate_input(tx, index, path)?;
    let leaf = tap_leaf_hash(&policy.path(path).script);
    // DarkincStudio's key_version 2 domain separation for SLH-DSA-SHA2-128s.
    Ok(tx.tapscript_sighash(index, SIGHASH_DEFAULT, Some(&leaf), 2)?)
}
