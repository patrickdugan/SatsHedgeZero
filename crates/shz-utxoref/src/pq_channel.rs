//! Bilateral commitment and revocation transactions for the gated PQ channel.

use std::collections::BTreeSet;

use bitcoin::Script;
use fips205::{
    slh_dsa_sha2_128s::PrivateKey,
    traits::{SerDes, Signer},
};
use hmac::{Hmac, Mac};
use rand_core::CryptoRngCore;
use sha2::{Digest, Sha256};
use shz_dlc::tagged_hash;
use thiserror::Error;

use crate::{
    UtxoRefError,
    mnr02::{SIGHASH_DEFAULT, SegwitTx, SegwitTxIn},
    settlement::{
        self, MAX_VALUE_SATS, RBF_SEQUENCE,
        experimental::{RegtestDeployment, sign_digest, verify_digest},
    },
    signing_target::{LEAF_VERSION_TAPSCRIPT, push_script_num, tap_branch_hash, tap_leaf_hash},
};

pub type Hash = [u8; 32];

#[derive(Debug, Error)]
pub enum Error {
    #[error("invalid channel terms or balance allocation")]
    Terms,
    #[error("funding prevout differs from the pinned channel")]
    Funding,
    #[error("commitment is not the next verified channel revision")]
    Revision,
    #[error("a prior commitment opening is incorrect")]
    Revocation,
    #[error("channel signer has the wrong key")]
    Key,
    #[error(transparent)]
    Native(#[from] settlement::Error),
    #[error(transparent)]
    Transaction(#[from] UtxoRefError),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Side {
    One,
    Two,
}

impl Side {
    fn index(self) -> usize {
        match self {
            Self::One => 0,
            Self::Two => 1,
        }
    }
    pub fn peer(self) -> Self {
        match self {
            Self::One => Self::Two,
            Self::Two => Self::One,
        }
    }
}

pub struct Terms {
    pub genesis: Hash,
    pub nonce: Hash,
    pub funding_keys: [Hash; 2],
    pub payout_keys: [Hash; 2],
    pub funding_sats: u64,
    pub commitment_fee_sats: u64,
    pub sweep_fee_sats: u64,
    pub delay_blocks: u16,
}

#[derive(Debug, Clone, Copy)]
pub struct State {
    pub revision: u64,
    pub balances: [u64; 2],
    pub revocation_locks: [Hash; 2],
}

pub struct Funding {
    terms: Terms,
    terms_id: Hash,
    policy: Tree,
    wallet: [Tree; 2],
}

impl Funding {
    pub fn compile(terms: Terms) -> Result<Self, Error> {
        let mut keys = BTreeSet::new();
        if terms.genesis == [0; 32]
            || terms.nonce == [0; 32]
            || !(1..=MAX_VALUE_SATS).contains(&terms.funding_sats)
            || !(1..terms.funding_sats).contains(&terms.commitment_fee_sats)
            || !(1..terms.funding_sats).contains(&terms.sweep_fee_sats)
            || terms.delay_blocks == 0
            || terms
                .funding_keys
                .iter()
                .chain(&terms.payout_keys)
                .any(|key| *key == [0; 32] || !keys.insert(*key))
        {
            return Err(Error::Terms);
        }
        let mut encoded = terms.genesis.to_vec();
        encoded.extend(terms.nonce);
        for key in terms.funding_keys.into_iter().chain(terms.payout_keys) {
            encoded.extend(key);
        }
        encoded.extend(terms.funding_sats.to_be_bytes());
        encoded.extend(terms.commitment_fee_sats.to_be_bytes());
        encoded.extend(terms.sweep_fee_sats.to_be_bytes());
        encoded.extend(terms.delay_blocks.to_be_bytes());
        let terms_id = tagged_hash(b"SHZ/PQChannel/terms/v1", &encoded);
        let mut dual = script_domain(&terms_id, 0);
        push_key(&mut dual, &terms.funding_keys[0], 0xd4);
        push_key(&mut dual, &terms.funding_keys[1], 0xd3);
        let policy = Tree::new(dual, vec![0x00]); // FALSE forces a nonzero-depth proof on the usable path.
        let wallet = terms.payout_keys.map(|key| {
            let mut single = script_domain(&terms_id, 1);
            push_key(&mut single, &key, 0xd3);
            Tree::new(single, vec![0x00])
        });
        Ok(Self {
            terms,
            terms_id,
            policy,
            wallet,
        })
    }

    pub fn script(&self, _node: &RegtestDeployment) -> &[u8] {
        &self.policy.program
    }
    pub fn amount(&self) -> u64 {
        self.terms.funding_sats
    }

    pub fn bind(
        &self,
        _node: &RegtestDeployment,
        txid: &str,
        vout: u32,
        value: u64,
        script: &[u8],
    ) -> Result<Channel<'_>, Error> {
        if value != self.amount() || script != self.policy.program {
            return Err(Error::Funding);
        }
        let input =
            SegwitTxIn::from_display_txid(txid, vout, RBF_SEQUENCE, value, script.to_vec())?;
        if input.outpoint[..32] == [0; 32] {
            return Err(Error::Funding);
        }
        let mut binding = self.terms_id.to_vec();
        binding.extend(input.outpoint);
        Ok(Channel {
            funding: self,
            input,
            id: tagged_hash(b"SHZ/PQChannel/id/v1", &binding),
        })
    }
}

pub struct Channel<'a> {
    funding: &'a Funding,
    input: SegwitTxIn,
    id: Hash,
}

impl Channel<'_> {
    pub fn revocation_opening(&self, seed: &Hash, revision: u64, holder: Side) -> Hash {
        let mut mac = Hmac::<Sha256>::new_from_slice(seed).expect("32-byte HMAC key");
        mac.update(b"SHZ/PQChannel/revocation-opening/v1");
        mac.update(&self.id);
        mac.update(&revision.to_be_bytes());
        mac.update(&[holder.index() as u8]);
        mac.finalize().into_bytes().into()
    }

    pub fn commit(&self, state: State) -> Result<Plan<'_>, Error> {
        self.validate_balances(state.balances)?;
        if state.revocation_locks.contains(&[0; 32])
            || state.revocation_locks[0] == state.revocation_locks[1]
        {
            return Err(Error::Revocation);
        }
        let mut binding = self.id.to_vec();
        binding.extend(state.revision.to_be_bytes());
        for balance in state.balances {
            binding.extend(balance.to_be_bytes());
        }
        for lock in state.revocation_locks {
            binding.extend(lock);
        }
        let id = tagged_hash(b"SHZ/PQChannel/state/v1", &binding);
        let holders = [Side::One, Side::Two].map(|side| self.holder_output(&id, &state, side));
        Ok(Plan {
            channel: self,
            state,
            holders,
        })
    }

    pub fn cooperative_close(
        &self,
        balances: [u64; 2],
        keys: [&PrivateKey; 2],
        rng: &mut impl CryptoRngCore,
    ) -> Result<SegwitTx, Error> {
        self.validate_balances(balances)?;
        let mut tx = transaction(
            self.input.clone(),
            vec![
                (balances[0], self.funding.wallet[0].program.clone()),
                (balances[1], self.funding.wallet[1].program.clone()),
            ],
        );
        let tree = &self.funding.policy;
        let digest = sighash(&tx, tree, 0)?;
        let signatures = sign_pair(self.funding.terms.funding_keys, keys, &digest, rng)?;
        tx.inputs[0].witness = tree.witness(0, vec![signatures[1].clone(), signatures[0].clone()]);
        Ok(tx)
    }

    fn validate_balances(&self, balances: [u64; 2]) -> Result<(), Error> {
        let terms = &self.funding.terms;
        if balances[0].checked_add(balances[1])
            != Some(terms.funding_sats - terms.commitment_fee_sats)
        {
            return Err(Error::Terms);
        }
        for (balance, wallet) in balances.into_iter().zip(&self.funding.wallet) {
            if !balance
                .checked_sub(terms.sweep_fee_sats)
                .is_some_and(|val| {
                    val >= Script::from_bytes(&wallet.program)
                        .minimal_non_dust()
                        .to_sat()
                })
            {
                return Err(Error::Terms);
            }
        }
        Ok(())
    }

    fn holder_output(&self, id: &Hash, state: &State, side: Side) -> Tree {
        let index = side.index();
        let keys = self.funding.terms.payout_keys;
        let mut delayed = script_domain(id, 2 + index as u8);
        delayed.extend(push_script_num(u64::from(self.funding.terms.delay_blocks)));
        delayed.extend([0xb2, 0x75]); // CSV DROP
        push_key(&mut delayed, &keys[index], 0xd3);
        let mut revoked = script_domain(id, 4 + index as u8);
        revoked.extend([0x82, 0x01, 32, 0x88, 0xa8, 32]); // SIZE 32 EQUALVERIFY SHA256 <hash>
        revoked.extend(state.revocation_locks[index]);
        revoked.push(0x88); // EQUALVERIFY
        push_key(&mut revoked, &keys[side.peer().index()], 0xd3);
        Tree::new(delayed, revoked)
    }
}

pub struct Plan<'a> {
    channel: &'a Channel<'a>,
    state: State,
    holders: [Tree; 2],
}

impl<'a> Plan<'a> {
    pub fn unsigned(&self, holder: Side) -> SegwitTx {
        let index = holder.index();
        let peer = holder.peer().index();
        transaction(
            self.channel.input.clone(),
            vec![
                (
                    self.state.balances[index],
                    self.holders[index].program.clone(),
                ),
                (
                    self.state.balances[peer],
                    self.channel.funding.wallet[peer].program.clone(),
                ),
            ],
        )
    }

    /// Sign one holder transaction with the caller's funding key.
    pub fn sign(
        &self,
        holder: Side,
        key: &PrivateKey,
        rng: &mut impl CryptoRngCore,
    ) -> Result<Vec<u8>, Error> {
        if !self
            .channel
            .funding
            .terms
            .funding_keys
            .contains(&public(key))
        {
            return Err(Error::Key);
        }
        let tx = self.unsigned(holder);
        Ok(sign_digest(
            key,
            &sighash(&tx, &self.channel.funding.policy, 0)?,
            rng,
        )?)
    }

    /// Each row contains signatures in funding-key order. Rows are holder One, then holder Two.
    pub fn certify(self, pairs: [[Vec<u8>; 2]; 2]) -> Result<Verified<'a>, Error> {
        let tree = &self.channel.funding.policy;
        let certify_holder = |holder, pair: [Vec<u8>; 2]| -> Result<_, Error> {
            let mut tx = self.unsigned(holder);
            let digest = sighash(&tx, tree, 0)?;
            for (key, signature) in self
                .channel
                .funding
                .terms
                .funding_keys
                .into_iter()
                .zip(&pair)
            {
                verify_digest(key, &digest, signature)?;
            }
            let [one, two] = pair;
            tx.inputs[0].witness = tree.witness(0, vec![two, one]);
            Ok(tx)
        };
        let [one, two] = pairs;
        let holders = [
            certify_holder(Side::One, one)?,
            certify_holder(Side::Two, two)?,
        ];
        Ok(Verified {
            plan: self,
            holders,
        })
    }
}

pub struct Verified<'a> {
    plan: Plan<'a>,
    holders: [SegwitTx; 2],
}

impl Verified<'_> {
    pub fn close(&self, holder: Side) -> &SegwitTx {
        &self.holders[holder.index()]
    }

    /// Check the transition after both replacement commitments are durably held.
    /// The caller owns the durable exchange and retransmission of these openings.
    pub fn revoke_for(&self, successor: &Verified<'_>, openings: [Hash; 2]) -> Result<(), Error> {
        if self.plan.channel.id != successor.plan.channel.id
            || self.plan.state.revision.checked_add(1) != Some(successor.plan.state.revision)
        {
            return Err(Error::Revision);
        }
        if openings.map(revocation_hash) != self.plan.state.revocation_locks
            || successor
                .plan
                .state
                .revocation_locks
                .iter()
                .any(|lock| self.plan.state.revocation_locks.contains(lock))
        {
            return Err(Error::Revocation);
        }
        Ok(())
    }

    /// Construct a delayed, penalty or immediate remote settlement for this holder transaction.
    pub fn sweep(
        &self,
        holder: Side,
        claim: Claim,
        key: &PrivateKey,
        rng: &mut impl CryptoRngCore,
    ) -> Result<SegwitTx, Error> {
        let channel = self.plan.channel;
        let funding = channel.funding;
        let commitment = self.close(holder);
        let own = holder.index();
        let peer = holder.peer().index();
        let (owner, vout, sequence, tree, slot, opening) = match claim {
            Claim::Delayed => (
                own,
                0,
                u32::from(funding.terms.delay_blocks),
                &self.plan.holders[own],
                0,
                None,
            ),
            Claim::Penalty(opening) => {
                if revocation_hash(opening) != self.plan.state.revocation_locks[own] {
                    return Err(Error::Revocation);
                }
                (
                    peer,
                    0,
                    RBF_SEQUENCE,
                    &self.plan.holders[own],
                    1,
                    Some(opening),
                )
            }
            Claim::Remote => (peer, 1, RBF_SEQUENCE, &funding.wallet[peer], 0, None),
        };
        if public(key) != funding.terms.payout_keys[owner] {
            return Err(Error::Key);
        }
        let (value, script) = &commitment.outputs[vout];
        let input = SegwitTxIn::from_display_txid(
            &commitment.txid_hex(),
            vout as u32,
            sequence,
            *value,
            script.clone(),
        )?;
        let mut tx = transaction(
            input,
            vec![(
                value - funding.terms.sweep_fee_sats,
                funding.wallet[owner].program.clone(),
            )],
        );
        let signature = sign_digest(key, &sighash(&tx, tree, slot)?, rng)?;
        let mut witness = vec![signature];
        if let Some(opening) = opening {
            witness.push(opening.to_vec());
        }
        tx.inputs[0].witness = tree.witness(slot, witness);
        Ok(tx)
    }
}

pub enum Claim {
    Delayed,
    Penalty(Hash),
    Remote,
}

pub fn revocation_hash(opening: Hash) -> Hash {
    Sha256::digest(opening).into()
}

struct Tree {
    scripts: [Vec<u8>; 2],
    hashes: [Hash; 2],
    program: Vec<u8>,
}

impl Tree {
    fn new(left: Vec<u8>, right: Vec<u8>) -> Self {
        let hashes = [tap_leaf_hash(&left), tap_leaf_hash(&right)];
        let mut program = vec![0x52, 32];
        program.extend(tap_branch_hash(&hashes[0], &hashes[1]));
        Self {
            scripts: [left, right],
            hashes,
            program,
        }
    }

    fn witness(&self, slot: usize, mut stack: Vec<Vec<u8>>) -> Vec<Vec<u8>> {
        let mut control = vec![LEAF_VERSION_TAPSCRIPT | 1];
        control.extend(self.hashes[1 - slot]);
        stack.push(self.scripts[slot].clone());
        stack.push(control);
        stack
    }
}

fn transaction(input: SegwitTxIn, outputs: Vec<(u64, Vec<u8>)>) -> SegwitTx {
    SegwitTx {
        version: 2,
        inputs: vec![input],
        outputs,
        locktime: 0,
    }
}

fn sighash(tx: &SegwitTx, tree: &Tree, slot: usize) -> Result<Hash, Error> {
    Ok(tx.tapscript_sighash(0, SIGHASH_DEFAULT, Some(&tree.hashes[slot]), 2)?)
}

fn script_domain(id: &Hash, kind: u8) -> Vec<u8> {
    let mut script = vec![33, kind];
    script.extend(id);
    script.push(0x75);
    script
}

fn push_key(script: &mut Vec<u8>, key: &Hash, opcode: u8) {
    script.push(32);
    script.extend(key);
    script.push(opcode);
}

fn public(key: &PrivateKey) -> Hash {
    key.get_public_key().into_bytes()
}

fn sign_pair(
    expected: [Hash; 2],
    keys: [&PrivateKey; 2],
    digest: &Hash,
    rng: &mut impl CryptoRngCore,
) -> Result<[Vec<u8>; 2], Error> {
    if keys.map(public) != expected {
        return Err(Error::Key);
    }
    Ok([
        sign_digest(keys[0], digest, rng)?,
        sign_digest(keys[1], digest, rng)?,
    ])
}
