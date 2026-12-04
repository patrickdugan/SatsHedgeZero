//! Fixed-root transaction authorization and a separate rolling-key channel experiment.
use std::path::Path;

use zeroize::Zeroizing;

use crate::{
    ChainParameters, Chains, Checkpoint, Error, Hash, Result, Work, append_path, hash,
    journal::Journal, merkle_levels, node, prefix, recover_path,
};

const VERSION: u8 = 1;

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RootPublic {
    parameters: ChainParameters,
    depth: u8,
    instance: Hash,
    root: Hash,
}

fn capacity(depth: u8) -> Result<u32> {
    if depth > 8 {
        return Err(Error::Parameters);
    }
    Ok(1 << depth)
}

impl RootPublic {
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut bytes = vec![
            VERSION,
            self.parameters.width,
            self.parameters.digit_bits,
            self.depth,
        ];
        bytes.extend_from_slice(&self.instance);
        bytes.extend_from_slice(prefix(&self.root, self.parameters.width()));
        bytes
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        let [VERSION, width, digit_bits, depth, rest @ ..] = bytes else {
            return Err(Error::Parameters);
        };
        let parameters = ChainParameters::new(*width, *digit_bits)?;
        capacity(*depth)?;
        if rest.len() != 32 + parameters.width() {
            return Err(Error::Parameters);
        }
        let (instance, root) = rest.split_at(32);
        Ok(Self {
            parameters,
            depth: *depth,
            instance: instance.try_into().unwrap(),
            root: node(root),
        })
    }

    pub fn budget(&self) -> u32 {
        1 << self.depth
    }

    pub fn signature_bytes(&self) -> usize {
        2 + self.parameters.signature_bytes() + usize::from(self.depth) * self.parameters.width()
    }

    fn statement(&self, slot: u32, domain: &Hash, message: &Hash, work: &mut Work) -> Hash {
        work.h(
            b"root-message",
            &[
                &self.instance,
                &self.root,
                &slot.to_be_bytes(),
                domain,
                message,
            ],
            32,
        )
    }

    pub fn verify(
        &self,
        domain: &Hash,
        message: &Hash,
        signature: &[u8],
        work: &mut Work,
    ) -> Result<()> {
        if signature.len() != self.signature_bytes() || signature[0] != VERSION {
            return Err(Error::Signature);
        }
        let slot = u32::from(signature[1]);
        if slot >= self.budget() {
            return Err(Error::Signature);
        }
        let (ots, path) = signature[2..].split_at(self.parameters.signature_bytes());
        let statement = self.statement(slot, domain, message, work);
        let chains = Chains {
            parameters: self.parameters,
            instance: &self.instance,
            slot,
        };
        let leaf = chains.recover(&statement, ots, work)?;
        let root = recover_path(
            leaf,
            slot,
            path,
            self.parameters.width(),
            |height, index, left, right| {
                root_parent(
                    &self.instance,
                    self.parameters.width(),
                    height,
                    index,
                    left,
                    right,
                    work,
                )
            },
        );
        if root != self.root {
            return Err(Error::Signature);
        }
        Ok(())
    }
}

fn root_parent(
    instance: &Hash,
    width: usize,
    height: u8,
    index: u32,
    left: &Hash,
    right: &Hash,
    work: &mut Work,
) -> Hash {
    work.h(
        b"root-parent",
        &[
            instance,
            &[height],
            &index.to_be_bytes(),
            prefix(left, width),
            prefix(right, width),
        ],
        width,
    )
}

pub struct RootSigner {
    seed: Zeroizing<Hash>,
    public: RootPublic,
    tree: Vec<Vec<Hash>>,
    journal: Journal,
}

impl RootSigner {
    pub fn create(
        path: &Path,
        seed: Hash,
        parameters: ChainParameters,
        depth: u8,
        work: &mut Work,
    ) -> Result<Self> {
        Self::initialize(path, seed, parameters, depth, None, work)
    }

    pub fn reopen(
        path: &Path,
        seed: Hash,
        parameters: ChainParameters,
        depth: u8,
        floor: Checkpoint,
        work: &mut Work,
    ) -> Result<Self> {
        Self::initialize(path, seed, parameters, depth, Some(floor), work)
    }

    fn initialize(
        path: &Path,
        seed: Hash,
        parameters: ChainParameters,
        depth: u8,
        floor: Option<Checkpoint>,
        work: &mut Work,
    ) -> Result<Self> {
        let seed = Zeroizing::new(seed);
        let limit = capacity(depth)?;
        let instance = work.prf(&seed, b"root-instance", &[&parameters.encoding(), &[depth]]);
        let journal = match floor {
            Some(pin) => Journal::open(path, &seed, &instance, limit, pin)?,
            None => Journal::create(path, &seed, &instance, limit)?,
        };
        let leaves = (0..limit)
            .map(|slot| {
                Chains {
                    parameters,
                    instance: &instance,
                    slot,
                }
                .public(&seed, work)
            })
            .collect();
        let tree = merkle_levels(leaves, |height, index, left, right| {
            root_parent(
                &instance,
                parameters.width(),
                height,
                index,
                left,
                right,
                work,
            )
        });
        let root = tree.last().unwrap()[0];
        let public = RootPublic {
            parameters,
            depth,
            instance,
            root,
        };
        Ok(Self {
            seed,
            public,
            tree,
            journal,
        })
    }

    pub fn public(&self) -> &RootPublic {
        &self.public
    }

    pub fn checkpoint(&self) -> Checkpoint {
        self.journal.tip()
    }

    pub fn persistent_bytes(&self) -> u64 {
        32 + self.journal.bytes()
    }

    pub fn reserve(
        &mut self,
        slot: u32,
        domain: &Hash,
        message: &Hash,
        work: &mut Work,
    ) -> Result<Checkpoint> {
        self.journal
            .reserve(slot, self.public.statement(slot, domain, message, work))
    }

    pub fn sign_reserved(
        &self,
        slot: u32,
        domain: &Hash,
        message: &Hash,
        pinned: Checkpoint,
        work: &mut Work,
    ) -> Result<Vec<u8>> {
        let public = &self.public;
        let statement = public.statement(slot, domain, message, work);
        self.journal.check_reserved(slot, &statement, pinned)?;
        let chains = Chains {
            parameters: public.parameters,
            instance: &public.instance,
            slot,
        };
        let mut signature = vec![VERSION, slot as u8];
        signature.extend(chains.sign(&self.seed, &statement, work));
        append_path(
            &self.tree,
            slot as usize,
            public.parameters.width(),
            &mut signature,
        );
        Ok(signature)
    }
}

#[derive(Clone, Copy)]
pub enum Party {
    First,
    Second,
}

#[derive(Clone, Copy)]
pub struct ChannelContext {
    pub genesis: Hash,
    pub deployment: Hash,
    pub channel: Hash,
    pub epoch: u64,
    pub party: Party,
}

impl ChannelContext {
    fn digest(&self) -> Hash {
        hash(
            b"channel-context",
            &[
                &self.genesis,
                &self.deployment,
                &self.channel,
                &self.epoch.to_be_bytes(),
                &[self.party as u8],
            ],
        )
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ChannelHead {
    parameters: ChainParameters,
    context: Hash,
    instance: Hash,
    limit: u32,
    slot: u32,
    state: Hash,
    key: Hash,
}

impl ChannelHead {
    fn initial(
        seed: &Hash,
        parameters: ChainParameters,
        context: Hash,
        limit: u32,
        state: Hash,
        work: &mut Work,
    ) -> Result<Self> {
        if !(1..=65_536).contains(&limit) {
            return Err(Error::Parameters);
        }
        let instance = work.prf(
            seed,
            b"channel-instance",
            &[
                &parameters.encoding(),
                &context,
                &limit.to_be_bytes(),
                &state,
            ],
        );
        let key = Chains {
            parameters,
            instance: &instance,
            slot: 0,
        }
        .public(seed, work);
        if key == [0; 32] {
            return Err(Error::Parameters);
        }
        Ok(Self {
            parameters,
            context,
            instance,
            limit,
            slot: 0,
            state,
            key,
        })
    }

    /// Pin the encoded genesis and persist each accepted successor independently of backups.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut bytes = vec![VERSION, self.parameters.width, self.parameters.digit_bits];
        bytes.extend_from_slice(&self.limit.to_be_bytes());
        bytes.extend_from_slice(&self.slot.to_be_bytes());
        for field in [&self.context, &self.instance, &self.state] {
            bytes.extend_from_slice(field);
        }
        bytes.extend_from_slice(prefix(&self.key, self.parameters.width()));
        bytes
    }

    pub fn from_bytes(context: ChannelContext, bytes: &[u8]) -> Result<Self> {
        let [VERSION, width, digit_bits, rest @ ..] = bytes else {
            return Err(Error::Parameters);
        };
        let parameters = ChainParameters::new(*width, *digit_bits)?;
        if rest.len() != 104 + parameters.width() {
            return Err(Error::Parameters);
        }
        let limit = u32::from_be_bytes(rest[..4].try_into().unwrap());
        let slot = u32::from_be_bytes(rest[4..8].try_into().unwrap());
        let key = node(&rest[104..]);
        let context = context.digest();
        if !(1..=65_536).contains(&limit) || slot > limit || (key == [0; 32]) != (slot == limit) {
            return Err(Error::Parameters);
        }
        if rest[8..40] != context {
            return Err(Error::Context);
        }
        Ok(Self {
            parameters,
            context,
            limit,
            slot,
            key,
            instance: rest[40..72].try_into().unwrap(),
            state: rest[72..104].try_into().unwrap(),
        })
    }

    pub fn slot(&self) -> u32 {
        self.slot
    }

    pub fn state(&self) -> Hash {
        self.state
    }

    pub fn signature_bytes(&self) -> usize {
        1 + self.parameters.width() + self.parameters.signature_bytes()
    }

    fn chains(&self) -> Chains<'_> {
        Chains {
            parameters: self.parameters,
            instance: &self.instance,
            slot: self.slot,
        }
    }

    fn statement(&self, successor: &Hash, next_key: &Hash, work: &mut Work) -> Hash {
        work.h(
            b"channel-update",
            &[
                &self.context,
                &self.instance,
                &self.limit.to_be_bytes(),
                &self.slot.to_be_bytes(),
                &self.state,
                &self.key,
                successor,
                next_key,
            ],
            32,
        )
    }

    pub fn advance(
        &self,
        context: ChannelContext,
        successor: Hash,
        signature: &[u8],
        work: &mut Work,
    ) -> Result<Self> {
        if self.context != context.digest() {
            return Err(Error::Context);
        }
        if self.slot >= self.limit {
            return Err(Error::Exhausted);
        }
        if signature.len() != self.signature_bytes() || signature[0] != VERSION {
            return Err(Error::Signature);
        }
        let (key, ots) = signature[1..].split_at(self.parameters.width());
        let next_key = node(key);
        if (next_key == [0; 32]) != (self.slot + 1 == self.limit) {
            return Err(Error::Signature);
        }
        let statement = self.statement(&successor, &next_key, work);
        if self.chains().recover(&statement, ots, work)? != self.key {
            return Err(Error::Signature);
        }
        Ok(Self {
            slot: self.slot + 1,
            state: successor,
            key: next_key,
            ..self.clone()
        })
    }
}

pub struct ChannelReservation {
    slot: u32,
    statement: Hash,
    next_key: Hash,
    pub checkpoint: Checkpoint,
}

pub struct ChannelSigner {
    seed: Zeroizing<Hash>,
    genesis: ChannelHead,
    journal: Journal,
}

impl ChannelSigner {
    pub fn create(
        path: &Path,
        seed: Hash,
        parameters: ChainParameters,
        context: ChannelContext,
        limit: u32,
        initial: Hash,
        work: &mut Work,
    ) -> Result<Self> {
        let seed = Zeroizing::new(seed);
        let genesis =
            ChannelHead::initial(&seed, parameters, context.digest(), limit, initial, work)?;
        let journal = Journal::create(path, &seed, &genesis.instance, limit)?;
        Ok(Self {
            seed,
            genesis,
            journal,
        })
    }

    pub fn reopen(
        path: &Path,
        seed: Hash,
        genesis: &ChannelHead,
        floor: Checkpoint,
        work: &mut Work,
    ) -> Result<Self> {
        let seed = Zeroizing::new(seed);
        let expected = ChannelHead::initial(
            &seed,
            genesis.parameters,
            genesis.context,
            genesis.limit,
            genesis.state,
            work,
        )?;
        if expected != *genesis {
            return Err(Error::Context);
        }
        let journal = Journal::open(path, &seed, &genesis.instance, genesis.limit, floor)?;
        Ok(Self {
            seed,
            genesis: expected,
            journal,
        })
    }

    pub fn genesis(&self) -> &ChannelHead {
        &self.genesis
    }

    pub fn checkpoint(&self) -> Checkpoint {
        self.journal.tip()
    }

    pub fn persistent_bytes(&self) -> u64 {
        32 + self.journal.bytes()
    }

    pub fn reserve(
        &mut self,
        head: &ChannelHead,
        successor: &Hash,
        work: &mut Work,
    ) -> Result<ChannelReservation> {
        if head.instance != self.genesis.instance
            || head.context != self.genesis.context
            || head.parameters != self.genesis.parameters
            || head.limit != self.genesis.limit
        {
            return Err(Error::Context);
        }
        if head.slot >= head.limit {
            return Err(Error::Exhausted);
        }
        let chains = head.chains();
        if chains.public(&self.seed, work) != head.key {
            return Err(Error::Context);
        }
        let next_slot = head.slot + 1;
        let mut next_key = [0; 32];
        if next_slot < head.limit {
            next_key = Chains {
                slot: next_slot,
                ..chains
            }
            .public(&self.seed, work);
            if next_key == [0; 32] {
                return Err(Error::Parameters);
            }
        }
        let statement = head.statement(successor, &next_key, work);
        let checkpoint = self.journal.reserve(head.slot, statement)?;
        Ok(ChannelReservation {
            slot: head.slot,
            statement,
            next_key,
            checkpoint,
        })
    }

    pub fn sign_reserved(
        &self,
        reservation: &ChannelReservation,
        pin: Checkpoint,
        work: &mut Work,
    ) -> Result<Vec<u8>> {
        self.journal
            .check_reserved(reservation.slot, &reservation.statement, pin)?;
        let chains = Chains {
            slot: reservation.slot,
            ..self.genesis.chains()
        };
        let mut signature = vec![VERSION];
        signature.extend_from_slice(prefix(
            &reservation.next_key,
            self.genesis.parameters.width(),
        ));
        signature.extend(chains.sign(&self.seed, &reservation.statement, work));
        Ok(signature)
    }
}
