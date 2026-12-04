//! Research-only authorization for independently canonicalized orders.
//! The receiver supplies its active policy, trusted clock and next lane
//! sequence, then consumes that sequence atomically with the order's effects.

use sha3::{Digest, Sha3_384};

use crate::{Action, Algorithm, Envelope, Error, Intent, MAX_PAYLOAD, Policy, PublicKey};

const TREE_DOMAIN: &[u8] = b"Lightninger order tree v1\0";
const GRANT_DOMAIN: &[u8] = b"Lightninger order session id v1\0";
const WINDOW_BYTES: usize = 58;
const HASH_BYTES: usize = 48;
type Hash = [u8; HASH_BYTES];

pub const MAX_ORDERS: u16 = 256;
pub const MAX_WINDOW_US: u64 = 300_000_000;

#[derive(Clone, Copy)]
pub struct Order<'a> {
    pub lane: [u8; 32],
    pub sequence: u64,
    pub intent: Intent<'a>,
}

#[derive(Clone, Copy)]
pub struct Window {
    pub deployment: [u8; 32],
    pub principal: [u8; 32],
    pub lane: [u8; 32],
    pub first_sequence: u64,
    pub count: u16,
    pub opens_us: u64,
    pub expires_us: u64,
}

impl Window {
    fn validate(&self) -> Result<(), Error> {
        if !(1..=MAX_ORDERS).contains(&self.count)
            || self.first_sequence == 0
            || self
                .first_sequence
                .checked_add(u64::from(self.count))
                .is_none()
            || !(1..=MAX_WINDOW_US).contains(&self.expires_us.saturating_sub(self.opens_us))
        {
            return Err(Error::Policy);
        }
        Ok(())
    }

    fn encode(&self) -> [u8; WINDOW_BYTES] {
        let mut output = [0; WINDOW_BYTES];
        output[..32].copy_from_slice(&self.lane);
        output[32..40].copy_from_slice(&self.first_sequence.to_be_bytes());
        output[40..42].copy_from_slice(&self.count.to_be_bytes());
        output[42..50].copy_from_slice(&self.opens_us.to_be_bytes());
        output[50..].copy_from_slice(&self.expires_us.to_be_bytes());
        output
    }

    fn decode(deployment: [u8; 32], principal: [u8; 32], bytes: &[u8]) -> Result<Self, Error> {
        let bytes: &[u8; WINDOW_BYTES] = bytes.try_into().map_err(|_| Error::Malformed)?;
        let window = Self {
            deployment,
            principal,
            lane: bytes[..32].try_into().unwrap(),
            first_sequence: u64::from_be_bytes(bytes[32..40].try_into().unwrap()),
            count: u16::from_be_bytes(bytes[40..42].try_into().unwrap()),
            opens_us: u64::from_be_bytes(bytes[42..50].try_into().unwrap()),
            expires_us: u64::from_be_bytes(bytes[50..].try_into().unwrap()),
        };
        window.validate()?;
        Ok(window)
    }

    fn certificate<'a>(&self, action: Action, payload: &'a [u8]) -> Intent<'a> {
        Intent {
            deployment: self.deployment,
            principal: self.principal,
            request_id: [0; 32],
            action,
            payload,
        }
    }

    fn index(&self, order: &Order<'_>) -> Result<usize, Error> {
        let index = order
            .sequence
            .checked_sub(self.first_sequence)
            .filter(|i| *i < u64::from(self.count))
            .ok_or(Error::Policy)?;
        if self.deployment != order.intent.deployment
            || self.principal != order.intent.principal
            || self.lane != order.lane
            || !matches!(
                order.intent.action,
                Action::TradeIntent | Action::CancelIntent
            )
        {
            return Err(Error::Policy);
        }
        if order.intent.payload.len() > MAX_PAYLOAD {
            return Err(Error::PayloadTooLarge);
        }
        Ok(index as usize)
    }

    fn current_index(&self, order: &Order<'_>, now_us: u64, next: u64) -> Result<usize, Error> {
        if !(self.opens_us..self.expires_us).contains(&now_us) || order.sequence != next {
            return Err(Error::Policy);
        }
        self.index(order)
    }
}

fn sha3(domain: &[u8], parts: &[&[u8]]) -> Hash {
    let mut digest = Sha3_384::new();
    digest.update(domain);
    for part in parts {
        digest.update(part);
    }
    digest.finalize().into()
}

fn leaf(order: &Order<'_>) -> Hash {
    let intent = order.intent;
    sha3(
        TREE_DOMAIN,
        &[
            &[0],
            &order.sequence.to_be_bytes(),
            &[intent.action as u8],
            &intent.request_id,
            &(intent.payload.len() as u32).to_be_bytes(),
            intent.payload,
        ],
    )
}

fn node(left: &Hash, right: &Hash) -> Hash {
    sha3(TREE_DOMAIN, &[&[1], left, right])
}

fn require_hybrid(policy: &Policy) -> Result<Algorithm, Error> {
    match policy.keys.as_slice() {
        [classical, pq]
            if classical.algorithm() == Algorithm::Bip340
                && pq.algorithm().slh_seed_part_bytes().is_some() =>
        {
            Ok(pq.algorithm())
        }
        _ => Err(Error::Policy),
    }
}

fn require_active(authorized: &Policy, active: &Policy) -> Result<(), Error> {
    if authorized.epoch != active.epoch {
        return Err(Error::Epoch);
    }
    if authorized.keys != active.keys {
        return Err(Error::Policy);
    }
    Ok(())
}

pub struct BatchTree {
    batch: Batch,
    levels: Vec<Vec<Hash>>,
}

impl BatchTree {
    pub fn new(window: Window, orders: &[Order<'_>]) -> Result<Self, Error> {
        window.validate()?;
        let count = usize::from(window.count);
        if orders.len() != count {
            return Err(Error::Policy);
        }
        let mut leaves = Vec::with_capacity(count.next_power_of_two());
        for (index, order) in orders.iter().enumerate() {
            if window.index(order)? != index {
                return Err(Error::Policy);
            }
            leaves.push(leaf(order));
        }
        leaves.extend(
            (count..count.next_power_of_two())
                .map(|i| sha3(TREE_DOMAIN, &[&[2], &(i as u16).to_be_bytes()])),
        );
        let mut levels = vec![leaves];
        while let Some(children) = levels.last().filter(|level| level.len() > 1) {
            levels.push(
                children
                    .chunks_exact(2)
                    .map(|p| node(&p[0], &p[1]))
                    .collect(),
            );
        }
        let root = levels.last().unwrap()[0];
        let mut payload = [0; WINDOW_BYTES + HASH_BYTES];
        payload[..WINDOW_BYTES].copy_from_slice(&window.encode());
        payload[WINDOW_BYTES..].copy_from_slice(&root);
        Ok(Self {
            batch: Batch { window, payload },
            levels,
        })
    }

    pub fn batch(&self) -> &Batch {
        &self.batch
    }

    pub fn proof(&self, mut index: usize) -> Result<Vec<u8>, Error> {
        if index >= usize::from(self.batch.window.count) {
            return Err(Error::Policy);
        }
        let mut proof = Vec::with_capacity((self.levels.len() - 1) * HASH_BYTES);
        for level in &self.levels[..self.levels.len() - 1] {
            proof.extend_from_slice(&level[index ^ 1]);
            index >>= 1;
        }
        Ok(proof)
    }
}

pub struct Batch {
    window: Window,
    payload: [u8; WINDOW_BYTES + HASH_BYTES],
}

impl Batch {
    pub fn decode(
        deployment: [u8; 32],
        principal: [u8; 32],
        payload: &[u8],
    ) -> Result<Self, Error> {
        let payload: [u8; WINDOW_BYTES + HASH_BYTES] =
            payload.try_into().map_err(|_| Error::Malformed)?;
        let window = Window::decode(deployment, principal, &payload[..WINDOW_BYTES])?;
        Ok(Self { window, payload })
    }

    pub fn intent(&self) -> Intent<'_> {
        self.window.certificate(Action::OrderBatch, &self.payload)
    }

    pub fn verify<'a>(
        &'a self,
        policy: &'a Policy,
        signed: &Envelope,
    ) -> Result<VerifiedBatch<'a>, Error> {
        require_hybrid(policy)?;
        policy.verify(&self.intent(), signed)?;
        Ok(VerifiedBatch {
            batch: self,
            policy,
        })
    }
}

pub struct VerifiedBatch<'a> {
    batch: &'a Batch,
    policy: &'a Policy,
}

impl VerifiedBatch<'_> {
    pub fn verify_order(
        &self,
        active: &Policy,
        order: &Order<'_>,
        now_us: u64,
        next: u64,
        proof: &[u8],
    ) -> Result<(), Error> {
        require_active(self.policy, active)?;
        let window = &self.batch.window;
        let mut index = window.current_index(order, now_us, next)?;
        let depth = usize::from(window.count)
            .next_power_of_two()
            .trailing_zeros() as usize;
        if proof.len() != depth * HASH_BYTES {
            return Err(Error::Malformed);
        }
        let mut hash = leaf(order);
        for sibling in proof.chunks_exact(HASH_BYTES) {
            let sibling = sibling.try_into().unwrap();
            hash = if index & 1 == 0 {
                node(&hash, sibling)
            } else {
                node(sibling, &hash)
            };
            index >>= 1;
        }
        if hash != self.batch.payload[WINDOW_BYTES..] {
            return Err(Error::BadSignature);
        }
        Ok(())
    }
}

pub struct Session {
    window: Window,
    keys: Policy,
    payload: Vec<u8>,
}

impl Session {
    pub fn new(window: Window, classical: PublicKey, pq: PublicKey) -> Result<Self, Error> {
        window.validate()?;
        if classical.algorithm() != Algorithm::Bip340
            || pq.algorithm().slh_seed_part_bytes().is_none()
        {
            return Err(Error::Policy);
        }
        let payload = [
            window.encode().as_slice(),
            &classical.encode(),
            &pq.encode(),
        ]
        .concat();
        let keys = Policy::all(classical.epoch(), vec![classical, pq])?;
        Ok(Self {
            window,
            keys,
            payload,
        })
    }

    pub fn decode(
        deployment: [u8; 32],
        principal: [u8; 32],
        payload: &[u8],
    ) -> Result<Self, Error> {
        const CLASSICAL_KEY_BYTES: usize = 46;
        let (window, key_bytes) = payload
            .split_at_checked(WINDOW_BYTES)
            .ok_or(Error::Malformed)?;
        let (classical, pq) = key_bytes
            .split_at_checked(CLASSICAL_KEY_BYTES)
            .ok_or(Error::Malformed)?;
        Self::new(
            Window::decode(deployment, principal, window)?,
            PublicKey::decode(classical)?,
            PublicKey::decode(pq)?,
        )
    }

    pub fn intent(&self) -> Intent<'_> {
        self.window.certificate(Action::OrderSession, &self.payload)
    }

    pub fn verify<'a>(
        &'a self,
        policy: &'a Policy,
        signed: &Envelope,
    ) -> Result<VerifiedSession<'a>, Error> {
        let owner_pq = require_hybrid(policy)?;
        let session_pq = require_hybrid(&self.keys)?;
        if self.keys.epoch != policy.epoch {
            return Err(Error::Epoch);
        }
        if session_pq.slh_seed_part_bytes() < owner_pq.slh_seed_part_bytes()
            || self.keys.keys.iter().any(|delegate| {
                policy
                    .keys
                    .iter()
                    .any(|owner| delegate.as_bytes() == owner.as_bytes())
            })
        {
            return Err(Error::Policy);
        }
        policy.verify(&self.intent(), signed)?;
        let id = sha3(GRANT_DOMAIN, &[&policy.message(&self.intent())?]);
        Ok(VerifiedSession {
            session: self,
            policy,
            id,
        })
    }
}

pub struct VerifiedSession<'a> {
    session: &'a Session,
    policy: &'a Policy,
    id: Hash,
}

impl VerifiedSession<'_> {
    pub fn order(
        &self,
        active: &Policy,
        order: &Order<'_>,
        now_us: u64,
        next: u64,
    ) -> Result<SessionOrder, Error> {
        require_active(self.policy, active)?;
        self.session.window.current_index(order, now_us, next)?;
        let intent = order.intent;
        let payload = [&self.id[..], &order.sequence.to_be_bytes(), intent.payload].concat();
        if payload.len() > MAX_PAYLOAD {
            return Err(Error::PayloadTooLarge);
        }
        Ok(SessionOrder {
            deployment: intent.deployment,
            principal: intent.principal,
            request_id: intent.request_id,
            action: match intent.action {
                Action::TradeIntent => Action::SessionTrade,
                Action::CancelIntent => Action::SessionCancel,
                _ => return Err(Error::Policy),
            },
            payload,
        })
    }

    pub fn key_policy(&self) -> &Policy {
        &self.session.keys
    }

    pub fn verify_order(
        &self,
        active: &Policy,
        order: &Order<'_>,
        now_us: u64,
        next: u64,
        signed: &Envelope,
    ) -> Result<(), Error> {
        let message = self.order(active, order, now_us, next)?;
        self.key_policy().verify(&message.intent(), signed)
    }
}

pub struct SessionOrder {
    deployment: [u8; 32],
    principal: [u8; 32],
    request_id: [u8; 32],
    action: Action,
    payload: Vec<u8>,
}

impl SessionOrder {
    pub fn intent(&self) -> Intent<'_> {
        Intent {
            deployment: self.deployment,
            principal: self.principal,
            request_id: self.request_id,
            action: self.action,
            payload: &self.payload,
        }
    }
}
