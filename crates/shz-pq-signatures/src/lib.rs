//! Synthetic-use prototypes. These algorithms have no security level or production authorization.
#![forbid(unsafe_code)]

use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256};
use thiserror::Error;

pub mod few_time;
mod journal;
pub mod stateful;

pub use journal::Checkpoint;

pub type Hash = [u8; 32];

#[derive(Debug, Error)]
pub enum Error {
    #[error("invalid parameters")]
    Parameters,
    #[error("malformed or invalid signature")]
    Signature,
    #[error("unexpected channel head or application context")]
    Context,
    #[error("signing budget exhausted")]
    Exhausted,
    #[error("signing slot was already reserved for a different statement")]
    Conflict,
    #[error("a preceding signing reservation is missing")]
    Sequence,
    #[error("checkpoint does not match the signing journal")]
    Checkpoint,
    #[error("invalid signing journal")]
    Journal,
    #[error("signing journal is locked")]
    Locked,
    #[error(transparent)]
    Io(#[from] std::io::Error),
}

pub type Result<T> = std::result::Result<T, Error>;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ChainParameters {
    width: u8,
    digit_bits: u8,
}

impl ChainParameters {
    pub fn new(width: u8, digit_bits: u8) -> Result<Self> {
        if !matches!(width, 16 | 24 | 32) || !matches!(digit_bits, 4 | 8 | 12) {
            return Err(Error::Parameters);
        }
        Ok(Self { width, digit_bits })
    }

    pub fn width(self) -> usize {
        usize::from(self.width)
    }

    pub fn digit_bits(self) -> u8 {
        self.digit_bits
    }

    fn max_digit(self) -> u16 {
        (1 << self.digit_bits) - 1
    }

    fn message_digits(self) -> usize {
        (8 * self.width()).div_ceil(usize::from(self.digit_bits))
    }

    fn checksum_digits(self) -> usize {
        let max = self.message_digits() as u32 * u32::from(self.max_digit());
        (u32::BITS - max.leading_zeros()).div_ceil(u32::from(self.digit_bits)) as usize
    }

    pub fn chains(self) -> usize {
        self.message_digits() + self.checksum_digits()
    }

    pub fn signature_bytes(self) -> usize {
        self.chains() * self.width()
    }

    fn encoding(self) -> [u8; 2] {
        [self.width, self.digit_bits]
    }

    fn digits(self, message: &Hash) -> Vec<u16> {
        let bits = usize::from(self.digit_bits);
        let mut digits: Vec<_> = (0..self.message_digits())
            .map(|i| bit_digit(&message[..self.width()], i * bits, bits))
            .collect();
        let checksum: u32 = digits
            .iter()
            .map(|&v| u32::from(self.max_digit() - v))
            .sum();
        digits.extend(
            (0..self.checksum_digits())
                .rev()
                .map(|i| ((checksum >> (bits * i)) & u32::from(self.max_digit())) as u16),
        );
        digits
    }
}

fn bit_digit(bytes: &[u8], from: usize, bits: usize) -> u16 {
    (from..from + bits).fold(0, |value, bit| {
        let byte = bytes.get(bit / 8).copied().unwrap_or_default();
        (value << 1) | u16::from((byte >> (7 - bit % 8)) & 1)
    })
}

pub(crate) fn hash(label: &[u8], parts: &[&[u8]]) -> Hash {
    let mut h = Sha256::new();
    h.update(b"SHZ-PQ07/v1\0");
    h.update(label);
    h.update([0]);
    for part in parts {
        h.update(part);
    }
    h.finalize().into()
}

pub(crate) fn secret(seed: &Hash, label: &[u8], parts: &[&[u8]]) -> Hash {
    let mut mac = Hmac::<Sha256>::new_from_slice(seed).expect("fixed-size HMAC key");
    mac.update(b"SHZ-PQ07/v1\0");
    mac.update(label);
    mac.update(&[0]);
    for part in parts {
        mac.update(part);
    }
    mac.finalize().into_bytes().into()
}

fn node(bytes: &[u8]) -> Hash {
    let mut value = [0; 32];
    value[..bytes.len()].copy_from_slice(bytes);
    value
}

pub(crate) fn prefix(value: &Hash, width: usize) -> &[u8] {
    &value[..width]
}

#[derive(Debug, Default, Clone, Copy)]
pub struct Work {
    pub sha256_calls: u64,
    pub hmac_calls: u64,
}

impl Work {
    fn h(&mut self, label: &[u8], parts: &[&[u8]], width: usize) -> Hash {
        self.sha256_calls += 1;
        node(prefix(&hash(label, parts), width))
    }

    fn prf(&mut self, seed: &Hash, label: &[u8], parts: &[&[u8]]) -> Hash {
        self.hmac_calls += 1;
        secret(seed, label, parts)
    }
}

struct Chains<'a> {
    parameters: ChainParameters,
    instance: &'a Hash,
    slot: u32,
}

impl Chains<'_> {
    fn initial(&self, seed: &Hash, chain: u16, work: &mut Work) -> Hash {
        work.prf(
            seed,
            b"chain-secret",
            &[
                self.instance,
                &self.slot.to_be_bytes(),
                &chain.to_be_bytes(),
            ],
        )
    }

    fn advance(&self, chain: u16, mut value: Hash, from: u16, to: u16, work: &mut Work) -> Hash {
        let slot = self.slot.to_be_bytes();
        let chain = chain.to_be_bytes();
        let width = self.parameters.width();
        for step in from..to {
            value = work.h(
                b"chain-step",
                &[
                    self.instance,
                    &slot,
                    &chain,
                    &step.to_be_bytes(),
                    prefix(&value, width),
                ],
                width,
            );
        }
        value
    }

    fn public(&self, seed: &Hash, work: &mut Work) -> Hash {
        let mut endpoints = Vec::with_capacity(self.parameters.signature_bytes());
        for chain in 0..self.parameters.chains() as u16 {
            let initial = self.initial(seed, chain, work);
            let value = self.advance(chain, initial, 0, self.parameters.max_digit(), work);
            endpoints.extend_from_slice(prefix(&value, self.parameters.width()));
        }
        self.compress(&endpoints, work)
    }

    fn sign(&self, seed: &Hash, message: &Hash, work: &mut Work) -> Vec<u8> {
        let mut signature = Vec::with_capacity(self.parameters.signature_bytes());
        for (chain, digit) in self.parameters.digits(message).into_iter().enumerate() {
            let initial = self.initial(seed, chain as u16, work);
            let value = self.advance(chain as u16, initial, 0, digit, work);
            signature.extend_from_slice(prefix(&value, self.parameters.width()));
        }
        signature
    }

    fn recover(&self, message: &Hash, signature: &[u8], work: &mut Work) -> Result<Hash> {
        if signature.len() != self.parameters.signature_bytes() {
            return Err(Error::Signature);
        }
        let width = self.parameters.width();
        let chunks = signature.chunks_exact(width);
        let mut endpoints = Vec::with_capacity(signature.len());
        for (chain, (digit, value)) in self
            .parameters
            .digits(message)
            .into_iter()
            .zip(chunks)
            .enumerate()
        {
            let value = self.advance(
                chain as u16,
                node(value),
                digit,
                self.parameters.max_digit(),
                work,
            );
            endpoints.extend_from_slice(prefix(&value, width));
        }
        Ok(self.compress(&endpoints, work))
    }

    fn compress(&self, endpoints: &[u8], work: &mut Work) -> Hash {
        work.h(
            b"chain-public",
            &[self.instance, &self.slot.to_be_bytes(), endpoints],
            self.parameters.width(),
        )
    }
}

fn merkle_levels(
    mut leaves: Vec<Hash>,
    mut parent: impl FnMut(u8, u32, &Hash, &Hash) -> Hash,
) -> Vec<Vec<Hash>> {
    let mut levels = Vec::new();
    for height in 0..leaves.len().trailing_zeros() as u8 {
        let next = leaves
            .chunks_exact(2)
            .enumerate()
            .map(|(i, pair)| parent(height, i as u32, &pair[0], &pair[1]))
            .collect();
        levels.push(leaves);
        leaves = next;
    }
    levels.push(leaves);
    levels
}

fn append_path(levels: &[Vec<Hash>], mut slot: usize, width: usize, signature: &mut Vec<u8>) {
    for level in &levels[..levels.len() - 1] {
        signature.extend_from_slice(prefix(&level[slot ^ 1], width));
        slot >>= 1;
    }
}

fn recover_path(
    mut value: Hash,
    mut slot: u32,
    path: &[u8],
    width: usize,
    mut parent: impl FnMut(u8, u32, &Hash, &Hash) -> Hash,
) -> Hash {
    for (height, sibling) in path.chunks_exact(width).enumerate() {
        let sibling = node(sibling);
        value = if slot & 1 == 0 {
            parent(height as u8, slot >> 1, &value, &sibling)
        } else {
            parent(height as u8, slot >> 1, &sibling, &value)
        };
        slot >>= 1;
    }
    value
}
